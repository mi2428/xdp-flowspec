//! The containment decomposition's control-plane half: one plan per commit.
//!
//! Rules are partitioned by destination-prefix containment
//! (`.omo/study-050/candidate-e-design.md` §1, §3.4). A rule's first component
//! is a destination prefix (type 1, the lowest type), so a rule whose prefix
//! has offset 0 and the rule's family owns one trie key, and rules sharing that
//! key form one contiguous run of the published order. A packet's destination
//! then selects its containing runs deepest first, plus the family's always
//! suffix — the rules the trie never holds — and that concatenation is the
//! RFC 8955 §5.1 order restricted to the packet's matching set.
//!
//! This module builds the three things the commit publishes: the trie keys (one
//! per bucket), the bucket rows (slot run, parent link, depth), and the
//! per-family boundaries. The parent links are the longest proper containing
//! prefix among the same commit's bucket keys, which is what makes the chain a
//! walk up the packet's containing prefixes instead of a search (§3.3).

use std::cmp::Ordering;
use std::collections::HashMap;

use flowspec_common::fib::{
    rule_precedence, Bucket, ContainCfg, FsRuleEntry, MAX_CONTAIN_CANDIDATES, MAX_CONTAIN_DEPTH,
};
use flowspec_common::wire::{Family, T_DST_PREFIX};

use crate::convert::family_name;

/// Publication order: family-major, then the RFC 8955 §5.1 precedence, then the
/// rule id.
///
/// Family-major is what makes each family one contiguous region of slot space,
/// and therefore each bucket one interval of a family region instead of an
/// interval of a cross-family list. Reordering across families changes no
/// packet's evaluated sequence: a rule of another family never competes for the
/// packet (the matcher rejects it before comparing a component).
#[derive(Clone, Copy)]
pub(crate) struct SlotKey<'a> {
    pub(crate) entry: &'a FsRuleEntry,
    pub(crate) id: u32,
}

pub(crate) fn publish_order(left: SlotKey<'_>, right: SlotKey<'_>) -> Ordering {
    family_rank(left.entry)
        .cmp(&family_rank(right.entry))
        .then_with(|| rule_precedence(left.entry, right.entry))
        .then(left.id.cmp(&right.id))
}

/// The family a slot belongs to, as the region split reads it.
///
/// The agent builds every entry from a decoded FlowSpec, so the byte is 0 or 1;
/// anything else is corrupt map data that matches no packet, and grouping it
/// with the IPv4 region keeps the two regions contiguous by construction.
fn family_of(entry: &FsRuleEntry) -> Family {
    if entry.family == Family::Ipv6 as u8 {
        Family::Ipv6
    } else {
        Family::Ipv4
    }
}

fn family_rank(entry: &FsRuleEntry) -> u8 {
    family_of(entry) as u8
}

/// One trie key: the destination prefix of a bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PrefixKey {
    /// Prefix length in bits.
    pub(crate) len: u8,
    /// The pattern bits `[0, len)`, in network order, with every bit past `len`
    /// cleared — the kernel descends on the stored data's bits, so a non-zero
    /// host-bit tail can place a node on the wrong branch.
    pub(crate) pattern: [u8; 16],
}

impl PrefixKey {
    /// The key's data as the trie holds it: four octets for IPv4, sixteen for
    /// IPv6.
    pub(crate) fn v4_data(&self) -> [u8; 4] {
        [
            self.pattern[0],
            self.pattern[1],
            self.pattern[2],
            self.pattern[3],
        ]
    }
}

/// One bucket ready to publish: the trie key and the row the data plane reads.
pub(crate) struct PlannedBucket {
    pub(crate) key: PrefixKey,
    pub(crate) row: Bucket,
}

/// One family's share of a commit: its slot region, where its always suffix
/// begins, and its buckets in id order.
pub(crate) struct FamilyPlan {
    pub(crate) start: u32,
    pub(crate) end: u32,
    pub(crate) always_start: u32,
    /// First bucket id of this family: the bucket table is shared by both
    /// families, so ids are one space and the IPv6 buckets follow the IPv4
    /// ones.
    pub(crate) base: u32,
    pub(crate) buckets: Vec<PlannedBucket>,
    /// The longest containing chain, in prefixes: a packet whose destination
    /// sits in the deepest bucket walks this many bucket runs.
    pub(crate) worst_chain: u32,
    /// The largest candidate set a packet of this family can plan: the rules
    /// of the deepest chain plus the family's always suffix.
    pub(crate) worst_total: u32,
}

impl FamilyPlan {
    fn suffix_len(&self) -> u32 {
        self.end - self.always_start
    }

    /// The bucket table id of the `index`-th bucket of this family.
    pub(crate) fn bucket_id(&self, index: usize) -> u32 {
        self.base + index as u32
    }

    /// Moves this family's parent links into the shared id space.
    fn shift_parents(&mut self, base: u32) {
        self.base = base;
        for bucket in &mut self.buckets {
            if bucket.row.parent_plus1 != 0 {
                bucket.row.parent_plus1 += base;
            }
        }
    }
}

/// One commit's containment layout, derived from the published slot order.
pub(crate) struct ContainPlan {
    pub(crate) v4: FamilyPlan,
    pub(crate) v6: FamilyPlan,
}

impl ContainPlan {
    /// Plan the containment tables for `entries`, which must be in
    /// [`publish_order`].
    pub(crate) fn from_slots(entries: &[FsRuleEntry]) -> Self {
        let v4 = plan_family(entries, Family::Ipv4);
        let mut v6 = plan_family(entries, Family::Ipv6);
        let base = v4.buckets.len() as u32;
        v6.shift_parents(base);
        Self { v4, v6 }
    }

    /// The two-row boundaries table's content for this plan's generation.
    pub(crate) fn cfg(&self) -> ContainCfg {
        ContainCfg {
            v4_family_start: self.v4.start,
            v4_family_end: self.v4.end,
            v4_always_start: self.v4.always_start,
            v6_family_start: self.v6.start,
            v6_family_end: self.v6.end,
            v6_always_start: self.v6.always_start,
        }
    }

    /// The family whose always suffix alone overflows the candidate cap, and
    /// its length: such a family sends every one of its packets to the shipped
    /// tier chain, which is a deployment signal, not an unsoundness.
    pub(crate) fn suffix_overflow(&self) -> Option<(Family, u32)> {
        [
            (Family::Ipv4, self.v4.suffix_len()),
            (Family::Ipv6, self.v6.suffix_len()),
        ]
        .into_iter()
        .find(|(_, len)| *len > MAX_CONTAIN_CANDIDATES)
    }

    /// The family whose containing chain is deeper than the depth cap, and the
    /// chain length: the entry plans at most [`MAX_CONTAIN_DEPTH`] buckets and
    /// sends a deeper packet to the shipped tier chain untouched.
    pub(crate) fn depth_overflow(&self) -> Option<(Family, u32)> {
        [
            (Family::Ipv4, self.v4.worst_chain),
            (Family::Ipv6, self.v6.worst_chain),
        ]
        .into_iter()
        .find(|(_, chain)| *chain > MAX_CONTAIN_DEPTH)
    }

    /// The family whose deepest chain plus always suffix can exceed the
    /// candidate cap, and that largest set: no single bucket is past the cap,
    /// but a packet inside one is.
    pub(crate) fn candidate_overflow(&self) -> Option<(Family, u32)> {
        [
            (Family::Ipv4, self.v4.worst_total),
            (Family::Ipv6, self.v6.worst_total),
        ]
        .into_iter()
        .find(|(_, total)| *total > MAX_CONTAIN_CANDIDATES)
    }

    /// Every bucket of the plan with the family whose trie holds it.
    pub(crate) fn families(&self) -> [(Family, &FamilyPlan); 2] {
        [(Family::Ipv4, &self.v4), (Family::Ipv6, &self.v6)]
    }

    /// The bucket rows in table order: the IPv4 family's, then the IPv6 one's.
    pub(crate) fn bucket_rows(&self) -> Vec<Bucket> {
        self.families()
            .into_iter()
            .flat_map(|(_, plan)| plan.buckets.iter().map(|bucket| bucket.row))
            .collect()
    }
}

/// Warn about every way this plan can push a packet onto the shipped tier
/// chain: an always suffix past the candidate cap, a containing chain past the
/// depth cap, or a chain plus suffix past the candidate cap. Each is a
/// deployment signal rather than an unsoundness — the set is still enforced —
/// but without the log line the only trace is a rising fallback counter on a
/// deployment nobody was watching.
///
/// Both publishing paths report it the same way: a commit, and the startup
/// reconcile that rebuilds the tables a restart (or an upgrade from a release
/// without them) left empty.
pub(crate) fn warn_containment_limits(plan: &ContainPlan) {
    if let Some((family, candidates)) = plan.suffix_overflow() {
        tracing::warn!(
            family = family_name(family),
            candidates,
            cap = MAX_CONTAIN_CANDIDATES,
            "the containment always suffix alone exceeds the candidate cap: every packet of this family takes the full tier walk until the set shrinks"
        );
    }
    if let Some((family, chain)) = plan.depth_overflow() {
        tracing::warn!(
            family = family_name(family),
            chain,
            cap = MAX_CONTAIN_DEPTH,
            "the containment nesting is deeper than the depth cap: packets inside the deepest prefix chain take the full tier walk until the nesting flattens"
        );
    }
    if let Some((family, candidates)) = plan.candidate_overflow() {
        tracing::warn!(
            family = family_name(family),
            candidates,
            cap = MAX_CONTAIN_CANDIDATES,
            "the containment candidate set can exceed the candidate cap: packets inside the deepest prefix chain take the full tier walk until the set shrinks"
        );
    }
}

/// The keys a trie must drop before a plan's keys are written: everything it
/// holds that the plan no longer names.
///
/// The trie has no clear, and a surviving key would select a bucket id that now
/// denotes another prefix — the one failure mode that turns the decomposition's
/// skip into a wrong evaluation (C2). The existing set is read from the map
/// itself rather than remembered in the agent, so a restart, whose previous
/// commit this process never saw, is cleaned the same way a republish is.
pub(crate) fn stale_keys(existing: &[PrefixKey], plan: &FamilyPlan) -> Vec<PrefixKey> {
    let planned: std::collections::HashSet<PrefixKey> =
        plan.buckets.iter().map(|bucket| bucket.key).collect();
    existing
        .iter()
        .copied()
        .filter(|key| !planned.contains(key))
        .collect()
}

fn plan_family(entries: &[FsRuleEntry], family: Family) -> FamilyPlan {
    let (start, end) = region(entries, family);
    let mut always_start = start;
    while always_start < end && trie_prefix(&entries[always_start as usize]).is_some() {
        always_start += 1;
    }
    let mut buckets = group_runs(entries, start, always_start);
    link_parents(&mut buckets);
    let (worst_chain, worst_total) = worst_case(&buckets, end - always_start);
    FamilyPlan {
        start,
        end,
        always_start,
        base: 0,
        buckets,
        worst_chain,
        worst_total,
    }
}

/// The deepest containing chain (in prefixes) and the largest set of rules one
/// packet can plan: a chain's own rules plus its ancestors' plus the family's
/// always suffix. The parent links are still family-local here, which is why
/// this runs before [`FamilyPlan::shift_parents`].
fn worst_case(buckets: &[PlannedBucket], suffix: u32) -> (u32, u32) {
    let mut worst_chain = 0;
    let mut worst_total = suffix;
    for bucket in buckets {
        let mut chain = 1;
        let mut rules = bucket.row.count;
        let mut parent = bucket.row.parent_plus1;
        while parent != 0 {
            chain += 1;
            let row = buckets[(parent - 1) as usize].row;
            rules += row.count;
            parent = row.parent_plus1;
        }
        worst_chain = worst_chain.max(chain);
        worst_total = worst_total.max(rules + suffix);
    }
    (worst_chain, worst_total)
}

/// The slot range one family occupies. The published order is family-major, so
/// a family's slots are contiguous; an absent family is the empty range at 0.
fn region(entries: &[FsRuleEntry], family: Family) -> (u32, u32) {
    let mut range = None;
    for (slot, entry) in entries.iter().enumerate() {
        if family_of(entry) != family {
            continue;
        }
        let slot = slot as u32;
        range = Some(match range {
            Some((start, _)) => (start, slot + 1),
            None => (slot, slot + 1),
        });
    }
    range.unwrap_or((0, 0))
}

/// The trie key of a slot's rule, or `None` when the rule belongs to the always
/// suffix: no destination-prefix component, an IPv6 window (offset > 0, whose
/// pattern matches bits at that offset instead of a leading prefix), or a
/// prefix longer than the family's address.
fn trie_prefix(entry: &FsRuleEntry) -> Option<PrefixKey> {
    if entry.component_count == 0 {
        return None;
    }
    let component = &entry.components[0];
    if component.typ != T_DST_PREFIX || component.op != 0 {
        return None;
    }
    let width = match family_of(entry) {
        Family::Ipv4 => 32,
        Family::Ipv6 => 128,
    };
    if component.len > width {
        return None;
    }
    Some(PrefixKey {
        len: component.len,
        pattern: masked(component.val, component.len),
    })
}

/// The pattern with every bit past `len` cleared: the IPv4 wire decoder keeps
/// the peer's padding bits, so two encodings of one prefix can differ in bytes
/// the matcher never reads.
fn masked(mut pattern: [u8; 16], len: u8) -> [u8; 16] {
    let bytes = usize::from(len / 8);
    let remainder = len % 8;
    for byte in pattern.iter_mut().skip(bytes) {
        *byte = 0;
    }
    if remainder != 0 {
        pattern[bytes] &= 0xff << (8 - remainder);
    }
    pattern
}

/// One bucket per run of equal trie keys inside `[start, end)`, in slot order.
///
/// Equal keys are contiguous because the published order compares the first
/// component before anything else, and two rules with the same destination
/// prefix compare equal there.
fn group_runs(entries: &[FsRuleEntry], start: u32, end: u32) -> Vec<PlannedBucket> {
    let mut buckets: Vec<PlannedBucket> = Vec::new();
    let mut slot = start;
    while slot < end {
        let Some(key) = trie_prefix(&entries[slot as usize]) else {
            break;
        };
        let first = slot;
        while slot < end && trie_prefix(&entries[slot as usize]) == Some(key) {
            slot += 1;
        }
        buckets.push(PlannedBucket {
            key,
            row: Bucket {
                first,
                count: slot - first,
                parent_plus1: 0,
                depth: 0,
            },
        });
    }
    buckets
}

/// Fills each bucket's parent link with the longest proper containing prefix
/// among the same family's keys, and its depth with the chain length.
///
/// Walking the lengths down from the bucket's own is the whole search: a
/// containing prefix is unique per length (two containing prefixes of equal
/// length agree with the same address on that many leading bits, so they are
/// the same prefix), so the first hit is the longest one.
///
/// The ids are visited in reverse because the publication order puts the more
/// specific prefix first, so a bucket's parent always has a larger id and its
/// depth is already known when the child is filled in.
fn link_parents(buckets: &mut [PlannedBucket]) {
    let by_key: HashMap<PrefixKey, u32> = buckets
        .iter()
        .enumerate()
        .map(|(id, bucket)| (bucket.key, id as u32))
        .collect();
    for id in (0..buckets.len()).rev() {
        let key = buckets[id].key;
        let mut parent = None;
        for len in (0..key.len).rev() {
            let candidate = PrefixKey {
                len,
                pattern: masked(key.pattern, len),
            };
            if let Some(&parent_id) = by_key.get(&candidate) {
                parent = Some(parent_id);
                break;
            }
        }
        match parent {
            Some(parent_id) => {
                let parent_row = buckets[parent_id as usize].row;
                buckets[id].row.parent_plus1 = parent_id + 1;
                buckets[id].row.depth = parent_row.depth + 1;
            }
            None => {
                buckets[id].row.parent_plus1 = 0;
                buckets[id].row.depth = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests;
