//! FS-FIB contract types shared between the userspace control plane and the
//! eBPF data plane: the map-driven rule table (RULES0/RULES1 double buffers
//! selected by ACTIVE, with STATS, TOKENS and REDIR alongside).
//!
//! Layout contract: both sides compile this crate, so `#[repr(C)]` sizes
//! must stay in sync; const asserts below pin them. Rule entries flatten
//! each component's {op, value} pairs into consecutive `FsComponent` slots
//! sharing the same `typ`; the pair holding OP_END terminates the run.

use crate::wire::*;
use core::cmp::Ordering;

// The data plane matches rules with an interpreter walk whose per-tier
// program must fit the BPF verifier's 1M-instruction complexity budget.
// Measured walls shaped the design: a bounded loop over the full per-rule
// body dies between 4 and 8 slots (the verifier's state space multiplies
// per iteration), the rule COUNT scales through a table-driven interpreter
// walk, and the walk itself scales through tiers (see below).
/// Maximum rule entries the data plane stores at once.
///
/// The table is split into [`TIER_COUNT`] precedence-contiguous tiers of
/// [`TIER_SLOTS`] slots. Each tier is its own eBPF program (verified
/// independently) walked by one `bpf_loop`, and tiers chain through tail
/// calls with the scan state in the per-CPU scratch, so the count scales
/// with the number of tiers rather than any single program's budget.
/// Measured on kernel 7.2.11: one 1,024-slot tier with the parse in its head
/// verifies at ~407k processed instructions (41% of the budget), and the
/// kernel's check_btf hardening requires tail-calling functions to declare
/// an `int` BTF return (the `#[xdp]` wrapper's `unsigned int` is rejected).
pub const MAX_RULES: usize = 16384;
/// Rule slots per tier program: one `bpf_loop` walk covers this many slots
/// per tier. Measured ~407k processed instructions per tier at the 0.4.0
/// body — the per-tier budget headroom is 2.4x.
pub const TIER_SLOTS: usize = 1024;
/// Number of tier programs per hook, chained by tail calls.
pub const TIER_COUNT: usize = MAX_RULES / TIER_SLOTS;
/// Maximum actions per rule ([`FsActionSpec`] slots); one more action fails
/// installation with [`FibError::TooManyActions`].
pub const MAX_ACTIONS: usize = 4;

/// Name of the pinned map holding the first half of the double-buffered rule
/// table.
pub const MAP_RULES0: &str = "RULES0";
/// Name of the pinned map holding the second half of the double-buffered rule
/// table.
pub const MAP_RULES1: &str = "RULES1";
/// Name of the pinned map selecting the active rule buffer.
pub const MAP_ACTIVE: &str = "ACTIVE";
/// Name of the pinned per-CPU counter array ([`StatsKind`] slots).
pub const MAP_STATS: &str = "STATS";
/// Name of the pinned token-bucket map used by rate actions.
pub const MAP_TOKENS: &str = "TOKENS";
/// Name of the pinned redirect-target map (REDIR map key -> ifindex).
pub const MAP_REDIR: &str = "REDIR";
/// Name of the per-CPU scratch carrying one packet's parse result and scan
/// state across the tier walk.
pub const MAP_STATE: &str = "STATE";
/// Name of the XDP tier program array.
pub const MAP_TIERS_XDP: &str = "TIERS_XDP";
/// Name of the TC tier program array.
pub const MAP_TIERS_TC: &str = "TIERS_TC";

/// The containment decomposition's maps (candidate E',
/// `.omo/study-050/candidate-e-design.md` §3.5): one matched pair per rule
/// buffer, so a packet's generation selects the trie, the bucket table and the
/// config row together with the rule table.
///
/// Name of the IPv4 prefix-to-bucket trie of rule buffer 0.
pub const MAP_LPM4A: &str = "LPM4A";
/// Name of the IPv4 prefix-to-bucket trie of rule buffer 1.
pub const MAP_LPM4B: &str = "LPM4B";
/// Name of the IPv6 prefix-to-bucket trie of rule buffer 0.
pub const MAP_LPM6A: &str = "LPM6A";
/// Name of the IPv6 prefix-to-bucket trie of rule buffer 1.
pub const MAP_LPM6B: &str = "LPM6B";
/// Name of the bucket table of rule buffer 0.
pub const MAP_BUCKETSA: &str = "BUCKETSA";
/// Name of the bucket table of rule buffer 1.
pub const MAP_BUCKETSB: &str = "BUCKETSB";
/// Name of the two-row containment boundaries table (one row per buffer).
pub const MAP_CONTAIN_CFG: &str = "CONTAIN_CFG";
/// Name of the per-CPU containment counter array ([`CONTAIN_ROW_CAPPED`] and
/// neighbours).
pub const MAP_CONTAIN_STATS: &str = "CONTAIN_STATS";

/// Maximum candidates one packet's containment walk evaluates: the containing
/// buckets' rules plus the family's always suffix, as a whole (§2.1).
/// A packet past this cap, or past [`MAX_CONTAIN_DEPTH`], evaluates nothing and
/// tail-calls the shipped tier chain, which is the full walk.
///
/// Both sides of the contract read this number: the data plane enforces it and
/// the control plane warns at commit when the always suffix alone exceeds it.
pub const MAX_CONTAIN_CANDIDATES: u32 = 64;
/// Maximum containment chain depth (containing buckets per packet).
pub const MAX_CONTAIN_DEPTH: u32 = 8;

/// One bucket: the contiguous run of the family-major sorted table whose rules
/// share one destination prefix (type-1 component, offset 0).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Bucket {
    /// First slot of the run; ascending slot ids from here are the run's rules
    /// in precedence order.
    pub first: u32,
    /// Number of slots in the run.
    pub count: u32,
    /// Id of the longest proper containing prefix's bucket, plus one, so 0 ends
    /// the chain and bucket id 0 stays a valid id.
    pub parent_plus1: u32,
    /// Longest containing chain length, for the operator-facing readout.
    pub depth: u32,
}

const _: () = assert!(core::mem::size_of::<Bucket>() == 16);

/// One generation's family boundaries: each family occupies
/// `[family_start, family_end)` of the slot space, and `always_start` is where
/// its always suffix begins — the first slot the trie does not hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct ContainCfg {
    /// First slot of the IPv4 region.
    pub v4_family_start: u32,
    /// One past the last IPv4 slot.
    pub v4_family_end: u32,
    /// First slot of the IPv4 always suffix.
    pub v4_always_start: u32,
    /// First slot of the IPv6 region.
    pub v6_family_start: u32,
    /// One past the last IPv6 slot.
    pub v6_family_end: u32,
    /// First slot of the IPv6 always suffix.
    pub v6_always_start: u32,
}

const _: () = assert!(core::mem::size_of::<ContainCfg>() == 24);

/// `CONTAIN_STATS` row of the capped walks (packets the containment walk
/// covered).
pub const CONTAIN_ROW_CAPPED: u32 = 0;
/// `CONTAIN_STATS` row of the fallbacks (packets that overflowed the cap and
/// went to the shipped tier chain).
pub const CONTAIN_ROW_FALLBACKS: u32 = 1;
/// `CONTAIN_STATS` row summing the candidate count of the capped walks.
pub const CONTAIN_ROW_CANDIDATES: u32 = 2;
/// Number of `CONTAIN_STATS` rows.
pub const CONTAIN_STATS_ROWS: u32 = 3;

/// [`FsActionSpec::kind`] for "no action".
pub const ACTION_NONE: u8 = 0;
/// [`FsActionSpec::kind`] for an RFC 8955 §7.1 bytes-per-second rate.
pub const ACTION_RATE_BYTES: u8 = 1;
/// [`FsActionSpec::kind`] for an RFC 8955 §7.2 packets-per-second rate.
pub const ACTION_RATE_PACKETS: u8 = 2;
/// [`FsActionSpec::kind`] for an RFC 8955 §7.3 traffic-action (T/S bits).
pub const ACTION_TRAFFIC_ACTION: u8 = 3;
/// [`FsActionSpec::kind`] for an RFC 8955 §7.4 route-target redirect.
pub const ACTION_REDIRECT: u8 = 4;
/// [`FsActionSpec::kind`] for an RFC 8955 §7.5 DSCP rewrite.
pub const ACTION_MARKING: u8 = 5;

/// Counter slots of the per-CPU STATS array (RFC 8955 §9 traffic monitoring).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StatsKind {
    /// Packets that matched the rule.
    Matched = 0,
    /// Packets the rule passed (no drop action).
    Passed = 1,
    /// Packets selected by a traffic-action Sample bit.
    Sampled = 2,
    /// Packets dropped by the rule.
    Dropped = 3,
    /// Packets whose DSCP was rewritten.
    Marked = 4,
}

impl StatsKind {
    /// Number of counter slots in the STATS array.
    pub const COUNT: usize = 5;
    /// The counter's index in the STATS array.
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// One flattened match operand. Prefix components (types 1/2) carry the
/// prefix in `len` (bit length) / `op` (offset, 0 for IPv4) / `val`
/// (pattern bytes); every other type carries one {op, value} pair with
/// `len` = value octet count derived from the operator's len bits.
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(C)]
pub struct FsComponent {
    /// Component type (RFC 8955 §4.2.2, RFC 8956 §3).
    pub typ: u8,
    /// Operator octet for pair entries; the IPv6 prefix offset for prefix
    /// entries (always 0 for IPv4).
    pub op: u8,
    /// Prefix bit length for prefix entries; value octet count (1/2/4/8) for
    /// pair entries.
    pub len: u8,
    /// Prefix pattern bytes for prefix entries; big-endian value octets for
    /// pair entries.
    pub val: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<FsComponent>() == 19);

/// One flattened action slot (`#[repr(C)]`, 20 bytes) as stored in
/// [`FsRuleEntry::actions`].
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(C)]
pub struct FsActionSpec {
    /// Action kind, one of the `ACTION_*` constants.
    pub kind: u8,
    /// Explicit padding that keeps the eBPF layout stable.
    pub _pad: [u8; 3],
    /// Bytes or packets per second, depending on `kind`.
    pub rate: f32,
    /// DSCP to write for [`ACTION_MARKING`].
    pub dscp: u8,
    /// REDIR map key for [`ACTION_REDIRECT`].
    pub redirect_id: u32,
    /// `TA_TERMINAL` / `TA_SAMPLE` bits for [`ACTION_TRAFFIC_ACTION`].
    pub flags: u8,
}

const _: () = assert!(core::mem::size_of::<FsActionSpec>() == 20);

impl FsActionSpec {
    /// A slot with no action.
    pub const NONE: FsActionSpec = FsActionSpec {
        kind: ACTION_NONE,
        _pad: [0; 3],
        rate: 0.0,
        dscp: 0,
        redirect_id: 0,
        flags: 0,
    };

    /// Flatten a structured action into the map slot the data plane reads.
    pub fn from_action(a: &FsAction) -> FsActionSpec {
        match *a {
            FsAction::TrafficRate { bytes_per_sec } => FsActionSpec {
                kind: ACTION_RATE_BYTES,
                rate: bytes_per_sec,
                ..Self::NONE
            },
            FsAction::TrafficRatePackets { pps } => FsActionSpec {
                kind: ACTION_RATE_PACKETS,
                rate: pps,
                ..Self::NONE
            },
            FsAction::TrafficAction { terminal, sample } => FsActionSpec {
                kind: ACTION_TRAFFIC_ACTION,
                flags: (if terminal { TA_TERMINAL } else { 0 })
                    | (if sample { TA_SAMPLE } else { 0 }),
                ..Self::NONE
            },
            // The redirect id is the target's local administrator (the
            // REDIR map key the agent programs); each action in a rule
            // carries its own, so multi-redirect rules stay resolvable.
            FsAction::Redirect(target) => FsActionSpec {
                kind: ACTION_REDIRECT,
                redirect_id: redirect_target_id(&target),
                ..Self::NONE
            },
            FsAction::Marking { dscp } => FsActionSpec {
                kind: ACTION_MARKING,
                dscp,
                ..Self::NONE
            },
        }
    }

    /// Rebuild the structured action carried by this slot (redirects come
    /// back in their 2-octet-AS form, which preserves the id).
    pub fn to_action(&self) -> Option<FsAction> {
        match self.kind {
            ACTION_RATE_BYTES => Some(FsAction::TrafficRate {
                bytes_per_sec: self.rate,
            }),
            ACTION_RATE_PACKETS => Some(FsAction::TrafficRatePackets { pps: self.rate }),
            ACTION_TRAFFIC_ACTION => Some(FsAction::TrafficAction {
                terminal: self.flags & TA_TERMINAL != 0,
                sample: self.flags & TA_SAMPLE != 0,
            }),
            ACTION_REDIRECT => Some(FsAction::Redirect(RedirectTarget::As2 {
                asn: 0,
                local: self.redirect_id,
            })),
            ACTION_MARKING => Some(FsAction::Marking { dscp: self.dscp }),
            _ => None,
        }
    }
}

/// One installed rule: header facts, the flattened component slots and the
/// action slots (`#[repr(C)]`, read by the eBPF program from the map).
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(C)]
pub struct FsRuleEntry {
    /// 1 when the rule is evaluated, 0 for an unused slot.
    pub enabled: u8,
    /// `Family` as u8 (0 = IPv4, 1 = IPv6). RFC 8955 and RFC 8956 rules live
    /// in separate tables, so a rule must only ever see its own family's
    /// packets; 2..=255 (corrupt map data) matches nothing.
    pub family: u8,
    /// Number of used entries in `components`.
    pub component_count: u8,
    /// Flattened component slots: each component's pairs share its `typ` and
    /// the OP_END pair terminates the run.
    pub components: [FsComponent; MAX_COMPONENTS],
    /// Number of used entries in `actions`.
    pub action_count: u8,
    /// Action slots applied when the rule matches.
    pub actions: [FsActionSpec; MAX_ACTIONS],
}

// Layout contract with the eBPF side (both compile this crate): enabled,
// family and component_count fill the first three bytes, the components follow
// at offset 3 (they are byte-aligned), and the actions start at offset 80,
// which is already 4-aligned for their `f32`. The struct ends at 160 bytes, a
// multiple of 4. The evaluation order is NOT stored in an entry: it is derived
// from the components (`rule_precedence`, RFC 8955 §5.1) and tie-broken by the
// slot id, so a stale field could only disagree with the walk.
const _: () = assert!(
    core::mem::size_of::<FsRuleEntry>() == 1 + 1 + 1 + 19 * MAX_COMPONENTS + 1 + 20 * MAX_ACTIONS
);

impl FsRuleEntry {
    /// A disabled entry with no components or actions.
    pub const EMPTY: FsRuleEntry = FsRuleEntry {
        enabled: 0,
        family: 0,
        component_count: 0,
        components: [FsComponent {
            typ: 0,
            op: 0,
            len: 0,
            val: [0; 16],
        }; MAX_COMPONENTS],
        action_count: 0,
        actions: [FsActionSpec::NONE; MAX_ACTIONS],
    };
}

/// Errors reported when a decoded Flowspec cannot be installed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FibError {
    /// The rule needs more flattened slots than [`MAX_COMPONENTS`].
    TooManyPairEntries,
    /// The rule has more actions than [`MAX_ACTIONS`].
    TooManyActions,
    /// A prefix pattern is longer than the 16-byte address.
    PrefixTooLong,
    /// A redirect target could not be resolved to an ifindex.
    RedirectUnresolved,
}

impl core::fmt::Display for FibError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FibError::TooManyPairEntries => {
                write!(f, "rule needs more than {} match entries", MAX_COMPONENTS)
            }
            FibError::TooManyActions => write!(f, "rule has more than {} actions", MAX_ACTIONS),
            FibError::PrefixTooLong => write!(f, "prefix pattern exceeds 16 octets"),
            FibError::RedirectUnresolved => write!(f, "redirect target has no ifindex mapping"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for FibError {}

fn component_to_entries(
    comp: &ComponentSpec,
) -> Result<([FsComponent; MAX_PAIRS], usize), FibError> {
    let mut out = [FsComponent {
        typ: 0,
        op: 0,
        len: 0,
        val: [0; 16],
    }; MAX_PAIRS];
    if comp.is_prefix() {
        let p = &comp.prefix;
        let plen = p.pattern_len;
        if plen > 16 {
            return Err(FibError::PrefixTooLong);
        }
        out[0] = FsComponent {
            typ: comp.typ,
            op: p.offset,
            len: p.len,
            val: val_from(&p.pattern[..plen]),
        };
        Ok((out, 1))
    } else {
        for (i, pair) in comp.pairs[..comp.pair_count].iter().enumerate() {
            let vl = ComponentSpec::pair_value_len(pair.op);
            out[i] = FsComponent {
                typ: comp.typ,
                op: pair.op,
                len: vl as u8,
                val: val_be(pair.value, vl),
            };
        }
        Ok((out, comp.pair_count))
    }
}

fn val_from(bytes: &[u8]) -> [u8; 16] {
    let mut v = [0u8; 16];
    v[..bytes.len()].copy_from_slice(bytes);
    v
}

fn val_be(value: u64, n: usize) -> [u8; 16] {
    let mut v = [0u8; 16];
    for (i, slot) in v[..n].iter_mut().enumerate() {
        *slot = (value >> (8 * (n - 1 - i))) as u8;
    }
    v
}

/// Read a u64 from an FsComponent's value bytes given the operator's len.
pub fn component_value(comp: &FsComponent) -> u64 {
    // Pair entries carry len in {1,2,4,8} by construction (pair_value_len),
    // and prefix entries never reach this reader (eval dispatches prefixes
    // first, and the agent's dump skips them), so the value is the big-endian
    // number in the first `len` octets: a BE read of the first eight bytes at
    // constant indices (no bounds checks for the verifier) shifted right by
    // 64 - 8*len. len is clamped to [1,8] so the shift stays provably < 64
    // and the read stays branchless; the per-byte window walk this replaces
    // made the verifier treat every pair as a fresh state set until its
    // 1M-insn limit.
    let full = u64::from_be_bytes([
        comp.val[0],
        comp.val[1],
        comp.val[2],
        comp.val[3],
        comp.val[4],
        comp.val[5],
        comp.val[6],
        comp.val[7],
    ]);
    let len = (comp.len as u32).clamp(1, 8);
    full >> (64 - 8 * len)
}

/// The REDIR map key an action's redirect target resolves to: the target's
/// local administrator value (the control plane resolves targets to
/// ifindexes under this id).
pub fn redirect_target_id(target: &RedirectTarget) -> u32 {
    match *target {
        RedirectTarget::As2 { local, .. } => local,
        RedirectTarget::Ipv4 { local, .. } | RedirectTarget::As4 { local, .. } => u32::from(local),
        RedirectTarget::Ipv6 { local, .. } => u32::from(local),
    }
}

/// Build an FsRuleEntry from a decoded Flowspec plus structured actions.
/// Redirect actions resolve through the REDIR map under their target's local
/// administrator id; the agent programs that map alongside the rule table.
pub fn rule_from_flowspec(fs: &Flowspec, actions: &[FsAction]) -> Result<FsRuleEntry, FibError> {
    let mut entry = FsRuleEntry::EMPTY;
    let mut n = 0usize;
    for comp in fs.iter() {
        let (entries, cnt) = component_to_entries(comp)?;
        if n + cnt > MAX_COMPONENTS {
            return Err(FibError::TooManyPairEntries);
        }
        entry.components[n..n + cnt].copy_from_slice(&entries[..cnt]);
        n += cnt;
    }
    entry.component_count = n as u8;
    if actions.len() > MAX_ACTIONS {
        return Err(FibError::TooManyActions);
    }
    for (i, a) in actions.iter().enumerate() {
        entry.actions[i] = FsActionSpec::from_action(a);
    }
    entry.action_count = actions.len() as u8;
    entry.enabled = 1;
    entry.family = fs.family as u8;
    Ok(entry)
}

/// The entry's family, or None for a corrupt (out-of-range) byte.
pub fn entry_family(entry: &FsRuleEntry) -> Option<Family> {
    match entry.family {
        0 => Some(Family::Ipv4),
        1 => Some(Family::Ipv6),
        _ => None,
    }
}

/// Total order of two entries per RFC 8955 §5.1 / RFC 8956 §4; `Less` means
/// `a` has higher precedence (is evaluated first). Families are not compared
/// here: rules of different families never compete for the same packet.
pub fn rule_precedence(a: &FsRuleEntry, b: &FsRuleEntry) -> Ordering {
    compare_entry_components(a, b)
}

fn group_end(comp: &FsComponent) -> bool {
    comp.op & OP_END != 0
}

/// The index just past the component group that starts at `start`: the run of
/// slots sharing that component's type.
///
/// A pair group ends at the slot carrying `OP_END`; a prefix component is its
/// own one-slot group, because its `op` octet is the IPv6 offset and never an
/// operator, so its group also ends where the next slot's type changes.
/// Advancing past the type change is what keeps the comparison going: the
/// advance that ignored it stopped the ordering at a leading prefix and made
/// every pair of rules sharing a prefix compare equal, so their evaluation
/// order fell back to insertion order instead of RFC 8955 §5.1.
fn group_after(entry: &FsRuleEntry, start: usize) -> usize {
    let count = entry.component_count as usize;
    let typ = entry.components[start].typ;
    let mut next = start + 1;
    while next < count
        && !group_end(&entry.components[next - 1])
        && entry.components[next].typ == typ
    {
        next += 1;
    }
    next
}

fn compare_entry_components(a: &FsRuleEntry, b: &FsRuleEntry) -> Ordering {
    let mut i = 0usize;
    let mut j = 0usize;
    loop {
        let ha = i < a.component_count as usize;
        let hb = j < b.component_count as usize;
        match (ha, hb) {
            (true, true) => {
                let ca = &a.components[i];
                let cb = &b.components[j];
                if ca.typ != cb.typ {
                    return ca.typ.cmp(&cb.typ);
                }
                let ord = if ca.typ == T_DST_PREFIX || ca.typ == T_SRC_PREFIX {
                    compare_prefix_entry(ca, cb)
                } else {
                    let mut ea = [0u8; GROUP_BYTES_MAX];
                    let mut eb = [0u8; GROUP_BYTES_MAX];
                    let la = entry_group_bytes(a, i, &mut ea);
                    let lb = entry_group_bytes(b, j, &mut eb);
                    memcmp_order(&ea[..la], &eb[..lb])
                };
                if ord != Ordering::Equal {
                    return ord;
                }
                i = group_after(a, i);
                j = group_after(b, j);
            }
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            (false, false) => return Ordering::Equal,
        }
    }
}

fn compare_prefix_entry(a: &FsComponent, b: &FsComponent) -> Ordering {
    let pa = PrefixSpec {
        len: a.len,
        offset: a.op,
        pattern: a.val,
        pattern_len: ((a.len - a.op) as usize).div_ceil(8),
    };
    let pb = PrefixSpec {
        len: b.len,
        offset: b.op,
        pattern: b.val,
        pattern_len: ((b.len - b.op) as usize).div_ceil(8),
    };
    cmp_prefix(&pa, &pb)
}

const GROUP_BYTES_MAX: usize = MAX_PAIRS * (1 + 8);

fn memcmp_order(a: &[u8], b: &[u8]) -> Ordering {
    let common = a.len().min(b.len());
    let c = a[..common].cmp(&b[..common]);
    if c != Ordering::Equal {
        c
    } else {
        b.len().cmp(&a.len())
    }
}

/// Canonical wire bytes (op octet + value octets per pair) of one component
/// group, for the memcmp-based ordering of RFC 8955 §5.1.
fn entry_group_bytes(entry: &FsRuleEntry, start: usize, out: &mut [u8]) -> usize {
    let mut n = 0usize;
    let mut i = start;
    loop {
        let c = &entry.components[i];
        if n + 1 > out.len() {
            break;
        }
        out[n] = c.op;
        n += 1;
        let vl = c.len as usize;
        if n + vl > out.len() {
            break;
        }
        out[n..n + vl].copy_from_slice(&c.val[..vl]);
        n += vl;
        if group_end(c) || i + 1 >= entry.component_count as usize {
            break;
        }
        i += 1;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contract_layouts_are_stable() {
        assert_eq!(core::mem::size_of::<FsComponent>(), 19);
        assert_eq!(core::mem::size_of::<FsActionSpec>(), 20);
        assert!(core::mem::size_of::<FsRuleEntry>() <= 4096);
        assert_eq!(MAX_COMPONENTS, 4);
        assert_eq!(MAX_RULES, 16384);
        assert_eq!(TIER_COUNT, 16);
        assert_eq!(TIER_SLOTS, 1024);
        assert_eq!(TIER_COUNT * TIER_SLOTS, MAX_RULES);
    }

    #[test]
    fn map_names_are_pinned() {
        assert_eq!(MAP_RULES0, "RULES0");
        assert_eq!(MAP_RULES1, "RULES1");
        assert_eq!(MAP_ACTIVE, "ACTIVE");
        assert_eq!(MAP_STATS, "STATS");
        assert_eq!(MAP_TOKENS, "TOKENS");
        assert_eq!(MAP_REDIR, "REDIR");
        assert_eq!(MAP_STATE, "STATE");
        assert_eq!(MAP_TIERS_XDP, "TIERS_XDP");
        assert_eq!(MAP_TIERS_TC, "TIERS_TC");
        assert_eq!(MAP_LPM4A, "LPM4A");
        assert_eq!(MAP_LPM4B, "LPM4B");
        assert_eq!(MAP_LPM6A, "LPM6A");
        assert_eq!(MAP_LPM6B, "LPM6B");
        assert_eq!(MAP_BUCKETSA, "BUCKETSA");
        assert_eq!(MAP_BUCKETSB, "BUCKETSB");
        assert_eq!(MAP_CONTAIN_CFG, "CONTAIN_CFG");
        assert_eq!(MAP_CONTAIN_STATS, "CONTAIN_STATS");
    }

    #[test]
    fn containment_contract_layouts_are_stable() {
        assert_eq!(core::mem::size_of::<Bucket>(), 16);
        assert_eq!(core::mem::size_of::<ContainCfg>(), 24);
        assert_eq!(MAX_CONTAIN_CANDIDATES, 64);
        assert_eq!(MAX_CONTAIN_DEPTH, 8);
        assert_eq!(CONTAIN_STATS_ROWS, 3);
    }

    // Conversion: pairs flatten into same-typ runs terminated by OP_END.
    #[test]
    fn conversion_flattens_pairs_into_runs() {
        let mut fs = Flowspec::empty(Family::Ipv4);
        fs.push(ComponentSpec::prefix(
            T_DST_PREFIX,
            PrefixSpec {
                len: 24,
                offset: 0,
                pattern: [10, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                pattern_len: 3,
            },
        ))
        .unwrap();
        fs.push(
            ComponentSpec::pairs(
                T_DST_PORT,
                &[
                    Pair {
                        op: OP_EQ,
                        value: 80,
                    },
                    Pair::numeric(OP_EQ, 443).end(),
                ],
            )
            .unwrap(),
        )
        .unwrap();
        let entry =
            rule_from_flowspec(&fs, &[FsAction::TrafficRate { bytes_per_sec: 0.0 }]).unwrap();
        assert_eq!(entry.component_count, 3);
        assert_eq!(entry.components[0].typ, T_DST_PREFIX);
        assert_eq!(entry.components[0].len, 24);
        assert_eq!(entry.components[1].typ, T_DST_PORT);
        assert_eq!(entry.components[1].val[0], 80);
        assert_eq!(entry.components[1].op & OP_END, 0);
        assert_eq!(&entry.components[2].val[..2], &[0x01, 0xbb]);
        assert_eq!(entry.components[2].op & OP_END, OP_END);
        assert_eq!(entry.action_count, 1);
        assert_eq!(entry.actions[0].kind, ACTION_RATE_BYTES);
        assert_eq!(entry.enabled, 1);
    }

    #[test]
    fn conversion_rejects_overflow() {
        // 1 prefix slot + 4 pair slots = 5 flattened entries, exceeding
        // MAX_COMPONENTS (4): the parse level accepts both components and the
        // entry conversion rejects the flattened overflow.
        let mut many = Flowspec::empty(Family::Ipv4);
        many.push(ComponentSpec::prefix(
            T_DST_PREFIX,
            PrefixSpec {
                len: 24,
                offset: 0,
                pattern: [10, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                pattern_len: 3,
            },
        ))
        .unwrap();
        many.push(
            ComponentSpec::pairs(
                T_PORT,
                &[
                    Pair::numeric(OP_EQ, 1),
                    Pair::numeric(OP_EQ, 2),
                    Pair::numeric(OP_EQ, 3),
                    Pair::numeric(OP_EQ, 4).end(),
                ],
            )
            .unwrap(),
        )
        .unwrap();
        assert!(rule_from_flowspec(&many, &[]).is_err());
        // 5 components exceed MAX_COMPONENTS (4) at the Flowspec level.
        let mut five = Flowspec::empty(Family::Ipv4);
        for v in 0..5u64 {
            let pushed =
                five.push(ComponentSpec::pairs(T_PORT, &[Pair::numeric(OP_EQ, v).end()]).unwrap());
            assert_eq!(pushed.is_err(), v == 4);
        }
        // 5 actions exceed MAX_ACTIONS (4)
        let mut fs2 = Flowspec::empty(Family::Ipv4);
        fs2.push(ComponentSpec::pairs(T_PORT, &[Pair::numeric(OP_EQ, 1).end()]).unwrap())
            .unwrap();
        let actions: Vec<FsAction> = (0..5).map(|_| FsAction::Marking { dscp: 1 }).collect();
        assert!(rule_from_flowspec(&fs2, &actions).is_err());
    }

    #[test]
    fn action_spec_roundtrip() {
        let a = FsAction::TrafficAction {
            terminal: true,
            sample: false,
        };
        let spec = FsActionSpec::from_action(&a);
        assert_eq!(spec.to_action().unwrap(), a);
        let m = FsAction::Marking { dscp: 46 };
        assert_eq!(FsActionSpec::from_action(&m).to_action().unwrap(), m);
        // a redirect action's id comes from the target's local administrator
        let r = FsAction::Redirect(RedirectTarget::As2 {
            asn: 65001,
            local: 42,
        });
        assert_eq!(FsActionSpec::from_action(&r).redirect_id, 42);
    }

    #[test]
    fn a_leading_prefix_does_not_hide_the_rest_of_the_rule() {
        let mut prefix_only = Flowspec::empty(Family::Ipv4);
        prefix_only
            .push(ComponentSpec::prefix(
                T_DST_PREFIX,
                PrefixSpec {
                    len: 24,
                    offset: 0,
                    pattern: [10, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    pattern_len: 3,
                },
            ))
            .unwrap();
        let with_port = |port: u64| {
            let mut fs = prefix_only;
            fs.push(ComponentSpec::pairs(T_DST_PORT, &[Pair::numeric(OP_EQ, port).end()]).unwrap())
                .unwrap();
            fs
        };
        let low = with_port(80);
        let high = with_port(443);
        let entry_low = rule_from_flowspec(&low, &[]).unwrap();
        let entry_high = rule_from_flowspec(&high, &[]).unwrap();
        assert_eq!(
            rule_precedence(&entry_low, &entry_high),
            Ordering::Less,
            "the lower port has higher precedence"
        );
        assert_eq!(
            rule_precedence(&entry_low, &entry_high),
            cmp_precedence(&low, &high)
        );
        assert_eq!(
            rule_precedence(&entry_high, &entry_low),
            cmp_precedence(&high, &low)
        );
    }

    // Entry-level precedence agrees with the semantic-level comparison.
    #[test]
    fn entry_precedence_matches_semantic() {
        let mut a = Flowspec::empty(Family::Ipv4);
        a.push(ComponentSpec::prefix(
            T_DST_PREFIX,
            PrefixSpec {
                len: 8,
                offset: 0,
                pattern: [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                pattern_len: 1,
            },
        ))
        .unwrap();
        let mut b = Flowspec::empty(Family::Ipv4);
        b.push(ComponentSpec::prefix(
            T_DST_PREFIX,
            PrefixSpec {
                len: 24,
                offset: 0,
                pattern: [10, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                pattern_len: 3,
            },
        ))
        .unwrap();
        let ea = rule_from_flowspec(&a, &[]).unwrap();
        let eb = rule_from_flowspec(&b, &[]).unwrap();
        assert_eq!(rule_precedence(&ea, &eb), cmp_precedence(&a, &b));
        assert_eq!(rule_precedence(&ea, &eb), Ordering::Greater);
    }
}
