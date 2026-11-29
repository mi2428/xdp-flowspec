use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use flowspec_common::fib::{Bucket, ContainCfg, FsRuleEntry, StatsKind, CONTAIN_STATS_ROWS};
use flowspec_common::proto::{ActionJson, ComponentJson, Op, PairJson, RuleJson};
use flowspec_common::wire::{Family, Rd};

use crate::backend::MapTokenBucket;
use crate::contain::{ContainPlan, PrefixKey};
use crate::store::{Clock, FibBackend, SlotMove};

pub(crate) fn prefix(typ: &str, addr: &str, prefix_len: u8) -> ComponentJson {
    ComponentJson {
        r#type: typ.to_owned(),
        addr: Some(addr.to_owned()),
        prefix_len: Some(prefix_len),
        offset: None,
        op: None,
        value: None,
        mask: None,
        pairs: None,
    }
}

pub(crate) fn numeric(typ: &str, op: Op, value: u64) -> ComponentJson {
    ComponentJson {
        r#type: typ.to_owned(),
        addr: None,
        prefix_len: None,
        offset: None,
        op: Some(op),
        value: Some(value),
        mask: None,
        pairs: None,
    }
}

pub(crate) fn bitmask(typ: &str, op: Op, mask: u64) -> ComponentJson {
    ComponentJson {
        r#type: typ.to_owned(),
        addr: None,
        prefix_len: None,
        offset: None,
        op: Some(op),
        value: None,
        mask: Some(mask),
        pairs: None,
    }
}

pub(crate) fn pairs(typ: &str, values: &[u64]) -> ComponentJson {
    ComponentJson {
        r#type: typ.to_owned(),
        addr: None,
        prefix_len: None,
        offset: None,
        op: None,
        value: None,
        mask: None,
        pairs: Some(
            values
                .iter()
                .map(|value| PairJson {
                    op: Op::Eq,
                    value: Some(*value),
                    mask: 0,
                    and: false,
                    any: false,
                })
                .collect(),
        ),
    }
}

pub(crate) fn discard() -> ActionJson {
    ActionJson {
        kind: "discard".to_owned(),
        bytes_per_sec: None,
        pps: None,
        terminal: None,
        sample: None,
        redirect_id: None,
        ifindex: None,
        dscp: None,
    }
}

pub(crate) fn redirect(redirect_id: u32, ifindex: u32) -> ActionJson {
    ActionJson {
        kind: "redirect".to_owned(),
        redirect_id: Some(redirect_id),
        ifindex: Some(ifindex),
        ..discard()
    }
}

pub(crate) fn redirect_unresolved(redirect_id: u32) -> ActionJson {
    ActionJson {
        kind: "redirect".to_owned(),
        redirect_id: Some(redirect_id),
        ifindex: None,
        ..discard()
    }
}

pub(crate) fn rule(components: Vec<ComponentJson>) -> RuleJson {
    RuleJson {
        components,
        actions: vec![discard()],
        nlri_hex: None,
        family: None,
        safi: None,
    }
}

pub(crate) fn prefix_rule(addr: &str, prefix_len: u8, dst_port: u64) -> RuleJson {
    rule(vec![
        prefix("dst-prefix", addr, prefix_len),
        numeric("dst-port", Op::Eq, dst_port),
    ])
}

/// Faults a test injects into [`FakeFib`]. The store owns the backend, so
/// tests keep a clone of the flags to fail a call from the outside.
#[derive(Default)]
pub(crate) struct Faults {
    pub(crate) remove_redirects: std::sync::atomic::AtomicBool,
    pub(crate) migrate_rule_state: std::sync::atomic::AtomicBool,
    pub(crate) zero_rule_state: std::sync::atomic::AtomicBool,
    pub(crate) flip_active: std::sync::atomic::AtomicBool,
}

impl Faults {
    fn set(&self, fault: &std::sync::atomic::AtomicBool) {
        fault.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn fail_remove_redirects(&self) {
        self.set(&self.remove_redirects);
    }

    pub(crate) fn fail_zero_rule_state(&self) {
        self.set(&self.zero_rule_state);
    }

    pub(crate) fn fail_migrate_rule_state(&self) {
        self.set(&self.migrate_rule_state);
    }

    pub(crate) fn fail_flip_active(&self) {
        self.set(&self.flip_active);
    }

    pub(crate) fn clear(&self) {
        for fault in [
            &self.remove_redirects,
            &self.migrate_rule_state,
            &self.zero_rule_state,
            &self.flip_active,
        ] {
            fault.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

fn injected(flag: &std::sync::atomic::AtomicBool) -> Result<()> {
    if flag.load(std::sync::atomic::Ordering::SeqCst) {
        Err(anyhow!("injected backend failure"))
    } else {
        Ok(())
    }
}

/// CPUs the fake keeps per STATS/TOKENS slot. Three is enough that a
/// migration dropping, duplicating or reordering one CPU's value fails an
/// assertion; the real maps hold the host's CPU count.
pub(crate) const FAKE_CPUS: usize = 3;

/// The containment tables one commit wrote into one buffer, as the store
/// computed them.
#[derive(Clone, Debug, Default)]
pub(crate) struct FakeContain {
    pub(crate) cfg: ContainCfg,
    pub(crate) rows: Vec<Bucket>,
    /// The IPv4 trie's entries, key to bucket id, in insert order.
    pub(crate) v4_keys: Vec<(PrefixKey, u32)>,
    /// The IPv6 trie's entries, key to bucket id, in insert order.
    pub(crate) v6_keys: Vec<(PrefixKey, u32)>,
}

#[derive(Default)]
pub(crate) struct FakeFib {
    pub(crate) faults: std::sync::Arc<Faults>,
    pub(crate) active: u32,
    pub(crate) buffers: [Vec<FsRuleEntry>; 2],
    /// The pinned RD table, one generation per buffer: the half a commit wrote
    /// and the half a restart reads, exactly like the rule buffers.
    pub(crate) rule_rds: [Vec<Vec<Rd>>; 2],
    pub(crate) flips: Vec<u32>,
    pub(crate) redirects: Vec<(u32, u32)>,
    pub(crate) removed_redirects: Vec<u32>,
    /// The containment tables per buffer, `None` until a commit wrote them.
    pub(crate) contain: [Option<FakeContain>; 2],
    pub(crate) contain_stats: [u64; CONTAIN_STATS_ROWS as usize],
    /// STATS rows, `[slot][cpu][kind]`: the per-CPU shape of the real map.
    pub(crate) stats: Vec<Vec<[u64; StatsKind::COUNT]>>,
    /// TOKENS rows, `[slot][cpu]`: one bucket per CPU.
    pub(crate) tokens: Vec<Vec<MapTokenBucket>>,
    pub(crate) global_stats: [u64; StatsKind::COUNT],
    /// Slots whose STATS/TOKENS the store asked to reset, in call order.
    pub(crate) zeroed_slots: Vec<usize>,
    /// Slot moves the store computed, in publication order.
    pub(crate) moved: Vec<SlotMove>,
    /// Backend calls in order, for tests that pin the commit sequence.
    pub(crate) calls: Vec<&'static str>,
}

impl FakeFib {
    pub(crate) fn with_faults(faults: std::sync::Arc<Faults>) -> Self {
        Self {
            faults,
            ..Self::default()
        }
    }

    /// Record `counts` on CPU 0 of `slot`, every other CPU staying at zero:
    /// the shape for tests that assert a summed value only.
    pub(crate) fn set_slot_stats(&mut self, slot: usize, counts: [u64; StatsKind::COUNT]) {
        *self.stats_row(slot) = vec![[0; StatsKind::COUNT]; FAKE_CPUS];
        self.stats[slot][0] = counts;
    }

    fn stats_row(&mut self, slot: usize) -> &mut Vec<[u64; StatsKind::COUNT]> {
        if self.stats.len() <= slot {
            self.stats
                .resize(slot + 1, vec![[0; StatsKind::COUNT]; FAKE_CPUS]);
        }
        &mut self.stats[slot]
    }

    fn token_row(&mut self, slot: usize) -> &mut Vec<MapTokenBucket> {
        if self.tokens.len() <= slot {
            self.tokens
                .resize(slot + 1, vec![MapTokenBucket::default(); FAKE_CPUS]);
        }
        &mut self.tokens[slot]
    }

    /// The rows of `slot`, sized to the fake's CPU count even when nothing
    /// wrote the slot yet.
    fn rows_of<T: Clone>(rows: &[Vec<T>], slot: usize, blank: T) -> Vec<T> {
        rows.get(slot)
            .cloned()
            .unwrap_or_else(|| vec![blank; FAKE_CPUS])
    }
}

impl FibBackend for FakeFib {
    fn active_index(&mut self) -> Result<u32> {
        Ok(self.active)
    }

    fn write_rules(&mut self, buffer: u32, entries: &[FsRuleEntry]) -> Result<()> {
        self.calls.push("write_rules");
        let target = match buffer {
            0 => &mut self.buffers[0],
            1 => &mut self.buffers[1],
            other => return Err(anyhow!("no rule buffer {other}")),
        };
        target.clear();
        target.extend_from_slice(entries);
        Ok(())
    }

    fn flip_active(&mut self, buffer: u32) -> Result<()> {
        self.calls.push("flip_active");
        injected(&self.faults.flip_active)?;
        self.active = buffer;
        self.flips.push(buffer);
        Ok(())
    }

    fn write_rule_rds(&mut self, buffer: u32, rds: &[Vec<Rd>]) -> Result<()> {
        self.calls.push("write_rule_rds");
        let target = match buffer {
            0 => &mut self.rule_rds[0],
            1 => &mut self.rule_rds[1],
            other => return Err(anyhow!("no rule buffer {other}")),
        };
        *target = rds.to_vec();
        Ok(())
    }

    fn read_rule_rds(&mut self, count: usize) -> Result<Vec<Vec<Rd>>> {
        self.calls.push("read_rule_rds");
        let pinned = &self.rule_rds[usize::try_from(self.active).expect("a buffer index")];
        Ok((0..count)
            .map(|slot| pinned.get(slot).cloned().unwrap_or_default())
            .collect())
    }

    fn write_redirects(&mut self, entries: &[(u32, u32)]) -> Result<()> {
        self.calls.push("write_redirects");
        for (id, ifindex) in entries {
            match self.redirects.iter_mut().find(|(seen, _)| seen == id) {
                Some(slot) => slot.1 = *ifindex,
                None => self.redirects.push((*id, *ifindex)),
            }
        }
        Ok(())
    }

    fn remove_redirects(&mut self, ids: &[u32]) -> Result<()> {
        self.calls.push("remove_redirects");
        injected(&self.faults.remove_redirects)?;
        for id in ids {
            self.redirects.retain(|(seen, _)| seen != id);
            self.removed_redirects.push(*id);
        }
        Ok(())
    }

    fn migrate_rule_state(&mut self, moves: &[SlotMove]) -> Result<()> {
        self.calls.push("migrate_rule_state");
        injected(&self.faults.migrate_rule_state)?;
        // Snapshot every source row before writing a destination: a chained
        // move (an insertion shifts a run of slots) makes one move's
        // destination another move's source.
        let sources: Vec<(Vec<[u64; StatsKind::COUNT]>, Vec<MapTokenBucket>)> = moves
            .iter()
            .map(|mv| {
                (
                    Self::rows_of(&self.stats, mv.from, [0; StatsKind::COUNT]),
                    Self::rows_of(&self.tokens, mv.from, MapTokenBucket::default()),
                )
            })
            .collect();
        for (mv, (stats, tokens)) in moves.iter().zip(sources) {
            *self.stats_row(mv.to) = stats;
            *self.token_row(mv.to) = tokens;
            self.moved.push(*mv);
        }
        Ok(())
    }

    fn zero_rule_state(&mut self, slots: &[usize]) -> Result<()> {
        self.calls.push("zero_rule_state");
        injected(&self.faults.zero_rule_state)?;
        for slot in slots {
            *self.stats_row(*slot) = vec![[0; StatsKind::COUNT]; FAKE_CPUS];
            *self.token_row(*slot) = vec![MapTokenBucket::default(); FAKE_CPUS];
            self.zeroed_slots.push(*slot);
        }
        Ok(())
    }

    fn read_stats(&mut self, slot: usize) -> Result<[u64; StatsKind::COUNT]> {
        let mut counts = [0u64; StatsKind::COUNT];
        for per_cpu in Self::rows_of(&self.stats, slot, [0; StatsKind::COUNT]).iter() {
            for (count, value) in counts.iter_mut().zip(per_cpu) {
                *count += value;
            }
        }
        Ok(counts)
    }

    fn read_global_stats(&mut self) -> Result<[u64; StatsKind::COUNT]> {
        Ok(self.global_stats)
    }

    fn write_containment(&mut self, buffer: u32, plan: &ContainPlan) -> Result<()> {
        self.calls.push("write_containment");
        let mut record = FakeContain {
            cfg: plan.cfg(),
            rows: plan.bucket_rows(),
            ..FakeContain::default()
        };
        for (family, family_plan) in plan.families() {
            let keys = family_plan
                .buckets
                .iter()
                .enumerate()
                .map(|(index, bucket)| (bucket.key, family_plan.bucket_id(index)));
            match family {
                Family::Ipv4 => record.v4_keys.extend(keys),
                Family::Ipv6 => record.v6_keys.extend(keys),
            }
        }
        self.contain[usize::try_from(buffer).expect("a buffer index fits usize")] = Some(record);
        Ok(())
    }

    fn read_contain_stats(&mut self) -> Result<[u64; CONTAIN_STATS_ROWS as usize]> {
        Ok(self.contain_stats)
    }
}

pub(crate) struct ManualClock {
    now: Mutex<Instant>,
    sleeps: Mutex<Vec<Duration>>,
}

impl ManualClock {
    pub(crate) fn new() -> Self {
        Self {
            now: Mutex::new(Instant::now()),
            sleeps: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn advance(&self, by: Duration) {
        *self.now.lock().unwrap() += by;
    }

    pub(crate) fn sleeps(&self) -> Vec<Duration> {
        self.sleeps.lock().unwrap().clone()
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap()
    }

    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            self.sleeps.lock().unwrap().push(duration);
            self.advance(duration);
        })
    }
}
