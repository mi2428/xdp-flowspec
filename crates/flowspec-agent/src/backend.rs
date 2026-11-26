use anyhow::{anyhow, Context, Result};
use aya::maps::{Array, HashMap, PerCpuArray, PerCpuValues};
use aya::util::nr_cpus;
use aya::{Ebpf, Pod};
use flowspec_common::fib::{
    FsRuleEntry, StatsKind, MAP_ACTIVE, MAP_REDIR, MAP_RULES0, MAP_RULES1, MAP_STATS, MAP_TOKENS,
    MAX_RULES,
};

use crate::store::FibBackend;

/// `Pod` is a foreign trait, so map values need a local wrapper around the
/// shared `FsRuleEntry` layout.
#[repr(transparent)]
#[derive(Clone, Copy)]
struct MapRuleEntry(FsRuleEntry);

// SAFETY: `#[repr(transparent)]` over `FsRuleEntry`, which is `#[repr(C)]` and
// holds only integer/float scalars and arrays: no pointers, no `Drop`, and
// every bit pattern is a valid value, so moving map bytes in and out of this
// type cannot violate a validity invariant. Padding bytes are never read as a
// value on either side; only the named fields are.
unsafe impl Pod for MapRuleEntry {}

/// Mirror of the eBPF-side `TokenBucket` (maps.rs) for zeroing a slot's
/// per-CPU buckets at commit.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MapTokenBucket {
    last_ns: u64,
    tokens: u64,
}

// SAFETY: `#[repr(C)]` over two `u64`s; every bit pattern is a valid value.
unsafe impl Pod for MapTokenBucket {}

pub(crate) struct AyaFib {
    bpf: Ebpf,
}

impl AyaFib {
    pub(crate) fn new(bpf: Ebpf) -> Self {
        Self { bpf }
    }
}

impl FibBackend for AyaFib {
    fn active_index(&mut self) -> Result<u32> {
        let map = self
            .bpf
            .map_mut(MAP_ACTIVE)
            .ok_or_else(|| anyhow!("the eBPF object has no {MAP_ACTIVE} map"))?;
        let active: Array<_, u32> =
            Array::try_from(map).with_context(|| format!("{MAP_ACTIVE} is not a u32 array"))?;
        active.get(&0, 0).context("reading ACTIVE")
    }

    fn write_rules(&mut self, buffer: u32, entries: &[FsRuleEntry]) -> Result<()> {
        let name = match buffer {
            0 => MAP_RULES0,
            1 => MAP_RULES1,
            other => return Err(anyhow!("no rule buffer {other}")),
        };
        let map = self
            .bpf
            .map_mut(name)
            .ok_or_else(|| anyhow!("the eBPF object has no {name} map"))?;
        let mut rules: Array<_, MapRuleEntry> = Array::try_from(map)
            .with_context(|| format!("{name} does not hold FsRuleEntry values"))?;

        for (slot, entry) in entries.iter().enumerate() {
            let slot = u32::try_from(slot).context("rule slot index exceeds u32")?;
            rules
                .set(slot, &MapRuleEntry(*entry), 0)
                .with_context(|| format!("writing {name}[{slot}]"))?;
        }
        for slot in entries.len()..MAX_RULES {
            let slot = u32::try_from(slot).context("rule slot index exceeds u32")?;
            rules
                .set(slot, &MapRuleEntry(FsRuleEntry::EMPTY), 0)
                .with_context(|| format!("clearing {name}[{slot}]"))?;
        }
        // STATS/TOKENS are NOT touched here: this buffer is still retired and
        // the ACTIVE set keeps running with its counters and token buckets.
        // The store resets only the slots whose entry changed, after the flip.
        Ok(())
    }

    fn flip_active(&mut self, buffer: u32) -> Result<()> {
        let map = self
            .bpf
            .map_mut(MAP_ACTIVE)
            .ok_or_else(|| anyhow!("the eBPF object has no {MAP_ACTIVE} map"))?;
        let mut active: Array<_, u32> =
            Array::try_from(map).with_context(|| format!("{MAP_ACTIVE} is not a u32 array"))?;
        active.set(0, &buffer, 0).context("writing ACTIVE")
    }

    fn write_redirects(&mut self, entries: &[(u32, u32)]) -> Result<()> {
        let map = self
            .bpf
            .map_mut(MAP_REDIR)
            .ok_or_else(|| anyhow!("the eBPF object has no {MAP_REDIR} map"))?;
        let mut redir: HashMap<_, u32, u32> =
            HashMap::try_from(map).with_context(|| format!("{MAP_REDIR} is not a u32 hash map"))?;
        for (id, ifindex) in entries {
            redir
                .insert(id, ifindex, 0)
                .with_context(|| format!("writing {MAP_REDIR}[{id}]"))?;
        }
        Ok(())
    }

    fn zero_rule_state(&mut self, slots: &[usize]) -> Result<()> {
        AyaFib::zero_rule_state(self, slots)
    }

    fn remove_redirects(&mut self, ids: &[u32]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let map = self
            .bpf
            .map_mut(MAP_REDIR)
            .ok_or_else(|| anyhow!("the eBPF object has no {MAP_REDIR} map"))?;
        let mut redir: HashMap<_, u32, u32> =
            HashMap::try_from(map).with_context(|| format!("{MAP_REDIR} is not a u32 hash map"))?;
        for id in ids {
            match redir.remove(id) {
                Ok(_) => {}
                Err(aya::maps::MapError::KeyNotFound) => {}
                Err(err) => return Err(err).with_context(|| format!("removing {MAP_REDIR}[{id}]")),
            }
        }
        Ok(())
    }

    fn read_stats(&mut self, slot: usize) -> Result<[u64; StatsKind::COUNT]> {
        let slot = u32::try_from(slot).context("stats slot index exceeds u32")?;
        let base = slot
            .checked_mul(stats_stride()?)
            .context("stats map index overflow")?;
        self.read_stats_at(base)
    }

    fn read_global_stats(&mut self) -> Result<[u64; StatsKind::COUNT]> {
        let base = u32::try_from(MAX_RULES)
            .context("rule slot count exceeds u32")?
            .checked_mul(stats_stride()?)
            .context("stats map index overflow")?;
        self.read_stats_at(base)
    }
}

impl AyaFib {
    fn zero_rule_state(&mut self, slots: &[usize]) -> Result<()> {
        if slots.is_empty() {
            return Ok(());
        }
        let cpus = usize::try_from(nr_cpus().map_err(|(_, err)| anyhow!(err))?.get())
            .context("reading the CPU count")?;

        // STATS/TOKENS are indexed by slot, not by rule id: only a slot whose
        // entry changed may be reset, otherwise a commit would re-grant every
        // rate-limit bucket and wipe the counters of unchanged rules (E6).
        // The global row (slot MAX_RULES) is left alone: it stays cumulative
        // since daemon start while per-rule rows are per publication.
        let map = self
            .bpf
            .map_mut(MAP_STATS)
            .ok_or_else(|| anyhow!("the eBPF object has no {MAP_STATS} map"))?;
        let mut stats: PerCpuArray<_, u64> = PerCpuArray::try_from(map)
            .with_context(|| format!("{MAP_STATS} is not a u64 array"))?;
        for slot in slots {
            let slot = u32::try_from(*slot).context("stats slot index exceeds u32")?;
            for kind in 0..u32::from(StatsKind::COUNT as u8) {
                let zero =
                    PerCpuValues::try_from(vec![0u64; cpus]).context("zeroed per-CPU row")?;
                stats
                    .set(slot * StatsKind::COUNT as u32 + kind, zero, 0)
                    .with_context(|| format!("clearing {MAP_STATS}[{slot}]"))?;
            }
        }

        let map = self
            .bpf
            .map_mut(MAP_TOKENS)
            .ok_or_else(|| anyhow!("the eBPF object has no {MAP_TOKENS} map"))?;
        let mut tokens: PerCpuArray<_, MapTokenBucket> = PerCpuArray::try_from(map)
            .with_context(|| format!("{MAP_TOKENS} is not a token-bucket array"))?;
        for slot in slots {
            let slot = u32::try_from(*slot).context("token slot index exceeds u32")?;
            let zero = PerCpuValues::try_from(vec![MapTokenBucket::default(); cpus])
                .context("zeroed per-CPU bucket")?;
            tokens
                .set(slot, zero, 0)
                .with_context(|| format!("clearing {MAP_TOKENS}[{slot}]"))?;
        }
        Ok(())
    }

    fn read_stats_at(&mut self, base: u32) -> Result<[u64; StatsKind::COUNT]> {
        let map = self
            .bpf
            .map_mut(MAP_STATS)
            .ok_or_else(|| anyhow!("the eBPF object has no {MAP_STATS} map"))?;
        let stats: PerCpuArray<_, u64> = PerCpuArray::try_from(map)
            .with_context(|| format!("{MAP_STATS} is not a u64 array"))?;

        let mut counts = [0u64; StatsKind::COUNT];
        for (kind, count) in counts.iter_mut().enumerate() {
            let kind = u32::try_from(kind).context("stats kind index exceeds u32")?;
            let index = base.checked_add(kind).context("stats map index overflow")?;
            let values = stats
                .get(&index, 0)
                .with_context(|| format!("reading {MAP_STATS}[{index}]"))?;
            *count = values.iter().copied().sum();
        }
        Ok(counts)
    }
}

fn stats_stride() -> Result<u32> {
    u32::try_from(StatsKind::COUNT).context("stats kind count exceeds u32")
}
