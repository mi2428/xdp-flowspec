use anyhow::{anyhow, Context, Result};
use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{Array, HashMap, MapError, PerCpuArray, PerCpuValues};
use aya::util::nr_cpus;
use aya::{Ebpf, Pod};
use flowspec_common::fib::{
    Bucket, ContainCfg, FsRuleEntry, StatsKind, CONTAIN_STATS_ROWS, MAP_ACTIVE, MAP_BUCKETSA,
    MAP_BUCKETSB, MAP_CONTAIN_CFG, MAP_CONTAIN_STATS, MAP_LPM4A, MAP_LPM4B, MAP_LPM6A, MAP_LPM6B,
    MAP_REDIR, MAP_RULES0, MAP_RULES1, MAP_STATS, MAP_TOKENS, MAX_RULES,
};

use crate::contain::{stale_keys, ContainPlan, FamilyPlan, PrefixKey};
use crate::store::{FibBackend, SlotMove};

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

/// Mirror of the eBPF-side `TokenBucket` (maps.rs) for copying a slot's
/// per-CPU buckets to another slot at commit, and for zeroing them.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct MapTokenBucket {
    pub(crate) last_ns: u64,
    pub(crate) tokens: u64,
}

// SAFETY: `#[repr(C)]` over two `u64`s; every bit pattern is a valid value.
unsafe impl Pod for MapTokenBucket {}

// SAFETY: `#[repr(transparent)]` over the shared contract's `#[repr(C)]` struct
// of four `u32`s: no pointers, no `Drop`, every bit pattern valid.
unsafe impl Pod for MapBucket {}

/// The containment tables' value layouts are the shared contract's; `Pod` is a
/// foreign trait, so each needs a local wrapper around it.
#[repr(transparent)]
#[derive(Clone, Copy)]
struct MapBucket(Bucket);

#[repr(transparent)]
#[derive(Clone, Copy)]
struct MapContainCfg(ContainCfg);

// SAFETY: as `MapBucket`: a `#[repr(C)]` struct of six `u32`s.
unsafe impl Pod for MapContainCfg {}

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

    fn migrate_rule_state(&mut self, moves: &[SlotMove]) -> Result<()> {
        AyaFib::migrate_rule_state(self, moves)
    }

    fn write_containment(&mut self, buffer: u32, plan: &ContainPlan) -> Result<()> {
        sync_trie::<[u8; 4]>(
            &mut self.bpf,
            paired_name(buffer, MAP_LPM4A, MAP_LPM4B),
            &plan.v4,
        )?;
        sync_trie::<[u8; 16]>(
            &mut self.bpf,
            paired_name(buffer, MAP_LPM6A, MAP_LPM6B),
            &plan.v6,
        )?;
        write_buckets(
            &mut self.bpf,
            paired_name(buffer, MAP_BUCKETSA, MAP_BUCKETSB),
            &plan.bucket_rows(),
        )?;
        write_contain_cfg(&mut self.bpf, buffer, plan.cfg())
    }

    fn read_contain_stats(&mut self) -> Result<[u64; CONTAIN_STATS_ROWS as usize]> {
        let map = self
            .bpf
            .map_mut(MAP_CONTAIN_STATS)
            .ok_or_else(|| anyhow!("the eBPF object has no {MAP_CONTAIN_STATS} map"))?;
        let stats: PerCpuArray<_, u64> = PerCpuArray::try_from(map)
            .with_context(|| format!("{MAP_CONTAIN_STATS} is not a u64 array"))?;
        let mut counts = [0u64; CONTAIN_STATS_ROWS as usize];
        for (row, count) in counts.iter_mut().enumerate() {
            let row = u32::try_from(row).context("containment row index exceeds u32")?;
            let values = stats
                .get(&row, 0)
                .with_context(|| format!("reading {MAP_CONTAIN_STATS}[{row}]"))?;
            *count = values.iter().copied().sum();
        }
        Ok(counts)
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
    fn migrate_rule_state(&mut self, moves: &[SlotMove]) -> Result<()> {
        if moves.is_empty() {
            return Ok(());
        }
        let kinds = stats_stride()?;

        let map = self
            .bpf
            .map_mut(MAP_STATS)
            .ok_or_else(|| anyhow!("the eBPF object has no {MAP_STATS} map"))?;
        let mut stats: PerCpuArray<_, u64> = PerCpuArray::try_from(map)
            .with_context(|| format!("{MAP_STATS} is not a u64 array"))?;
        // Read every source row before writing any destination: inserting a
        // rule shifts a run of later slots by one, so the destination of one
        // move is the source of the next, and a rule can even trade slots
        // with another.
        let mut rows: Vec<(u32, Vec<PerCpuValues<u64>>)> = Vec::with_capacity(moves.len());
        for mv in moves {
            let from = u32::try_from(mv.from).context("stats slot index exceeds u32")?;
            let mut values = Vec::with_capacity(StatsKind::COUNT);
            for kind in 0..kinds {
                let index = from
                    .checked_mul(kinds)
                    .and_then(|base| base.checked_add(kind))
                    .context("stats map index overflow")?;
                values.push(
                    stats
                        .get(&index, 0)
                        .with_context(|| format!("reading {MAP_STATS}[{index}]"))?,
                );
            }
            let to = u32::try_from(mv.to).context("stats slot index exceeds u32")?;
            rows.push((to, values));
        }
        for (to, values) in rows {
            for (kind, value) in values.into_iter().enumerate() {
                let kind = u32::try_from(kind).context("stats kind index exceeds u32")?;
                let index = to
                    .checked_mul(kinds)
                    .and_then(|base| base.checked_add(kind))
                    .context("stats map index overflow")?;
                stats
                    .set(index, value, 0)
                    .with_context(|| format!("writing {MAP_STATS}[{index}]"))?;
            }
        }

        let map = self
            .bpf
            .map_mut(MAP_TOKENS)
            .ok_or_else(|| anyhow!("the eBPF object has no {MAP_TOKENS} map"))?;
        let mut tokens: PerCpuArray<_, MapTokenBucket> = PerCpuArray::try_from(map)
            .with_context(|| format!("{MAP_TOKENS} is not a token-bucket array"))?;
        let mut buckets: Vec<(u32, PerCpuValues<MapTokenBucket>)> = Vec::with_capacity(moves.len());
        for mv in moves {
            let from = u32::try_from(mv.from).context("token slot index exceeds u32")?;
            let bucket = tokens
                .get(&from, 0)
                .with_context(|| format!("reading {MAP_TOKENS}[{from}]"))?;
            let to = u32::try_from(mv.to).context("token slot index exceeds u32")?;
            buckets.push((to, bucket));
        }
        for (to, bucket) in buckets {
            tokens
                .set(to, bucket, 0)
                .with_context(|| format!("writing {MAP_TOKENS}[{to}]"))?;
        }
        Ok(())
    }

    fn zero_rule_state(&mut self, slots: &[usize]) -> Result<()> {
        if slots.is_empty() {
            return Ok(());
        }
        let cpus = usize::try_from(nr_cpus().map_err(|(_, err)| anyhow!(err))?.get())
            .context("reading the CPU count")?;

        // STATS/TOKENS are indexed by slot, not by rule id: only a slot that
        // received a rule with no published state may be reset, otherwise a
        // commit would re-grant rate-limit buckets and wipe the counters of
        // rules that carried over (E6). The global row (slot MAX_RULES) is
        // left alone: it stays cumulative since daemon start while per-rule
        // rows are per publication.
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

fn paired_name(buffer: u32, first: &'static str, second: &'static str) -> &'static str {
    if buffer == 0 {
        first
    } else {
        second
    }
}

/// The trie's address width: the kernel derives the trie's `max_prefixlen` from
/// the key's data width, which is why the two families never share a tree.
trait TrieAddress: Pod + Copy {
    fn from_key(key: &PrefixKey) -> Self;
    fn into_pattern(self) -> [u8; 16];
}

impl TrieAddress for [u8; 4] {
    fn from_key(key: &PrefixKey) -> Self {
        key.v4_data()
    }

    fn into_pattern(self) -> [u8; 16] {
        let mut pattern = [0u8; 16];
        pattern[..4].copy_from_slice(&self);
        pattern
    }
}

impl TrieAddress for [u8; 16] {
    fn from_key(key: &PrefixKey) -> Self {
        key.pattern
    }

    fn into_pattern(self) -> [u8; 16] {
        self
    }
}

/// Publishes one generation's trie for one family: the keys the trie holds and
/// this plan does not name are removed first, then the plan's keys are written
/// with their bucket ids.
///
/// The removal pass reads the trie itself, not a record kept in the agent: a
/// reused pin can hold a crashed process's commit, and a key left behind points
/// at a bucket id that now denotes another prefix (C2).
fn sync_trie<K: TrieAddress>(bpf: &mut Ebpf, name: &str, plan: &FamilyPlan) -> Result<()> {
    let existing: Vec<PrefixKey> = {
        let map = bpf
            .map(name)
            .ok_or_else(|| anyhow!("the eBPF object has no {name} map"))?;
        let trie: LpmTrie<_, K, u32> =
            LpmTrie::try_from(map).with_context(|| format!("{name} is not a prefix trie"))?;
        let mut existing = Vec::new();
        for key in trie.keys() {
            let key = key.with_context(|| format!("reading the keys of {name}"))?;
            existing.push(PrefixKey {
                len: u8::try_from(key.prefix_len())
                    .with_context(|| format!("a {name} key is longer than 255 bits"))?,
                pattern: key.data().into_pattern(),
            });
        }
        existing
    };
    let map = bpf
        .map_mut(name)
        .ok_or_else(|| anyhow!("the eBPF object has no {name} map"))?;
    let mut trie: LpmTrie<_, K, u32> =
        LpmTrie::try_from(map).with_context(|| format!("{name} is not a prefix trie"))?;
    for key in stale_keys(&existing, plan) {
        let entry = Key::new(u32::from(key.len), K::from_key(&key));
        match trie.remove(&entry) {
            Ok(()) | Err(MapError::KeyNotFound) => {}
            Err(err) => {
                return Err(err).with_context(|| format!("removing {name} prefix /{}", key.len))
            }
        }
    }
    for (index, bucket) in plan.buckets.iter().enumerate() {
        let id = plan.bucket_id(index);
        let key = Key::new(u32::from(bucket.key.len), K::from_key(&bucket.key));
        trie.insert(&key, &id, 0)
            .with_context(|| format!("writing {name} bucket {id}"))?;
    }
    Ok(())
}

fn write_buckets(bpf: &mut Ebpf, name: &str, rows: &[Bucket]) -> Result<()> {
    let map = bpf
        .map_mut(name)
        .ok_or_else(|| anyhow!("the eBPF object has no {name} map"))?;
    let mut buckets: Array<_, MapBucket> =
        Array::try_from(map).with_context(|| format!("{name} does not hold bucket rows"))?;
    for (id, row) in rows.iter().enumerate() {
        let id = u32::try_from(id).context("bucket count exceeds u32")?;
        buckets
            .set(id, &MapBucket(*row), 0)
            .with_context(|| format!("writing {name}[{id}]"))?;
    }
    Ok(())
}

fn write_contain_cfg(bpf: &mut Ebpf, buffer: u32, cfg: ContainCfg) -> Result<()> {
    let map = bpf
        .map_mut(MAP_CONTAIN_CFG)
        .ok_or_else(|| anyhow!("the eBPF object has no {MAP_CONTAIN_CFG} map"))?;
    let mut table: Array<_, MapContainCfg> = Array::try_from(map)
        .with_context(|| format!("{MAP_CONTAIN_CFG} does not hold boundary rows"))?;
    table
        .set(buffer, &MapContainCfg(cfg), 0)
        .with_context(|| format!("writing {MAP_CONTAIN_CFG}[{buffer}]"))
}
