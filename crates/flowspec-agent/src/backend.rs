use anyhow::{anyhow, bail, Context, Result};
use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{Array, HashMap, MapError, PerCpuArray, PerCpuValues};
use aya::util::nr_cpus;
use aya::{Ebpf, Pod};
use flowspec_common::fib::{
    Bucket, ContainCfg, FsRuleEntry, StatsKind, CONTAIN_STATS_ROWS, MAP_ACTIVE, MAP_BUCKETSA,
    MAP_BUCKETSB, MAP_CONTAIN_CFG, MAP_CONTAIN_STATS, MAP_LPM4A, MAP_LPM4B, MAP_LPM6A, MAP_LPM6B,
    MAP_REDIR, MAP_RULES0, MAP_RULES1, MAP_STATS, MAP_TOKENS, MAX_RULES,
};
use flowspec_common::wire::{Rd, RD_LEN};

use crate::contain::{stale_keys, warn_containment_limits, ContainPlan, FamilyPlan, PrefixKey};
use crate::store::{validate_pinned, FibBackend, SlotMove};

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

/// The pinned map holding every published rule's route distinguisher coverage,
/// declared in the eBPF object (`maps.rs`) but read and written only from here.
///
/// The name lives on this side as well as on the ELF's: aya resolves a map by
/// the name its static carries, and the agent must name the map whether it is
/// adopting a pinned image or writing a commit.
pub(crate) const MAP_RULE_RDS: &str = "RULE_RDS";

/// The most route distinguishers one rule keeps across a restart. Mirror of the
/// eBPF-side `MAX_RULE_RDS` (maps.rs): aya refuses a map whose value size is not
/// the one this struct has, so a build that disagrees with its own ELF fails the
/// load instead of silently truncating coverage.
const MAX_RULE_RDS: usize = 8;

/// One published slot's route distinguisher coverage.
///
/// Mirror of the eBPF-side `RuleRds` (maps.rs). The RDs travel as their RFC 4364
/// §4.2 octets: the shared `Rd` is an enum over the three encodings, and the pin
/// holds the wire form both sides already agree on.
#[repr(C)]
#[derive(Clone, Copy)]
struct MapRuleRds {
    /// Number of used entries in `rds`.
    count: u32,
    /// The coverage in binding order.
    rds: [[u8; RD_LEN]; MAX_RULE_RDS],
}

// SAFETY: `#[repr(C)]` over a `u32` and an array of byte arrays: no pointers,
// no `Drop`, and every bit pattern is a valid value.
unsafe impl Pod for MapRuleRds {}

// The value aya checks against the pinned map's value size: a build whose eBPF
// side disagrees fails the load naming this table.
const _: () = assert!(core::mem::size_of::<MapRuleRds>() == 4 + RD_LEN * MAX_RULE_RDS);

impl MapRuleRds {
    /// The value one rule's coverage occupies in the table.
    fn from_coverage(coverage: &[Rd]) -> Self {
        let mut value = MapRuleRds {
            count: 0,
            rds: [[0u8; RD_LEN]; MAX_RULE_RDS],
        };
        for (slot, rd) in coverage.iter().take(MAX_RULE_RDS).enumerate() {
            // RD::write into an eight-octet buffer cannot be short
            let _ = rd.write(&mut value.rds[slot]);
        }
        value.count = u32::try_from(coverage.len().min(MAX_RULE_RDS)).expect("the RD cap fits u32");
        if coverage.len() > MAX_RULE_RDS {
            tracing::warn!(
                bound = coverage.len(),
                kept = MAX_RULE_RDS,
                "a rule enforces more route distinguishers than the pinned table holds; a restart keeps only the first ones"
            );
        }
        value
    }

    /// The coverage this value holds, or the reason it is not a value this
    /// agent writes.
    fn coverage(&self, key: u32) -> Result<Vec<Rd>> {
        let count = usize::try_from(self.count).unwrap_or(usize::MAX);
        if count > MAX_RULE_RDS {
            bail!(
                "{MAP_RULE_RDS}[{key}] claims {count} route distinguishers but the table holds {MAX_RULE_RDS}"
            );
        }
        let mut coverage = Vec::with_capacity(count);
        for octets in &self.rds[..count] {
            coverage.push(Rd::parse(octets).with_context(|| {
                format!("{MAP_RULE_RDS}[{key}] holds an unreadable route distinguisher")
            })?);
        }
        Ok(coverage)
    }
}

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
        active_index(&mut self.bpf)
    }

    fn write_rules(&mut self, buffer: u32, entries: &[FsRuleEntry]) -> Result<()> {
        let name = rule_buffer_name(buffer)?;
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

    fn write_rule_rds(&mut self, buffer: u32, rds: &[Vec<Rd>]) -> Result<()> {
        let map = self
            .bpf
            .map_mut(MAP_RULE_RDS)
            .ok_or_else(|| anyhow!("the eBPF object has no {MAP_RULE_RDS} map"))?;
        let mut table: Array<_, MapRuleRds> = Array::try_from(map)
            .with_context(|| format!("{MAP_RULE_RDS} does not hold RD coverage values"))?;
        let base = buffer
            .checked_mul(rule_slots()?)
            .context("RD slot index overflow")?;
        for (slot, coverage) in rds.iter().enumerate() {
            let slot = u32::try_from(slot).context("rule slot index exceeds u32")?;
            let key = base.checked_add(slot).context("RD slot index overflow")?;
            table
                .set(key, &MapRuleRds::from_coverage(coverage), 0)
                .with_context(|| format!("writing {MAP_RULE_RDS}[{key}]"))?;
        }
        // The slots past the published run keep whatever this buffer held
        // last: adoption reads exactly the run the rule buffer publishes, so
        // they are never paired with a rule.
        Ok(())
    }

    fn read_rule_rds(&mut self, count: usize) -> Result<Vec<Vec<Rd>>> {
        let active = active_index(&mut self.bpf)?;
        let map = self
            .bpf
            .map_mut(MAP_RULE_RDS)
            .ok_or_else(|| anyhow!("the eBPF object has no {MAP_RULE_RDS} map"))?;
        let table: Array<_, MapRuleRds> = Array::try_from(map)
            .with_context(|| format!("{MAP_RULE_RDS} does not hold RD coverage values"))?;
        let base = active
            .checked_mul(rule_slots()?)
            .context("RD slot index overflow")?;
        let mut coverage = Vec::with_capacity(count);
        for slot in 0..count {
            let slot = u32::try_from(slot).context("rule slot index exceeds u32")?;
            let key = base.checked_add(slot).context("RD slot index overflow")?;
            let value = table
                .get(&key, 0)
                .with_context(|| format!("reading {MAP_RULE_RDS}[{key}]"))?;
            coverage.push(value.coverage(key)?);
        }
        Ok(coverage)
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
        publish_containment(&mut self.bpf, buffer, plan)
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

/// One rule buffer's slot count, the stride between the two generations in the
/// RD table (`buffer * slots + slot`).
fn rule_slots() -> Result<u32> {
    u32::try_from(MAX_RULES).context("rule slot count exceeds u32")
}

/// The rule set a previous process published into the pinned maps, read back at
/// startup before anything attaches (see [`reconcile_pinned`]).
pub(crate) struct PinnedImage {
    /// The ACTIVE buffer's entries, in published (slot) order.
    pub(crate) entries: Vec<FsRuleEntry>,
    /// Every REDIR entry the maps hold: redirect id -> egress ifindex.
    pub(crate) redirects: Vec<(u32, u32)>,
}

/// Read the pinned rule set back and rebuild both buffers' containment tables
/// from their own slots.
///
/// A release that adds maps to the pin set hands the next restart a rule table
/// full of published rules and the new maps created empty. The containment maps
/// joined the set in 0.6.0, so an in-place 0.5.0 upgrade reopens the six
/// rule-table pins and creates `LPM4A/B`, `LPM6A/B`, `BUCKETSA/B` and
/// `CONTAIN_CFG` fresh: `CONTAIN_CFG[active]` is all zeros, every trie is empty,
/// `plan_chain` plans no candidate, and every packet passes while the rule
/// table still holds the policy and the agent reports itself up.
///
/// The tables are a pure function of the published entries
/// ([`ContainPlan::from_slots`], the same derivation a commit runs), so the
/// reconcile re-derives them from the read-back instead of trusting a memory of
/// the previous process. The ACTIVE buffer is what the walk reads the instant an
/// interface attaches, so it is rebuilt strictly: a buffer that cannot be read
/// back (a gapped rule buffer among them, refused by [`read_rules`]), or that
/// holds entries this agent could not have written, is an error
/// and the caller refuses to start. When its tables already are the ones its
/// slots imply — an ordinary 0.6.0 restart — the writes are idempotent, because
/// the plan carries the same buckets and boundaries the previous commit derived.
///
/// The retired buffer is rebuilt leniently. Nothing serves it until a commit
/// rewrites it wholesale under its grace window, and a commit interrupted
/// between removing a retired redirect id and rewriting the buffer leaves an
/// entry that still names the removed id: refusing over that state would take a
/// correctly enforcing data plane down.
pub(crate) fn reconcile_pinned(bpf: &mut Ebpf) -> Result<PinnedImage> {
    let active = active_index(bpf)?;
    let retired = match active {
        0 => 1,
        _ => 0,
    };
    let redirects = read_redirects(bpf)?;
    let entries = read_rules(bpf, active)?;
    validate_pinned(&entries, &redirects)
        .with_context(|| format!("the pinned {} buffer", rules_name(active)))?;

    let plan = ContainPlan::from_slots(&entries);
    publish_containment(bpf, active, &plan).with_context(|| {
        format!(
            "rebuilding the containment tables of {}",
            rules_name(active)
        )
    })?;
    warn_containment_limits(&plan);

    match read_rules(bpf, retired) {
        Ok(retired_entries) => {
            let retired_plan = ContainPlan::from_slots(&retired_entries);
            if let Err(err) = publish_containment(bpf, retired, &retired_plan) {
                tracing::warn!(
                    %err,
                    buffer = rules_name(retired),
                    "cannot rebuild the retired generation's containment tables; the next commit overwrites them"
                );
            }
        }
        Err(err) => tracing::warn!(
            %err,
            buffer = rules_name(retired),
            "cannot read the retired rule buffer; the next commit overwrites it"
        ),
    }
    Ok(PinnedImage { entries, redirects })
}

/// The rule buffer `ACTIVE` names: the generation the walk reads.
fn active_index(bpf: &mut Ebpf) -> Result<u32> {
    let map = bpf
        .map_mut(MAP_ACTIVE)
        .ok_or_else(|| anyhow!("the eBPF object has no {MAP_ACTIVE} map"))?;
    let active: Array<_, u32> =
        Array::try_from(map).with_context(|| format!("{MAP_ACTIVE} is not a u32 array"))?;
    active.get(&0, 0).context("reading ACTIVE")
}

fn rule_buffer_name(buffer: u32) -> Result<&'static str> {
    match buffer {
        0 => Ok(MAP_RULES0),
        1 => Ok(MAP_RULES1),
        other => Err(anyhow!("no rule buffer {other}")),
    }
}

/// The map name of `buffer`, for error messages that name what was read.
fn rules_name(buffer: u32) -> &'static str {
    if buffer == 0 {
        MAP_RULES0
    } else {
        MAP_RULES1
    }
}

/// One rule buffer's published entries: the contiguous run of enabled slots a
/// commit writes from slot 0, its tail cleared to [`FsRuleEntry::EMPTY`].
///
/// The whole buffer is read, because the tail is how a gap shows itself: see
/// [`published_run`], which refuses a run that continues past one. The retired
/// buffer's read is already lenient — [`reconcile_pinned`] warns and leaves that
/// generation's containment tables to the next commit — so the refusal decides
/// the ACTIVE read, which the caller refuses to start on.
fn read_rules(bpf: &mut Ebpf, buffer: u32) -> Result<Vec<FsRuleEntry>> {
    let name = rule_buffer_name(buffer)?;
    let map = bpf
        .map_mut(name)
        .ok_or_else(|| anyhow!("the eBPF object has no {name} map"))?;
    let rules: Array<_, MapRuleEntry> =
        Array::try_from(map).with_context(|| format!("{name} does not hold FsRuleEntry values"))?;
    let slots = (0..MAX_RULES).map(|slot| -> Result<FsRuleEntry> {
        let slot = u32::try_from(slot).context("rule slot index exceeds u32")?;
        Ok(rules
            .get(&slot, 0)
            .with_context(|| format!("reading {name}[{slot}]"))?
            .0)
    });
    published_run(name, slots)
}

/// The one run of enabled slots a commit writes at the head of a rule buffer,
/// given the buffer's slots in slot order.
///
/// A commit writes the run and then clears every slot after it to
/// [`FsRuleEntry::EMPTY`], so a disabled slot ends the published set. An enabled
/// slot past a disabled one is therefore not a buffer this agent writes: the run
/// before the gap is a strict prefix of the set the buffer holds, so reading up
/// to the gap hands [`validate_pinned`] a contiguous run that passes while the
/// containment tables are rebuilt from fewer rules than the walk's own buffer
/// carries, and every rule past the gap is dropped without a word. The read
/// therefore scans the whole buffer and refuses, naming the enabled slot and the
/// gap. A tail that stays empty is the ordinary buffer — full, empty or
/// retired — and still reads back as its run.
fn published_run(
    name: &str,
    slots: impl IntoIterator<Item = Result<FsRuleEntry>>,
) -> Result<Vec<FsRuleEntry>> {
    let mut entries = Vec::new();
    let mut gap = None;
    for (slot, entry) in slots.into_iter().enumerate() {
        let entry = entry.with_context(|| format!("reading {name}[{slot}]"))?;
        if entry.enabled == 0 {
            gap.get_or_insert(slot);
            continue;
        }
        if let Some(gap) = gap {
            return Err(anyhow!(
                "{name} holds an enabled rule in slot {slot} after the disabled slot {gap}: the rule buffer is not one contiguous run"
            ));
        }
        entries.push(entry);
    }
    Ok(entries)
}

/// Every REDIR entry the map holds: the id a rule's redirect action names and
/// the egress ifindex a commit programmed for it.
fn read_redirects(bpf: &mut Ebpf) -> Result<Vec<(u32, u32)>> {
    let map = bpf
        .map_mut(MAP_REDIR)
        .ok_or_else(|| anyhow!("the eBPF object has no {MAP_REDIR} map"))?;
    let redir: HashMap<_, u32, u32> =
        HashMap::try_from(map).with_context(|| format!("{MAP_REDIR} is not a u32 hash map"))?;
    let mut entries = Vec::new();
    for key in redir.keys() {
        let id = key.with_context(|| format!("reading a {MAP_REDIR} key"))?;
        let ifindex = redir
            .get(&id, 0)
            .with_context(|| format!("reading {MAP_REDIR}[{id}]"))?;
        entries.push((id, ifindex));
    }
    entries.sort_unstable();
    Ok(entries)
}

/// Write one generation's containment tables: the tries, the bucket rows and
/// the boundaries row. Shared by the commit and the startup reconcile so both
/// publish a generation the same way.
fn publish_containment(bpf: &mut Ebpf, buffer: u32, plan: &ContainPlan) -> Result<()> {
    sync_trie::<[u8; 4]>(bpf, paired_name(buffer, MAP_LPM4A, MAP_LPM4B), &plan.v4)?;
    sync_trie::<[u8; 16]>(bpf, paired_name(buffer, MAP_LPM6A, MAP_LPM6B), &plan.v6)?;
    write_buckets(
        bpf,
        paired_name(buffer, MAP_BUCKETSA, MAP_BUCKETSB),
        &plan.bucket_rows(),
    )?;
    write_contain_cfg(bpf, buffer, plan.cfg())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled() -> FsRuleEntry {
        FsRuleEntry {
            enabled: 1,
            ..FsRuleEntry::EMPTY
        }
    }

    fn slots(entries: &[FsRuleEntry]) -> impl IntoIterator<Item = Result<FsRuleEntry>> + '_ {
        entries.iter().copied().map(Ok)
    }

    #[test]
    fn a_run_that_continues_past_a_gap_is_refused() {
        let buffer = [enabled(), FsRuleEntry::EMPTY, enabled()];

        let err = published_run(MAP_RULES0, slots(&buffer)).unwrap_err();
        let message = format!("{err}");
        assert!(
            message.contains("slot 2") && message.contains("slot 1"),
            "the refusal must name the enabled slot past the gap and the gap: {message}"
        );
    }

    #[test]
    fn a_run_whose_tail_is_empty_is_the_published_set() {
        let buffer = [enabled(), enabled(), FsRuleEntry::EMPTY, FsRuleEntry::EMPTY];

        let entries = published_run(MAP_RULES1, slots(&buffer)).unwrap();
        assert_eq!(entries.len(), 2, "the run ends at the first empty slot");
    }

    #[test]
    fn an_empty_buffer_holds_no_rules() {
        let buffer = [FsRuleEntry::EMPTY, FsRuleEntry::EMPTY];

        assert!(published_run(MAP_RULES0, slots(&buffer))
            .unwrap()
            .is_empty());
    }
}
