use aya_ebpf::{
    macros::map,
    maps::{Array, HashMap, PerCpuArray, ProgramArray},
};
use flowspec_common::fib::{FsRuleEntry, StatsKind, MAX_RULES};

use crate::engine::ScanState;

pub const RULE_SLOTS: u32 = MAX_RULES as u32;

pub const STATS_STRIDE: u32 = StatsKind::COUNT as u32;

// Per-rule rows occupy [0, GLOBAL_STATS_BASE); the trailing StatsKind row
// holds the global (no-match) counters so no rule slot can collide with it.
pub const GLOBAL_STATS_BASE: u32 = RULE_SLOTS * STATS_STRIDE;

pub const STATS_SLOTS: u32 = GLOBAL_STATS_BASE + STATS_STRIDE;

#[map]
pub static RULES0: Array<FsRuleEntry> = Array::with_max_entries(RULE_SLOTS, 0);

#[map]
pub static RULES1: Array<FsRuleEntry> = Array::with_max_entries(RULE_SLOTS, 0);

#[map]
pub static ACTIVE: Array<u32> = Array::with_max_entries(1, 0);

#[map]
pub static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(STATS_SLOTS, 0);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TokenBucket {
    pub last_ns: u64,
    pub tokens: u64,
}

#[map]
pub static TOKENS: PerCpuArray<TokenBucket> = PerCpuArray::with_max_entries(RULE_SLOTS, 0);

#[map]
pub static REDIR: HashMap<u32, u32> = HashMap::with_max_entries(1024, 0);

// One slot per CPU: the entry hook fills it and the interpreter walk reads
// and rewrites it on the same CPU (a bpf_loop walk never migrates).
#[map]
pub static STATE: PerCpuArray<ScanState> = PerCpuArray::with_max_entries(1, 0);

/// Rule slots one tier probe program walks: the shipped per-program count,
/// so a tier's verifier cost is directly comparable with the single-tier
/// capacity probe's measured 437,581 at the same walk length.
pub const PROBE_TIER_SLOTS: u32 = 1024;

/// Rule slots the tier probes share: the two tiers of
/// [`PROBE_TIER_SLOTS`] that the 0.4.0 construction would split one walk
/// across.
pub const PROBE_FS_ENTRIES: u32 = PROBE_TIER_SLOTS * 2;

// The tier probe table (0.4.0 feasibility): the shipped 168 B
// [`FsRuleEntry`] layout at twice the shipped count, so each tier program
// walks a full-size slice at a const offset. Kept apart from
// `RULES0`/`RULES1` because the shipped walk is sized by `MAX_RULES` and
// must not change. Load-only: nothing writes it and no attached program
// reads it.
#[map]
pub static PROBE_FS: Array<FsRuleEntry> = Array::with_max_entries(PROBE_FS_ENTRIES, 0);

// The tier jump table: slot 0 is `flowspec_probe_tier0`, slot 1 is
// `flowspec_probe_tier1`. Load-only like the other `PROBE_*` maps: the
// verifier does not resolve tail-call targets at load time, so an empty
// table is exactly the state the load-only spike measures.
#[map]
pub static PROBE_TIERS: ProgramArray = ProgramArray::with_max_entries(2, 0);

pub fn active_generation() -> u32 {
    ACTIVE.get(0).copied().unwrap_or(0)
}

pub fn rules_for_generation(generation: u32) -> &'static Array<FsRuleEntry> {
    if generation & 1 == 0 {
        &RULES0
    } else {
        &RULES1
    }
}

pub fn read_state() -> Option<ScanState> {
    STATE.get(0).copied()
}

pub fn write_state(state: &ScanState) {
    if let Some(slot) = STATE.get_ptr_mut(0) {
        // SAFETY: the slot belongs to the current CPU and XDP/TC programs do
        // not preempt each other on the same CPU.
        unsafe {
            *slot = *state;
        }
    }
}

pub fn bump(rule_id: u32, kind: StatsKind) {
    bump_at(rule_id * STATS_STRIDE + u32::from(kind.as_u8()));
}

pub fn bump_global(kind: StatsKind) {
    bump_at(GLOBAL_STATS_BASE + u32::from(kind.as_u8()));
}

fn bump_at(index: u32) {
    if let Some(counter) = STATS.get_ptr_mut(index) {
        // SAFETY: the slot belongs to the current CPU and XDP/TC programs do
        // not preempt each other on the same CPU.
        unsafe {
            *counter = (*counter).wrapping_add(1);
        }
    }
}
