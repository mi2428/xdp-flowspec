use aya_ebpf::{
    macros::map,
    maps::{Array, HashMap, PerCpuArray, ProgramArray},
};
use flowspec_common::fib::{FsRuleEntry, StatsKind, MAX_RULES, TIER_COUNT};

use crate::engine::ScanState;

pub const RULE_SLOTS: u32 = MAX_RULES as u32;

pub const TIER_SLOTS: u32 = (RULE_SLOTS as usize / TIER_COUNT) as u32;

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
pub static REDIR: HashMap<u32, u32> = HashMap::with_max_entries(RULE_SLOTS, 0);

// One slot per CPU: the entry hook fills it and the interpreter walk reads
// and rewrites it on the same CPU (a bpf_loop walk never migrates).
#[map]
pub static STATE: PerCpuArray<ScanState> = PerCpuArray::with_max_entries(1, 0);

// The tier jump tables: one entry per tier program per hook. The loader
// wires every tier's fd before the entry attaches (an empty slot would
// silently pass traffic past the rest of the walk).
#[map]
pub static TIERS_XDP: ProgramArray = ProgramArray::with_max_entries(TIER_COUNT as u32, 0);

#[map]
pub static TIERS_TC: ProgramArray = ProgramArray::with_max_entries(TIER_COUNT as u32, 0);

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
