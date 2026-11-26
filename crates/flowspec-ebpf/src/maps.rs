use aya_ebpf::{
    macros::map,
    maps::{Array, HashMap, PerCpuArray, ProgramArray},
};
use flowspec_common::fib::{FsRuleEntry, StatsKind, CHUNK_COUNT, MAX_RULES};

use crate::engine::ChunkState;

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
pub static REDIR: HashMap<u32, u32> = HashMap::with_max_entries(64, 0);

// One slot per CPU: the entry hook fills it and the chunk chain reads and
// rewrites it on the same CPU (a tail-call chain never migrates).
#[map]
pub static STATE: PerCpuArray<ChunkState> = PerCpuArray::with_max_entries(1, 0);

// The chunk jump tables: one entry per chunk program per hook.
#[map]
pub static CHUNKS_XDP: ProgramArray = ProgramArray::with_max_entries(CHUNK_COUNT as u32, 0);

#[map]
pub static CHUNKS_TC: ProgramArray = ProgramArray::with_max_entries(CHUNK_COUNT as u32, 0);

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

pub fn read_state() -> Option<ChunkState> {
    STATE.get(0).copied()
}

pub fn write_state(state: &ChunkState) {
    if let Some(slot) = STATE.get_ptr_mut(0) {
        // SAFETY: the slot belongs to the current CPU and XDP/TC programs do
        // not preempt each other on the same CPU.
        unsafe {
            *slot = *state;
        }
    }
}

pub fn selected_rules() -> &'static Array<FsRuleEntry> {
    // E16: ACTIVE only selects a table. The agent publishes a rule set by
    // writing the inactive table, sleeping ~200 ms (store/mod.rs) and then
    // flipping this value; the sleep is a torn-read HEURISTIC, not a kernel
    // ordering guarantee — a packet-side reader suspended across it can
    // still observe a half-written FsRuleEntry, while XDP/TC runs are
    // microsecond-scale, so packet input alone cannot reach the window.
    let generation = ACTIVE.get(0).copied().unwrap_or(0);
    if generation & 1 == 0 {
        &RULES0
    } else {
        &RULES1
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
