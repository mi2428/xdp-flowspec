use aya_ebpf::{
    macros::map,
    maps::{Array, HashMap, LpmTrie, PerCpuArray, ProgramArray},
};
use flowspec_common::fib::{
    FsRuleEntry, StatsKind, CONTAIN_STATS_ROWS, MAX_CONTAIN_CANDIDATES, MAX_CONTAIN_DEPTH,
    MAX_RULES, TIER_COUNT,
};
use flowspec_common::wire::RD_LEN;

// The two containment value layouts are the shared contract's, so the control
// plane that populates them reads and writes exactly these bytes.
pub use flowspec_common::fib::{Bucket, ContainCfg};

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

// The route distinguishers each published rule enforces, one value per slot per
// rule buffer: `buffer * RULE_SLOTS + slot` belongs to the rule at that slot of
// that generation, so the table follows the same generation discipline as the
// rule buffers it describes. The entry has no room for this (an FsRuleEntry
// carries only what the walk matches, and the RD decides nothing on the data
// plane), and it is userspace-only state no program reads, so this is the one
// place a restarted agent can find out which VPNs a pinned rule polices.
//
// Changing this value's shape or count changes a pinned map: bump the layout
// stamp's version beside the other pins with it, or a restart fails to reopen
// the map instead of parking the set.

/// The most route distinguishers one published rule keeps across a restart.
/// The entries past the count travel zeroed, so a rule that binds more than this
/// is truncated at the pin (a restart then loses the excess, which is the state
/// a pin set from before this table had for every RD).
pub const MAX_RULE_RDS: usize = 8;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RuleRds {
    /// Number of used entries in `rds`; 0 for a SAFI-133 rule.
    pub count: u32,
    /// The coverage in binding order: the first frames the dumped NLRI.
    pub rds: [[u8; RD_LEN]; MAX_RULE_RDS],
}

#[map]
pub static RULE_RDS: Array<RuleRds> = Array::with_max_entries(2 * RULE_SLOTS, 0);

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

// The containment decomposition, candidate E' of
// `.omo/study-050/candidate-e-design.md`: two generations, A and B, with the
// generation pinned at entry selecting the trie, the bucket table and the
// config row together with the rule table, so one commit cannot tear a packet
// across two bucket layouts. The shipped entry walks the packet's candidates
// through these tables and tail-calls the stored tier chain only when the
// candidates exceed the cap; the agent populates them per commit (§3.4).

// One cap over the candidate list as a whole, and one over the parent
// chain: a packet past either takes the whole-or-nothing fallback into the
// shipped tier chain (§2.1). Both numbers live in the shared contract so the
// control plane warns at commit against the same cap the data plane enforces.
pub const MAX_CANDIDATES: u32 = MAX_CONTAIN_CANDIDATES;

pub const MAX_DEPTH: u32 = MAX_CONTAIN_DEPTH;

// Two tries, not one: a v4 `/0` node in a 16-octet-key trie matches every v6
// lookup, so a shared tree would leak the wrong family's bucket into the
// chain and break C3 (§3.2).
#[map]
pub static LPM4A: LpmTrie<[u8; 4], u32> = LpmTrie::with_max_entries(RULE_SLOTS, 0);

#[map]
pub static LPM4B: LpmTrie<[u8; 4], u32> = LpmTrie::with_max_entries(RULE_SLOTS, 0);

#[map]
pub static LPM6A: LpmTrie<[u8; 16], u32> = LpmTrie::with_max_entries(RULE_SLOTS, 0);

#[map]
pub static LPM6B: LpmTrie<[u8; 16], u32> = LpmTrie::with_max_entries(RULE_SLOTS, 0);

#[map]
pub static BUCKETSA: Array<Bucket> = Array::with_max_entries(RULE_SLOTS, 0);

#[map]
pub static BUCKETSB: Array<Bucket> = Array::with_max_entries(RULE_SLOTS, 0);

#[map]
pub static CONTAIN_CFG: Array<ContainCfg> = Array::with_max_entries(2, 0);

/// One planned run of the candidate walk: a containing bucket's slot
/// interval, or the family's always suffix, plus where it starts in the
/// packet's candidate index space — so one walk step resolves its rule slot
/// from the run alone and no per-element slot list is ever built (§2.2).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Run {
    /// First slot of the run.
    pub first: u32,
    /// Number of slots in the run.
    pub count: u32,
    /// Candidate index this run starts at: the sum of the counts before it.
    pub start: u32,
}

// The most runs one packet can walk: one per chain level plus the suffix.
pub const MAX_RUNS: u32 = MAX_DEPTH + 1;

// The plan's runs: rebuilt inside the packet's own softirq context, so per
// CPU rather than per generation, like STATE.
#[map]
pub static RUNS: PerCpuArray<Run> = PerCpuArray::with_max_entries(MAX_RUNS, 0);

// How many candidates this packet's plan covers. The walk runs the fixed
// candidate cap and stops here, so a stale run from an earlier packet can
// never resolve a candidate index (see `contain_scan_cb`).
#[map]
pub static PLANNED: PerCpuArray<u32> = PerCpuArray::with_max_entries(1, 0);

// CONTAIN_STATS rows, read by QA and by the operator (the row indices are the
// shared contract's).
pub use flowspec_common::fib::{
    CONTAIN_ROW_CANDIDATES as CONTAIN_CANDIDATES, CONTAIN_ROW_CAPPED as CONTAIN_CAPPED,
    CONTAIN_ROW_FALLBACKS as CONTAIN_FALLBACKS,
};

#[map]
pub static CONTAIN_STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(CONTAIN_STATS_ROWS, 0);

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

/// Advances one `CONTAIN_STATS` row on the current CPU by `value`: the rows
/// count capped walks, fallbacks and the candidate total that produced them.
pub fn contain_add(row: u32, value: u64) {
    if let Some(counter) = CONTAIN_STATS.get_ptr_mut(row) {
        // SAFETY: the slot belongs to the current CPU and XDP/TC programs do
        // not preempt each other on the same CPU.
        unsafe {
            *counter = (*counter).wrapping_add(value);
        }
    }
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
