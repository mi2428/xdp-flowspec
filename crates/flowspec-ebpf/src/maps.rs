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

// Verifier-probe tables (E-exp1 in .omo/plans/rule-scaling-1024.md). They
// carry no production data: the probe programs that read them are never
// attached, and the shipped programs never touch them. The entry count is
// the 0.3.0 target so a probe measures the verifier cost of exactly that
// scan length.
pub const PROBE_INTERP_ENTRIES: u32 = 1024;

/// Constant the trivial interpreter probe compares each table word against.
pub const PROBE_TRIVIAL_WORD: u16 = 0x464c;

/// Descriptor kind [`ProbeRule::kind`] for a terminal drop: the walk stops
/// at this rule and records the stop in [`ProbeScratch`]. Any other value is
/// a match with no outcome (the walk counts it and continues unless the
/// terminal bit is CLEAR).
pub const PROBE_RULE_DROP: u8 = 1;

// One compact per-rule descriptor for the flat interpreter probe: the
// shipped match inputs (destination prefix /32 and destination port), a drop
// marker and the terminal bit, flattened to 8 bytes so the walk's per-entry
// stack frame stays empty. A full FsRuleEntry would drag the component/action
// arrays through every callback frame (512 B BPF stack cap).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProbeRule {
    /// Destination IPv4 address in network byte order.
    pub addr: u32,
    /// Destination port; 0 matches any located transport header.
    pub dport: u16,
    /// [`PROBE_RULE_DROP`] for a terminal drop; 0 for a match with no
    /// outcome.
    pub kind: u8,
    /// Terminal bit (TA_TERMINAL): 0 stops the scan at this rule (RFC 8955
    /// §7.3), 1 lets the walk continue.
    pub terminal: u8,
}

// Packet facts and scan flags of the flat interpreter probe. They live in
// map memory, not in a bpf_loop callback context: the measured stack-ctx
// variant re-walked the callback per iteration (peak_states 131319 at 64
// slots), so this probe exists to measure the map-memory variant.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProbeScratch {
    /// Destination IPv4 octets in network order (PacketView.dst_addr[..4]).
    pub dst: [u8; 4],
    /// Destination port, meaningful only when `l4_ok` is 1.
    pub dport: u16,
    /// 1 when the transport header was located (PacketView.l4_ok).
    pub l4_ok: u8,
    /// 1 when any descriptor matched.
    pub matched: u8,
    /// 1 when a terminal-CLEAR or terminal-drop descriptor stopped the walk.
    pub stop: u8,
}

#[map]
pub static PROBE_WORDS: PerCpuArray<u16> = PerCpuArray::with_max_entries(PROBE_INTERP_ENTRIES, 0);

#[map]
pub static PROBE_RULES: PerCpuArray<ProbeRule> =
    PerCpuArray::with_max_entries(PROBE_INTERP_ENTRIES, 0);

#[map]
pub static PROBE_COUNTER: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[map]
pub static PROBE_SCRATCH: PerCpuArray<ProbeScratch> = PerCpuArray::with_max_entries(1, 0);

/// Rule slots the real-evaluator probe walks: the 0.3.0 target count.
pub const PROBE_FS_ENTRIES: u32 = 1024;

// The M1 probe table (Q1 in `.omo/evidence/rule-scaling-1024-code-review.md`):
// the shipped 168 B [`FsRuleEntry`] layout at the target count, kept apart
// from `RULES0`/`RULES1` because the shipped chunk chain is sized by
// `MAX_RULES` and must not change. Load-only like the other `PROBE_*` tables:
// nothing is ever written to it and no attached program reads it.
#[map]
pub static PROBE_FS: Array<FsRuleEntry> = Array::with_max_entries(PROBE_FS_ENTRIES, 0);

/// Bytes of the map-resident stand-in packet the real-evaluator probe's
/// action path rewrites. A `bpf_loop` callback cannot carry the `xdp_md`
/// context, so `apply_dscp` has no live packet to store into; see
/// `probe::ProbeIo`.
pub const PROBE_PKT_BYTES: u32 = 64;

#[map]
pub static PROBE_PKT: PerCpuArray<u8> = PerCpuArray::with_max_entries(PROBE_PKT_BYTES, 0);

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
