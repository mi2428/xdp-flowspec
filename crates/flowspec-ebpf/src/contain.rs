//! The containment decomposition's data-plane half (candidate E' of
//! `.omo/study-050/candidate-e-design.md` §2-3), shared by the shipped XDP and
//! TC entries and by the load-only probes.
//!
//! A rule whose first component is a destination prefix with offset 0 cannot
//! match a packet outside that prefix, so the packets' rules are partitioned by
//! destination-prefix containment: the LPM lookup returns the deepest bucket
//! that contains the destination, the bucket's `parent_plus1` link walks up the
//! containing ancestors, and each bucket is one contiguous run of the
//! family-major sorted table. Walking the runs deepest first and then the
//! family's always suffix (the rules the trie never holds) reproduces the
//! RFC 8955 §5.1 order restricted to the packet's matching set, and the three
//! costs — the lookup, the bounded chain, the capped walk — do not scale with
//! the populated rule count (§1, §2).
//!
//! The pass decides overflow before the first rule is evaluated (C4): a packet
//! whose candidates exceed [`MAX_CANDIDATES`] or whose chain exceeds
//! [`MAX_DEPTH`] has evaluated nothing, so the caller tail-calls the shipped
//! tier chain — the full walk — and no rule is ever evaluated twice (§2.5).
//!
//! Constraints every program here honours (measured on kernel 7.2.11, see the
//! crate's probe header): the carried state is plain scalars in map memory (no
//! `Option` field, no enum packed into a pointer), no `saturating_mul` /
//! `checked_mul` (a 128-bit product lowers to a `__multi3` helper the eBPF
//! runtime lacks), the `bpf_loop` callback context stays NULL (the measured
//! stack-context variant re-walked the callback per iteration, peak_states
//! 131319 at 64 slots), and the tail call stays in the program-level entry —
//! check_btf inspects the BTF return type of the function carrying it.

use core::ffi::c_void;

use aya_ebpf::{helpers::bpf_loop, maps::lpm_trie::Key};
use flowspec_common::wire::Family;

use crate::engine;
use crate::maps::{
    contain_add, rules_for_generation, Bucket, BUCKETSA, BUCKETSB, CONTAIN_CANDIDATES,
    CONTAIN_CAPPED, CONTAIN_CFG, CONTAIN_FALLBACKS, LPM4A, LPM4B, LPM6A, LPM6B, MAX_CANDIDATES,
    MAX_DEPTH, MAX_RUNS, PLANNED, RUNS, STATE,
};
use crate::packet::PktIo;

/// The "no containing bucket" sentinel: bucket id 0 is a real bucket, so the
/// chain end cannot reuse it — the same reason `parent_plus1` carries a
/// plus-one sentinel one level down (§3.3).
pub(crate) const NO_BUCKET: u32 = u32::MAX;

/// The plan's overflow answer, returned instead of a slot count when either
/// cap is passed. One scalar rather than a multi-field struct: an eBPF
/// subprogram returns in `R0`, and a struct return leaves the caller reading
/// undefined registers (measured on kernel 7.2.11: the earlier three-field
/// return was rejected at the call site with `R2 !read_ok`).
pub(crate) const OVERFLOW: u32 = u32::MAX;

/// How the entry should finish the packet: the walk covered the candidates,
/// the candidate set overflowed (the caller tail-calls the shipped chain), or
/// the parser could not attribute the packet at all.
pub enum ContainOutcome {
    /// The parse rejected the packet (or a map row was missing): pass it
    /// unfiltered without consulting the scratch, as the shipped entries do.
    BeginFailed,
    /// The candidates fit the cap and the capped walk already ran; the caller
    /// applies the pending mark and maps the verdict.
    Walked,
    /// The candidates overflowed the cap and nothing was evaluated; the caller
    /// tail-calls the shipped tier chain.
    Overflow,
}

/// The next bucket on the chain from a `parent_plus1` field: the plus-one
/// sentinel keeps bucket id 0 usable and makes a zero-valued bucket end the
/// chain instead of looping (§3.3).
#[inline(always)]
fn parent_of(parent_plus1: u32) -> u32 {
    if parent_plus1 == 0 {
        NO_BUCKET
    } else {
        parent_plus1 - 1
    }
}

/// Records one planned run at `index`: the bucket's slot interval and where
/// it starts in the packet's candidate index space.
#[inline(never)]
fn write_run(index: u32, first: u32, count: u32, start: u32) {
    if let Some(slot) = RUNS.get_ptr_mut(index) {
        // SAFETY: the array is this CPU's scratch, written inside the
        // packet's own softirq context.
        unsafe {
            *slot = crate::maps::Run {
                first,
                count,
                start,
            };
        }
    }
}

/// The bucket table a plan reads: the plan's only generation-dependent
/// access (§3.5 of `.omo/study-050/candidate-e-design.md`).
///
/// The two implementors are zero-sized markers rather than values, so the plan
/// stays one function in source while each instantiation is its own body
/// referencing its own map. That is the duplication the generation pairing
/// costs: the generation pinned at entry selects the bucket table, and the
/// verifier then explores one plan graph per table.
pub(crate) trait BucketTable {
    fn bucket(id: u32) -> Option<Bucket>;
}

pub struct GenA;

pub struct GenB;

impl BucketTable for GenA {
    #[inline(always)]
    fn bucket(id: u32) -> Option<Bucket> {
        BUCKETSA.get(id).copied()
    }
}

impl BucketTable for GenB {
    #[inline(always)]
    fn bucket(id: u32) -> Option<Bucket> {
        BUCKETSB.get(id).copied()
    }
}

/// Plans the packet's candidate set — the containing buckets' runs deepest
/// first, then the family's always suffix (§2.2) — and decides the overflow
/// before any rule is evaluated (C4). Returns the candidate count, or
/// [`OVERFLOW`], and records one run per bucket, so the walk needs no
/// per-element slot list.
///
/// The pass is reads plus one metadata store per run: it touches no rule and
/// evaluates nothing, so an overflowed packet leaves no counter, token charge
/// or collected action behind for the fallback walk to see (§2.5). That is
/// the shape the first E' probe got wrong: its fill copied slot ids one at a
/// time inside a run loop nested in the depth loop, and the verifier paid a
/// state per copy until the program was rejected at the wall
/// (`.omo/study-050/spike-measurements.md` §4). Here each loop is bounded by
/// a constant and holds no inner loop, and the measured non-walk half of the
/// composed entry is 104,551 processed instructions.
#[inline(never)]
pub(crate) fn plan_chain<T: BucketTable>(deepest: u32, suffix_start: u32, suffix_end: u32) -> u32 {
    let mut total: u32 = 0;
    let mut runs: u32 = 0;
    let mut current = deepest;
    for _ in 0..MAX_DEPTH {
        if current == NO_BUCKET {
            break;
        }
        let Some(bucket) = T::bucket(current) else {
            return OVERFLOW;
        };
        let count = bucket.count;
        if count > MAX_CANDIDATES || total > MAX_CANDIDATES - count {
            return OVERFLOW;
        }
        write_run(runs, bucket.first, count, total);
        total += count;
        runs += 1;
        current = parent_of(bucket.parent_plus1);
    }
    // A chain that still has a parent after MAX_DEPTH hops overflows even
    // when its rules would fit: the cap covers the chain itself (§2.1).
    if current != NO_BUCKET || suffix_end < suffix_start {
        return OVERFLOW;
    }
    // The family's always suffix is one more run of the same flat list: no
    // offset-0-prefix rule can interleave with it (§1.6).
    let suffix = suffix_end - suffix_start;
    if suffix > MAX_CANDIDATES || total > MAX_CANDIDATES - suffix {
        return OVERFLOW;
    }
    write_run(runs, suffix_start, suffix, total);
    let planned = total + suffix;
    if let Some(slot) = PLANNED.get_ptr_mut(0) {
        // SAFETY: the entry is this CPU's scratch, written inside the
        // packet's own softirq context.
        unsafe {
            *slot = planned;
        }
    }
    planned
}

/// One candidate-walk iteration: the candidate index selects the planned run
/// and the slot id is that run's base plus the index inside the run, so the
/// rule slot is a bounded sum rather than a slot id read back out of map
/// memory — the derivation the shipped walk proves boundable
/// (`.omo/study-050/spike-review.md`, blocker 3). The per-rule body is the
/// shipped [`engine::scan_step`], so the stop, the collected actions and the
/// counters are the shipped ones (§1.7).
///
/// Returns 0 to continue the walk and 1 to stop — the only values a
/// `bpf_loop` callback may return.
pub(crate) unsafe extern "C" fn contain_scan_cb(index: u64, _ctx: u64) -> u64 {
    // SAFETY: bpf_loop passes the zero-indexed loop counter and the loop
    // count is MAX_CANDIDATES, so the u64-to-u32 narrowing is lossless.
    let index = index as u32;
    // The loop runs the fixed candidate cap, so the tail of the space is
    // past this packet's plan and ends the walk. RUNS is per-packet scratch:
    // an index beyond the plan could otherwise resolve against a previous
    // packet's runs.
    let planned = match PLANNED.get(0) {
        Some(planned) => *planned,
        None => return 1,
    };
    if index >= planned {
        return 1;
    }
    let Some(state_ptr) = STATE.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: the pointer references the live per-CPU map value; a bpf_loop
    // walk stays in one softirq context, so it never migrates between CPUs.
    let state = unsafe { &mut *state_ptr };
    if state.stop != engine::Stop::Keep {
        return 1;
    }
    // The runs are in walk order and tile the planned index space, so the
    // first one whose interval covers the index owns it. MAX_RUNS bounds the
    // search: a missing run stops the walk instead of scanning the table.
    let mut k = 0;
    for _ in 0..MAX_RUNS {
        let Some(run) = RUNS.get(k) else {
            return 1;
        };
        let first = run.first;
        let count = run.count;
        let start = run.start;
        if index < start.wrapping_add(count) {
            let rule_id = first + (index - start);
            let Some(rule_ptr) = rules_for_generation(state.generation).get_ptr(rule_id) else {
                return 0;
            };
            // SAFETY: the pointer references the live map value for this
            // rule slot.
            let entry = unsafe { &*rule_ptr };
            return if engine::scan_step(rule_id, entry, state) {
                1
            } else {
                0
            };
        }
        k += 1;
    }
    1
}

/// The containment entry's routing half, shared by the shipped XDP and TC
/// entries and by [`crate::probe::flowspec_probe_contain_paired`]: parse,
/// pin the generation, read the family's boundaries, look the destination up
/// in that generation's trie, plan the candidate runs, and either decide the
/// overflow or run the capped walk over the planned runs.
///
/// The generation pair is a branch at entry rather than a second map read:
/// `state.generation` was pinned by [`engine::begin`] from ACTIVE, so the
/// trie, the bucket table and the config row are the same commit's, and the
/// rule slots the walk reads resolve through the same pinned generation.
///
/// The walk is one `bpf_loop` with a constant count, and that is load-bearing
/// rather than cosmetic: a per-bucket loop gives the verifier one callback
/// bundle per bucket, and a count taken from the plan leaves the callback's
/// counter unbounded. Measured on kernel 7.2.11, the per-bucket shape reaches
/// the 1,000,000-instruction wall and the variable-count shape does the same,
/// while the composed entry verifies at ~773k — the constant count plus the
/// `planned` guard keeps the counter's range known, which is what the shipped
/// walk's `bpf_loop(TIER_SLOTS, ..)` relies on too.
///
/// The body is inlined into the entry rather than left as a callee: measured on
/// kernel 7.2.11, the same graph behind one call boundary verified at 831,856
/// processed instructions where the inline shape verifies at ~772,829, and that
/// 59k is more than the 27,171 the 800,000 guard has left.
#[inline(always)]
pub fn contain_walk<P: PktIo>(io: &P) -> ContainOutcome {
    if !engine::begin(io) {
        return ContainOutcome::BeginFailed;
    }
    let Some(state_ptr) = STATE.get_ptr(0) else {
        return ContainOutcome::BeginFailed;
    };
    // SAFETY: begin() just wrote this CPU's slot; the reads below are copies,
    // so the borrow ends here.
    let state = unsafe { &*state_ptr };
    let generation = state.generation;
    let dst = state.parsed.view.dst_addr;
    let family = state.parsed.view.family;
    // The config is one two-row table rather than a paired map (§3.5), so the
    // pin indexes it instead of branching between two symbols.
    let Some(cfg) = CONTAIN_CFG.get(generation & 1) else {
        return ContainOutcome::BeginFailed;
    };
    let total = if generation & 1 == 0 {
        match family {
            Family::Ipv4 => {
                // The key's data width is what fixes the address width the
                // kernel derives, so a 32-bit lookup can only answer with a
                // prefix of at most 32 bits and the two families never share a
                // tree (§3.2). The key is the parsed destination rather than a
                // fixed pattern: the verifier's cost is content-independent.
                let key = Key::new(32, [dst[0], dst[1], dst[2], dst[3]]);
                let deepest = match LPM4A.get(&key) {
                    Some(bucket) => *bucket,
                    None => NO_BUCKET,
                };
                plan_chain::<GenA>(deepest, cfg.v4_always_start, cfg.v4_family_end)
            }
            Family::Ipv6 => {
                let key = Key::new(128, dst);
                let deepest = match LPM6A.get(&key) {
                    Some(bucket) => *bucket,
                    None => NO_BUCKET,
                };
                plan_chain::<GenA>(deepest, cfg.v6_always_start, cfg.v6_family_end)
            }
        }
    } else {
        match family {
            Family::Ipv4 => {
                let key = Key::new(32, [dst[0], dst[1], dst[2], dst[3]]);
                let deepest = match LPM4B.get(&key) {
                    Some(bucket) => *bucket,
                    None => NO_BUCKET,
                };
                plan_chain::<GenB>(deepest, cfg.v4_always_start, cfg.v4_family_end)
            }
            Family::Ipv6 => {
                let key = Key::new(128, dst);
                let deepest = match LPM6B.get(&key) {
                    Some(bucket) => *bucket,
                    None => NO_BUCKET,
                };
                plan_chain::<GenB>(deepest, cfg.v6_always_start, cfg.v6_family_end)
            }
        }
    };
    if total == OVERFLOW {
        contain_add(CONTAIN_FALLBACKS, 1);
        return ContainOutcome::Overflow;
    }
    contain_add(CONTAIN_CAPPED, 1);
    contain_add(CONTAIN_CANDIDATES, u64::from(total));
    // SAFETY: bpf_loop (helper 181) is available to XDP and TC programs on the
    // kernels this data plane targets, the callback is a static function of
    // the same object, and the context stays NULL (see the module header).
    unsafe {
        bpf_loop(
            MAX_CANDIDATES,
            contain_scan_cb as *mut c_void,
            core::ptr::null_mut(),
            0,
        );
    }
    ContainOutcome::Walked
}
