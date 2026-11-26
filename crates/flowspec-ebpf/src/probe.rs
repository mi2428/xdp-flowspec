//! Load-only verifier probes for capacity questions.
//!
//! The shipped entry and tier programs double as the capacity probes: load
//! `flowspec_xdp` (parse + tier-0 head) or a tier program
//! (`flowspec_xdp_tierNN`) without attaching it, and the reported
//! `verified_insns` is exactly that piece's verifier cost at the shipped
//! `MAX_RULES` — one VM run per question, no separate probe table. The
//! 0.3.0/0.4.0 study probes (the flat-descriptor walk, the tier feasibility
//! chain) were deleted with their tables once their verdicts were recorded;
//! the numbers live in `.omo/study-1024/`, `.omo/plans/rule-scaling-1024.md`
//! and the memory reference.
//!
//! The containment decomposition spike (`.omo/study-050/candidate-e-design.md`,
//! candidate E', §5) adds one program, `flowspec_probe_contain_v2`: the
//! composed entry a 0.5.0 deployment would attach, and therefore the only
//! program that may gate the spike. It carries the family branch selecting
//! the v4 or the v6 trie by the parsed packet's family, the lookup, the plan,
//! the capped walk over the planned runs, and the fallback tail call into the
//! shipped tier chain, all in one program. The first E' ladder split exactly
//! those pieces across three probes (`flowspec_probe_contain`,
//! `flowspec_probe_contain6`, `flowspec_probe_overflow`), so each verdict
//! measured strictly less than the deliverable; it was rejected
//! (`.omo/study-050/spike-review.md`, blockers 2-4) and is retired here.
//! The probe needs no userspace population: verifier cost does not depend on
//! map contents, so the maps stay empty and the program measures the shape
//! alone.
//!
//! eBPF constraints every program in this crate honours: the carried state is
//! plain scalars in map memory (no `Option` field, no enum packed into a
//! pointer — the shipped E20 failure), no `saturating_mul`/`checked_mul` (a
//! 128-bit product lowers to a `__multi3` helper that does not exist in the
//! eBPF runtime), the `bpf_loop` callback context stays NULL because the
//! measured stack-context variant re-walked the callback per iteration
//! (peak_states 131319 at 64 slots), and every `bpf_tail_call`-ing program is
//! declared with an `int` BTF return via a manual `no_mangle` entry — the
//! kernel's check_btf hardening rejects tail calls from functions whose BTF
//! return is not `int`, and the `#[xdp]` wrapper fixes it at `unsigned int`
//! (measured on kernel 7.2.11: the wrapper form rejected with "tail_call is
//! only allowed in functions that return 'int'", the manual `i32` form
//! loaded).

use core::ffi::c_void;

use aya_ebpf::{
    bindings::{xdp_action, xdp_md},
    helpers::bpf_loop,
    maps::lpm_trie::Key,
    programs::XdpContext,
};
use flowspec_common::wire::Family;

use crate::engine;
use crate::maps::{
    contain_add, rules_for_generation, BUCKETSA, CONTAIN_CANDIDATES, CONTAIN_CAPPED, CONTAIN_CFG,
    CONTAIN_FALLBACKS, LPM4A, LPM6A, MAX_CANDIDATES, MAX_DEPTH, RULE_SLOTS, STATE, TIERS_XDP,
};
use crate::packet::XdpPacket;

/// The "no containing bucket" sentinel: bucket id 0 is a real bucket, so the
/// chain end cannot reuse it — the same reason `parent_plus1` carries a
/// plus-one sentinel one level down (§3.3).
const NO_BUCKET: u32 = u32::MAX;

/// The plan's overflow answer, returned instead of a slot count when either
/// cap is passed. One scalar rather than a multi-field struct: an eBPF
/// subprogram returns in `R0`, and a struct return leaves the caller reading
/// undefined registers (measured on kernel 7.2.11: the earlier three-field
/// return was rejected at the call site with `R2 !read_ok`).
const OVERFLOW: u32 = u32::MAX;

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

/// Measures the packet's candidate list — the containing buckets' runs plus
/// the family's always suffix (§2.2) — and decides the overflow before any
/// rule is evaluated (C4). Returns the number of slots the capped walk will
/// evaluate, or [`OVERFLOW`].
///
/// The pass is reads plus arithmetic only: it fills no per-element candidate
/// list and touches no rule, so an overflowed packet leaves no counter, token
/// charge or collected action behind for the fallback walk to see (§2.5).
/// That is the shape the first E' probe got wrong: its fill copied slot ids
/// one at a time inside a run loop nested in the depth loop, and the verifier
/// paid a state per copy until the program was rejected at the wall
/// (`.omo/study-050/spike-measurements.md` §4). Here each loop is bounded by
/// a constant and holds no inner loop, so the verifier walks at most
/// `MAX_DEPTH` cheap iterations.
#[inline(never)]
fn chain_plan(deepest: u32, suffix_start: u32, suffix_end: u32) -> u32 {
    let mut total: u32 = 0;
    let mut current = deepest;
    for _ in 0..MAX_DEPTH {
        if current == NO_BUCKET {
            break;
        }
        let Some(bucket) = BUCKETSA.get(current) else {
            return OVERFLOW;
        };
        if bucket.count > MAX_CANDIDATES || total > MAX_CANDIDATES - bucket.count {
            return OVERFLOW;
        }
        total += bucket.count;
        current = parent_of(bucket.parent_plus1);
    }
    // A chain that still has a parent after MAX_DEPTH hops overflows even
    // when its rules would fit: the cap covers the chain itself (§2.1).
    if current != NO_BUCKET || suffix_end < suffix_start {
        return OVERFLOW;
    }
    let suffix = suffix_end - suffix_start;
    if suffix > MAX_CANDIDATES || total > MAX_CANDIDATES - suffix {
        return OVERFLOW;
    }
    total + suffix
}

/// One candidate-walk iteration: the walk base was written to the scratch
/// before the loop, so the slot id is that base plus the `bpf_loop` counter —
/// the shipped walk's derivation (`engine::scan_cb` computes
/// `state.tier_base + index`), which the verifier bounds because the counter
/// is bounded by the loop count. Deriving the slot id from map memory
/// instead is the second shape the first E' probe was rejected for
/// (`.omo/study-050/spike-review.md`, blocker 3).
///
/// Returns 0 to continue the walk and 1 to stop — the only values a
/// `bpf_loop` callback may return.
unsafe extern "C" fn contain_scan_cb(index: u64, _ctx: u64) -> u64 {
    // SAFETY: bpf_loop passes the zero-indexed loop counter and the walk
    // count is at most MAX_CANDIDATES, so the u64-to-u32 narrowing is
    // lossless.
    let index = index as u32;
    let Some(state_ptr) = STATE.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: the pointer references the live per-CPU map value; a bpf_loop
    // walk stays in one softirq context, so it never migrates between CPUs.
    let state = unsafe { &mut *state_ptr };
    if state.stop != engine::Stop::Keep {
        return 1;
    }
    let rule_id = state.tier_base + index;
    let Some(rule_ptr) = rules_for_generation(state.generation).get_ptr(rule_id) else {
        return 0;
    };
    // SAFETY: the pointer references the live map value for this rule slot.
    let entry = unsafe { &*rule_ptr };
    if engine::scan_step(rule_id, entry, state) {
        1
    } else {
        0
    }
}

/// Evaluates one run of `count` slots starting at `first`, through the
/// per-CPU scratch base the shipped walk uses, and returns whether the scan
/// is still running (`Stop::Keep`).
///
/// Production verdicts come from the same [`engine::scan_step`] body as the
/// tier walk, so the stop, the collected actions and the counters are the
/// shipped ones (§1.7).
#[inline(never)]
fn walk_run(first: u32, count: u32) -> bool {
    // The bucket run must sit inside the rule table and the plan capped the
    // run length, so both guards hold for a sound table. They are not
    // hygiene: the shipped walk's base is `tier * TIER_SLOTS`, a value the
    // verifier knows exactly, and every key the step derives — the rule
    // slot, the stats row, the token bucket — inherits that bound. A base
    // taken from map memory is unbounded until these two comparisons
    // narrow it, and an unbounded slot id is what made the first E' probe
    // pay a fresh state per candidate (`.omo/study-050/spike-review.md`,
    // blocker 3).
    if first >= RULE_SLOTS || count > MAX_CANDIDATES {
        return false;
    }
    let Some(state_ptr) = STATE.get_ptr_mut(0) else {
        return false;
    };
    // SAFETY: the slot belongs to the current CPU and XDP programs do not
    // preempt each other on the same CPU.
    let state = unsafe { &mut *state_ptr };
    if state.stop != engine::Stop::Keep {
        return false;
    }
    state.tier_base = first;
    // SAFETY: bpf_loop (helper 181) is available to XDP programs on the
    // kernels this data plane targets, the callback is a static function of
    // the same object, and the context stays NULL (see the crate header).
    unsafe {
        bpf_loop(
            count,
            contain_scan_cb as *mut c_void,
            core::ptr::null_mut(),
            0,
        );
    }
    state.stop == engine::Stop::Keep
}

/// Walks the packet's candidate list in §5.1 order: the containing buckets
/// deepest first, each run ascending, then the family's always suffix (§1.7,
/// C7). Every run is one `bpf_loop` over its bucket's slot interval, so no
/// per-element list is materialised anywhere.
///
/// The chain is re-read here rather than carried from the plan: the decision
/// and the walk must see the same generation-pinned buckets, and a carried
/// copy would only add state the verifier has to track.
#[inline(never)]
fn walk_chain(deepest: u32, suffix_start: u32, suffix_end: u32) {
    let mut current = deepest;
    for _ in 0..MAX_DEPTH {
        if current == NO_BUCKET {
            break;
        }
        let Some(bucket) = BUCKETSA.get(current) else {
            return;
        };
        let first = bucket.first;
        let count = bucket.count;
        let parent_plus1 = bucket.parent_plus1;
        if !walk_run(first, count) {
            return;
        }
        current = parent_of(parent_plus1);
    }
    // Only a chain that ended inside MAX_DEPTH reaches the suffix: the
    // suffix follows every containing bucket, so appending it to a truncated
    // chain would evaluate it out of §5.1 order. The plan already bounded
    // this length; the guard keeps the subtraction total.
    if current == NO_BUCKET && suffix_start <= suffix_end {
        let _ = walk_run(suffix_start, suffix_end - suffix_start);
    }
}

/// The composed containment entry: the family branch selecting the v4 or the
/// v6 trie by the parsed packet's family, the lookup, the plan, the capped
/// walk, and the fallback tail call into the shipped tier chain — the whole
/// program a 0.5.0 deployment would attach, measured as one verified graph.
///
/// An overflowed packet evaluates no rule at all: the plan precedes the
/// first `scan_step`, so the tail-called chain walks the packet exactly once
/// (§2.5, C8).
#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_probe_contain_v2(ctx: *mut xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    if !engine::begin(&packet) {
        return xdp_action::XDP_PASS as i32;
    }
    let Some(cfg) = CONTAIN_CFG.get(0) else {
        return xdp_action::XDP_PASS as i32;
    };
    let Some(state_ptr) = STATE.get_ptr(0) else {
        return xdp_action::XDP_PASS as i32;
    };
    // SAFETY: begin() just wrote this CPU's slot; the two reads below are
    // copies, so the borrow ends here.
    let state = unsafe { &*state_ptr };
    let dst = state.parsed.view.dst_addr;
    let family = state.parsed.view.family;
    let (deepest, suffix_start, suffix_end) = match family {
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
            (deepest, cfg.v4_always_start, cfg.v4_family_end)
        }
        Family::Ipv6 => {
            let key = Key::new(128, dst);
            let deepest = match LPM6A.get(&key) {
                Some(bucket) => *bucket,
                None => NO_BUCKET,
            };
            (deepest, cfg.v6_always_start, cfg.v6_family_end)
        }
    };
    let total = chain_plan(deepest, suffix_start, suffix_end);
    if total == OVERFLOW {
        contain_add(CONTAIN_FALLBACKS, 1);
        // SAFETY: a tail call never returns on success; on failure control
        // falls through to the verdict, which is the shipped entry's own
        // fail-open contract. The loader wires every tier before an entry
        // attaches, so an empty slot is a startup bug, and nothing was
        // evaluated here for the fallback walk to double-count.
        unsafe {
            let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 0);
        }
    } else {
        contain_add(CONTAIN_CAPPED, 1);
        contain_add(CONTAIN_CANDIDATES, u64::from(total));
        walk_chain(deepest, suffix_start, suffix_end);
    }
    engine::finish(&packet);
    crate::map_xdp_i32(engine::hook_verdict())
}
