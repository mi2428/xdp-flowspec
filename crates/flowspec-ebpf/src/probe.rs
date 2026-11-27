//! Load-only verifier probes for capacity questions.
//!
//! The shipped entry and tier programs double as the capacity probes: load
//! `flowspec_xdp` (the containment entry, parse + lookup + capped walk) or a
//! tier program (`flowspec_xdp_tierNN`) without attaching it, and the reported
//! `verified_insns` is exactly that piece's verifier cost at the shipped
//! `MAX_RULES` — one VM run per question, no separate probe table. The
//! 0.3.0/0.4.0 study probes (the flat-descriptor walk, the tier feasibility
//! chain) were deleted with their tables once their verdicts were recorded;
//! the numbers live in `.omo/study-1024/`, `.omo/plans/rule-scaling-1024.md`
//! and the memory reference.
//!
//! The containment decomposition (`.omo/study-050/candidate-e-design.md`,
//! candidate E') is now the shipped entry's walk, so the program that gates it
//! is `flowspec_xdp` itself; [`flowspec_probe_contain_paired`] is its
//! measurement twin, carrying the identical call graph at its own ELF position
//! so the number can be re-taken without touching the attach path.
//! [`flowspec_probe_contain_v2`] and [`flowspec_tc_contain_v2`] are the
//! generation-A-only controls of the 0.5.0 spike and the 0.6.0 Phase A batch;
//! they stay so those recorded comparisons remain reproducible. The first E'
//! ladder split the composition across three probes (`flowspec_probe_contain`,
//! `flowspec_probe_contain6`, `flowspec_probe_overflow`), so each verdict
//! measured strictly less than the deliverable; it was rejected
//! (`.omo/study-050/spike-review.md`, blockers 2-4) and is retired here.
//! The probes need no userspace population: verifier cost does not depend on
//! map contents, so the maps stay empty and the program measures the shape
//! alone.
//!
//! The 0.6.0 Phase A chain (`.omo/plans/060-candidates.md`, P0-1 and P0-2)
//! added four load-only probes, one question each:
//!
//! - `flowspec_probe_tier01_const` (H-A): the walk-only tier-1 shape with the
//!   slot base baked in as a compile-time constant, so the callback stops
//!   reading `state.tier_base` out of the per-CPU map on every iteration. If
//!   that map round-trip is the walk's cost this probe loads far below
//!   `flowspec_xdp_tier01`; if it is not, it loads at the same ~661k and the
//!   hypothesis is refuted.
//! - `flowspec_xdp_tier01_copy` (H-B): the shipped tier-1 entry duplicated at
//!   a second ELF position over the identical call graph, so the two loads
//!   price the same program twice; different processed-instruction counts
//!   mean the exploration is position-sensitive.
//! - `flowspec_probe_contain_paired`: the generation-paired containment entry
//!   the review's Note 10 priced as the worst case, now the shipped shape and
//!   kept as its measurement twin.
//! - `flowspec_tc_contain_v2`: the same composed entry as a TC classifier,
//!   the TC-side twin the review owes.
//!
//! The 0.6.0 same-walk DSCP candidate (a)
//! (`.omo/study-050/dscp-remeasure.md`) adds
//! [`flowspec_probe_dscp_marked`]: the containment entry's twin whose walk
//! step consults the pending mark instead of the parse-time TOS.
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
    bindings::{xdp_action, xdp_md, TC_ACT_OK},
    helpers::bpf_loop,
    maps::lpm_trie::Key,
    programs::{TcContext, XdpContext},
};
use flowspec_common::wire::Family;

use crate::contain::{self, ContainOutcome};
use crate::engine;
use crate::maps::{
    contain_add, rules_for_generation, CONTAIN_CANDIDATES, CONTAIN_CAPPED, CONTAIN_CFG,
    CONTAIN_FALLBACKS, LPM4A, LPM6A, MAX_CANDIDATES, STATE, TIERS_TC, TIERS_XDP, TIER_SLOTS,
};
use crate::packet::{TcPacket, XdpPacket};

/// The generation-A composed containment entry: the family branch selecting the
/// v4 or the v6 trie by the parsed packet's family, the lookup, the plan, the
/// capped walk, and the fallback tail call into the shipped tier chain,
/// measured as one verified graph.
///
/// Generation A only: this is the unpaired control the 0.6.0 Phase A batch
/// measured next to the paired shape, and it stays in the tree so that
/// comparison remains reproducible. The shipped entries run the paired shape
/// ([contain::contain_walk]); nothing attaches this one.
///
/// An overflowed packet evaluates no rule at all: the plan precedes the first
/// `scan_step`, so the tail-called chain walks the packet exactly once (§2.5,
/// C8).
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
                None => contain::NO_BUCKET,
            };
            (deepest, cfg.v4_always_start, cfg.v4_family_end)
        }
        Family::Ipv6 => {
            let key = Key::new(128, dst);
            let deepest = match LPM6A.get(&key) {
                Some(bucket) => *bucket,
                None => contain::NO_BUCKET,
            };
            (deepest, cfg.v6_always_start, cfg.v6_family_end)
        }
    };
    let total = contain::plan_chain::<contain::GenA>(deepest, suffix_start, suffix_end);
    if total == contain::OVERFLOW {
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
        // SAFETY: bpf_loop (helper 181) is available to XDP programs on the
        // kernels this data plane targets, the callback is a static function
        // of the same object, and the context stays NULL (see the header).
        unsafe {
            bpf_loop(
                MAX_CANDIDATES,
                contain::contain_scan_cb as *mut c_void,
                core::ptr::null_mut(),
                0,
            );
        }
    }
    engine::finish(&packet);
    crate::map_xdp_i32(engine::hook_verdict())
}

/// The generation-paired containment entry — the measurement twin of the
/// shipped [`crate::flowspec_xdp`]: the same shared walk, the same fallback
/// tail call, the same finish and verdict, at its own ELF position.
///
/// It exists so the production entry's verifier cost can be re-measured on any
/// tree without touching the attach path. The two entries hand the verifier the
/// same instruction graph, and that graph is position-insensitive in this
/// object: the 0.6.0 Phase A batch loaded `flowspec_xdp_tier01_copy` at
/// exactly `flowspec_xdp_tier01`'s count.
#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_probe_contain_paired(ctx: *mut xdp_md) -> i32 {
    let xdp_ctx = XdpContext::new(ctx);
    let packet = XdpPacket::new(&xdp_ctx);
    match contain::contain_walk(&packet) {
        ContainOutcome::Walked => {
            engine::finish(&packet);
            crate::map_xdp_i32(engine::hook_verdict())
        }
        ContainOutcome::Overflow => {
            // SAFETY: as in the v2 entry above.
            unsafe {
                let _ = TIERS_XDP.tail_call(&xdp_ctx, 0);
            }
            xdp_action::XDP_PASS as i32
        }
        ContainOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

/// The same-walk DSCP candidate (a) twin: the shipped containment walk
/// measured with the matcher that consults the walk's pending mark.
///
/// The 0.5.0 attempt wrote the marked DSCP back into the parsed view
/// (`.omo/study-050/dscp-remeasure.md`): `apply_actions` grew one store per
/// action slot, the store went through the map-value pointer the whole walk
/// reads, and the verifier's exploration crossed the 1M wall at
/// `peak_states 149114` — a rejection from an 11-instruction body change.
/// Candidate (a) keeps the view read-only: [`engine::scan_step`] hands the
/// mark (`PendingMark.active`/`.dscp`) to the evaluator as an argument, the
/// evaluator selects it over the parse-time TOS in the packet-value table it
/// already builds once per rule, and nothing is written before
/// [`engine::finish`] writes the packet.
///
/// This entry is [`flowspec_probe_contain_paired`]'s call graph position for
/// position — the same shared [`contain::contain_walk`], the same fallback
/// tail call, the same finish and verdict — so the only difference between the
/// two is their ELF position, which is instruction-neutral in this object
/// ([`flowspec_xdp_tier01_copy`] measured 667,609 at two offsets).
/// Its `verified_insns` is therefore the number to set against that twin's
/// recorded 772,747 from the Phase B object `3fd11607`.
///
/// `engine::begin` leaves the mark inactive at walk start, exactly as it does
/// for the shipped entry, and the mark becomes active only when a marking
/// action lands: the verifier prices the select's reads regardless of their
/// runtime value, so the loaded number is the marked walk's cost.
#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_probe_dscp_marked(ctx: *mut xdp_md) -> i32 {
    let xdp_ctx = XdpContext::new(ctx);
    let packet = XdpPacket::new(&xdp_ctx);
    match contain::contain_walk(&packet) {
        ContainOutcome::Walked => {
            engine::finish(&packet);
            crate::map_xdp_i32(engine::hook_verdict())
        }
        ContainOutcome::Overflow => {
            // SAFETY: as in the paired twin above: a tail call never returns
            // on success, and nothing was evaluated here for the fallback
            // walk to double-count.
            unsafe {
                let _ = TIERS_XDP.tail_call(&xdp_ctx, 0);
            }
            xdp_action::XDP_PASS as i32
        }
        ContainOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

/// The composed containment entry as a TC classifier, generation A only: the
/// v2 composition (parse, family branch, LPM lookup, chain plan, capped
/// candidate walk) run over an `sk_buff`, with the fallback tail call into the
/// shipped classifier chain and the TC verdict mapping.
///
/// This is the TC-side unpaired control of the Phase A batch; the shipped
/// classifier runs the paired shape through the same shared walk as the XDP
/// entry, and this one is kept so the recorded comparison stays measurable.
///
/// The entry is a manual `i32` `no_mangle` function for the measured reason the
/// shipped classifier entries are: the fallback tail-calls, and check_btf
/// inspects the BTF return type of a tail-calling program.
#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_contain_v2(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    if !engine::begin(&packet) {
        return TC_ACT_OK;
    }
    let Some(cfg) = CONTAIN_CFG.get(0) else {
        return TC_ACT_OK;
    };
    let Some(state_ptr) = STATE.get_ptr(0) else {
        return TC_ACT_OK;
    };
    // SAFETY: begin() just wrote this CPU's slot; the two reads below are
    // copies, so the borrow ends here.
    let state = unsafe { &*state_ptr };
    let dst = state.parsed.view.dst_addr;
    let family = state.parsed.view.family;
    let (deepest, suffix_start, suffix_end) = match family {
        Family::Ipv4 => {
            let key = Key::new(32, [dst[0], dst[1], dst[2], dst[3]]);
            let deepest = match LPM4A.get(&key) {
                Some(bucket) => *bucket,
                None => contain::NO_BUCKET,
            };
            (deepest, cfg.v4_always_start, cfg.v4_family_end)
        }
        Family::Ipv6 => {
            let key = Key::new(128, dst);
            let deepest = match LPM6A.get(&key) {
                Some(bucket) => *bucket,
                None => contain::NO_BUCKET,
            };
            (deepest, cfg.v6_always_start, cfg.v6_family_end)
        }
    };
    let total = contain::plan_chain::<contain::GenA>(deepest, suffix_start, suffix_end);
    if total == contain::OVERFLOW {
        contain_add(CONTAIN_FALLBACKS, 1);
        // SAFETY: as in the v2 entry: a tail call never returns on success,
        // and nothing was evaluated here for the fallback walk to
        // double-count.
        unsafe {
            let _ = TIERS_TC.tail_call(&tc_ctx, 0);
        }
    } else {
        contain_add(CONTAIN_CAPPED, 1);
        contain_add(CONTAIN_CANDIDATES, u64::from(total));
        // SAFETY: bpf_loop (helper 181) is available to TC programs on the
        // kernels this data plane targets, the callback is a static function
        // of the same object, and the context stays NULL (see the header).
        unsafe {
            bpf_loop(
                MAX_CANDIDATES,
                contain::contain_scan_cb as *mut c_void,
                core::ptr::null_mut(),
                0,
            );
        }
    }
    engine::finish(&packet);
    crate::map_classifier(engine::hook_verdict())
}

/// The tier-1 slot base, baked into the walk callback: the probe exists to
/// price the per-iteration `state.tier_base` map read the shipped
/// [`engine::scan_cb`] pays, so the base must be a compile-time constant and
/// nothing may read it back out of the scratch. `TIER_SLOTS` is that constant
/// (1,024 at `MAX_RULES` 16,384 over 16 tiers), which is the base the shipped
/// tier-1 entry hands [`engine::tier_walk`].
const CONST_BASE: u32 = TIER_SLOTS;

/// One walk iteration with the base baked in: the shipped callback's body with
/// `rule_id = CONST_BASE + index` in place of `state.tier_base + index`.
/// Everything else — the STATE map read, the stop check, the
/// generation-pinned slot fetch, the shipped [`engine::scan_step`] — is the
/// shipped shape, so the scalar's provenance is the only difference the
/// verifier sees.
unsafe extern "C" fn const_scan_cb(index: u64, _ctx: u64) -> u64 {
    // SAFETY: bpf_loop passes the zero-indexed loop counter and the walk count
    // is TIER_SLOTS, so the u64-to-u32 narrowing is lossless.
    let index = index as u32;
    let Some(state_ptr) = STATE.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: the pointer references the live map value owned by this CPU; a
    // bpf_loop walk stays in one softirq context, so it never migrates
    // between CPUs.
    let state = unsafe { &mut *state_ptr };
    if state.stop != engine::Stop::Keep {
        return 1;
    }
    // A bounded sum of a constant and the loop counter, where the shipped
    // callback reads the base from the map first.
    let rule_id = CONST_BASE + index;
    let Some(rule_ptr) = rules_for_generation(state.generation).get_ptr(rule_id) else {
        return 0;
    };
    // SAFETY: the pointer references the live map value for this slot.
    let entry = unsafe { &*rule_ptr };
    if engine::scan_step(rule_id, entry, state) {
        1
    } else {
        0
    }
}

/// Hypothesis A: the walk-only tier-1 shape with the base baked in.
///
/// The shipped `flowspec_xdp_tier01` walks the same 1,024 slots through the
/// shared `scan_cb`, which re-reads `state.tier_base` from the per-CPU STATE
/// map on every iteration. If that map round-trip is what makes the walk cost
/// 661,071 processed instructions on this tree, this probe loads far below it;
/// if the base is not the cost, it loads at the same ~661k and H-A is
/// refuted, which leaves the layout-sensitive exploration (H-B) or the
/// reachable body's growth to explain the drift.
///
/// The outer shape stays the shipped tier's: the scratch is read, the
/// constant-count `bpf_loop` runs, the next tier is tail-called on Keep, and
/// the collected state is finished and turned into a verdict. The one store
/// the shipped walk makes — `state.tier_base = first` before the loop — is
/// dropped too, because nothing in this program reads the field; the store is
/// not the cost under test.
#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_probe_tier01_const(ctx: *mut xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    let Some(state_ptr) = STATE.get_ptr_mut(0) else {
        return xdp_action::XDP_PASS as i32;
    };
    // SAFETY: the slot belongs to the current CPU and XDP programs do not
    // preempt each other on the same CPU.
    let state = unsafe { &mut *state_ptr };
    if state.stop == engine::Stop::Keep {
        // SAFETY: bpf_loop (helper 181) is available to XDP programs on the
        // kernels this data plane targets, the callback is a static function
        // of the same object, and the context stays NULL (see the header).
        unsafe {
            bpf_loop(
                TIER_SLOTS,
                const_scan_cb as *mut c_void,
                core::ptr::null_mut(),
                0,
            );
        }
    }
    if state.stop == engine::Stop::Keep {
        // SAFETY: a tail call never returns on success; on failure control
        // falls through and this tier's collected state still applies.
        unsafe {
            let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 2);
        }
    }
    engine::finish(&packet);
    crate::map_xdp_i32(engine::hook_verdict())
}

/// Hypothesis B: a second entry carrying the shipped tier-1 body verbatim —
/// the same [`engine::tier_walk`] call with the same literal tier, the same
/// tail call, the same finish and verdict — placed at a different ELF
/// position.
///
/// The verifier links each program as its entry plus its reachable
/// subprograms, so both entries hand it the same instruction graph. If the
/// two loads still report different processed-instruction counts, the
/// exploration depends on where the entry sits in the object and the
/// recorded-baseline drift is a layout effect rather than a walk effect; if
/// they agree, the drift must come from the reachable body itself.
#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier01_copy(ctx: *mut xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 1) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 2);
            }
            engine::finish(&packet);
            crate::map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            crate::map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}
