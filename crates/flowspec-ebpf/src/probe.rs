//! Load-only verifier probes for the 0.3.0 capacity work and the 0.4.0 tier
//! spike.
//!
//! `flowspec_probe_capacity` runs the shipped walk (`engine::scan`) as a
//! load-only program, so a capacity question (0.4.0 and beyond) re-measures
//! the verifier cost of the shipped configuration with one VM run instead of
//! a bisect. The three `flowspec_probe_tier_*` programs are the 0.4.0
//! feasibility spike: they measure the construction the tiered architecture
//! would use — the entry parses once into the `STATE` scratch and tail_calls
//! tier 0, then one program per 1024-rule slice walks its const-offset slice
//! with `bpf_loop` and tail_calls the next tier. They answer two questions:
//! whether a program that contains BOTH a `bpf_loop` walk AND a `tail_call`
//! verifies at all, and what a const slot offset costs per tier. Nothing
//! here is attached: the `PROBE_TIERS` array is empty and the verifier does
//! not resolve tail-call targets at load time, which is exactly the load-only
//! shape being measured.
//!
//! The study probes that chose the interpreter construction (chunk widths,
//! the flat-descriptor walk, the plain bounded loop) were deleted with the
//! chain machinery; their verdicts live in `.omo/study-1024/` and
//! `.omo/plans/rule-scaling-1024.md`.
//!
//! eBPF constraints this file still honours: the carried state is plain
//! scalars in map memory (no `Option` field, no enum packed into a pointer —
//! the shipped E20 failure), no `saturating_mul`/`checked_mul` (a 128-bit
//! product lowers to a `__multi3` helper that does not exist in the eBPF
//! runtime), and the `bpf_loop` callback context stays NULL because the
//! measured stack-context variant re-walked the callback per iteration
//! (peak_states 131319 at 64 slots). The rule and the scan state reach the
//! tier callbacks through their map pointers, exactly like `engine`'s own
//! callback: a rule copy or a `ScanState` copy inside a callback frame would
//! blow the 512 B BPF stack cap.

use aya_ebpf::bindings::xdp_action;
use aya_ebpf::helpers::bpf_loop;
use aya_ebpf::macros::xdp;
use aya_ebpf::programs::XdpContext;

use core::ffi::c_void;

use crate::engine::{self, ScanState, Stop};
use crate::maps::{PROBE_FS, PROBE_TIERS, PROBE_TIER_SLOTS, STATE};
use crate::packet::XdpPacket;

/// Slice offset of the tier 0 program: it walks `PROBE_FS` slots
/// `[0, PROBE_TIER_SLOTS)`.
const TIER0_FIRST_SLOT: u32 = 0;

/// Slice offset of the tier 1 program: it walks `PROBE_FS` slots
/// `[PROBE_TIER_SLOTS, PROBE_FS_ENTRIES)`.
const TIER1_FIRST_SLOT: u32 = PROBE_TIER_SLOTS;

/// Slot of the tier 0 program in the `PROBE_TIERS` jump table.
const TIER0_SLOT: u32 = 0;

/// Slot of the tier 1 program in the `PROBE_TIERS` jump table.
const TIER1_SLOT: u32 = 1;

/// Capacity probe: the shipped entry shape (parse once into the scratch,
/// walk the ACTIVE table through the interpreter) as a load-only program.
/// Never attached; its sole consumer is the verifier, so `PROBE_RESULT`
/// reports exactly what the shipped configuration costs at the current
/// `MAX_RULES`.
#[xdp]
#[inline(never)]
pub fn flowspec_probe_capacity(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    if !engine::begin(&packet) {
        return xdp_action::XDP_PASS;
    }
    engine::scan();
    xdp_action::XDP_PASS
}

/// Tier entry: a pure trampoline — one `bpf_tail_call` into tier 0, nothing
/// else. The parse/scratch init lives in tier 0 now: the kernel's check_btf
/// hardening rejects a `tail_call` from a function whose call graph carries
/// the parse subprograms (measured: this entry with `engine::begin` before
/// the hop was rejected with "tail_call is only allowed in functions that
/// return 'int'" even when declared `int`, while the bare hop and the
/// walk+hop tiers load).
#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_probe_tier_entry(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let xdp_ctx = aya_ebpf::programs::XdpContext::new(ctx);
    // SAFETY: a tail call never returns on success, and on failure (empty
    // slot, out-of-range index, tail-call count exhausted) control falls
    // through to the pass below. This probe is never attached, so the empty
    // table has no runtime consumer; the verifier accepts the shape without
    // resolving the target.
    unsafe {
        PROBE_TIERS.tail_call(&xdp_ctx, TIER0_SLOT);
    }
    xdp_action::XDP_PASS as i32
}

/// Tier 0: a tail-called program, so it re-derives everything from the
/// scratch. It parses the packet (the `begin` the entry can no longer do —
/// see the entry's doc), skips its slice when an earlier point already
/// stopped the scan, walks `PROBE_FS` slots `[0, PROBE_TIER_SLOTS)` through
/// the shipped per-rule step, and tail_calls tier 1 while the scratch stop
/// is still `Keep`. Declared `int` without the wrapper for the same
/// check_btf reason as the entry.
#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_probe_tier0(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let xdp_ctx = aya_ebpf::programs::XdpContext::new(ctx);
    let packet = XdpPacket::new(&xdp_ctx);
    if !engine::begin(&packet) {
        return xdp_action::XDP_PASS as i32;
    }
    if !walk_keeps() {
        return xdp_action::XDP_PASS as i32;
    }
    // SAFETY: bpf_loop (helper 181) is available to XDP programs on the
    // kernels this data plane targets; the callback is a static function of
    // the same object and the context is NULL — the measured stack-context
    // variant re-walked the callback per iteration (peak_states 131319 at 64
    // slots), so the walk carries everything in map scratch instead.
    unsafe {
        bpf_loop(
            PROBE_TIER_SLOTS,
            tier0_cb as *mut c_void,
            core::ptr::null_mut(),
            0,
        );
    }
    if walk_keeps() {
        // SAFETY: as in the entry: success never returns, failure falls
        // through to the pass below. The empty table is the load-only state.
        unsafe {
            PROBE_TIERS.tail_call(&aya_ebpf::programs::XdpContext::new(ctx), TIER1_SLOT);
        }
    }
    xdp_action::XDP_PASS as i32
}

/// Tier 1: the same slice walk at `PROBE_FS` offset `PROBE_TIER_SLOTS` and no
/// tail call — the chain end, whose fall-through would be the final verdict
/// in an attached chain. Declared `int` like the other tiers.
#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_probe_tier1(_ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    if !walk_keeps() {
        return xdp_action::XDP_PASS as i32;
    }
    // SAFETY: as in tier 0; the callback is this tier's own static body.
    unsafe {
        bpf_loop(
            PROBE_TIER_SLOTS,
            tier1_cb as *mut c_void,
            core::ptr::null_mut(),
            0,
        );
    }
    xdp_action::XDP_PASS as i32
}

/// Whether the scratch still wants the scan to continue. Reads the `stop`
/// flag through the map pointer instead of copying the whole `ScanState`
/// into the tier frame.
fn walk_keeps() -> bool {
    let Some(state_ptr) = STATE.get_ptr(0) else {
        return false;
    };
    // SAFETY: the pointer references the live map value owned by this CPU; a
    // tail-call chain and a bpf_loop walk both stay in one softirq context,
    // so they never migrate between CPUs.
    unsafe { (*state_ptr).stop == Stop::Keep }
}

unsafe extern "C" fn tier0_cb(index: u64, _ctx: u64) -> u64 {
    tier_step(index, TIER0_FIRST_SLOT)
}

unsafe extern "C" fn tier1_cb(index: u64, _ctx: u64) -> u64 {
    tier_step(index, TIER1_FIRST_SLOT)
}

/// Minimal tail-call control: one `bpf_tail_call` and nothing else — no
/// parse, no scratch write, no walk, no bpf-to-bpf call. If this loads
/// where `flowspec_probe_tier_entry` does not, the trigger sits in the
/// work the entry performs before the hop (the `begin`/`parse` call chain),
/// which the verifier rejects in the tail-calling function's context.
#[xdp]
#[inline(never)]
pub fn flowspec_probe_tier_min(ctx: XdpContext) -> u32 {
    // SAFETY: success never returns; failure falls through to the pass. The
    // empty table is the load-only state.
    unsafe {
        PROBE_TIERS.tail_call(&ctx, TIER0_SLOT);
    }
    xdp_action::XDP_PASS
}

/// The same minimal control with an `int`-declared return, written without
/// the `#[xdp]` wrapper because the wrapper fixes the BTF return at
/// `unsigned int`: the kernel's check_btf hardening accepts tail calls only
/// in functions whose BTF return is `int`, and LLVM23's true-signature BTF
/// records the optimized signature rather than the written one. If this
/// loads while `flowspec_probe_tier_min` does not, the recorded return type
/// is the discriminator and the production tiers must declare `int` the
/// same way.
#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_probe_tier_int(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let xdp_ctx = aya_ebpf::programs::XdpContext::new(ctx);
    // SAFETY: success never returns; failure falls through to the pass. The
    // empty table is the load-only state.
    unsafe {
        PROBE_TIERS.tail_call(&xdp_ctx, TIER0_SLOT);
    }
    xdp_action::XDP_PASS as i32
}

/// One tier iteration: the shipped per-rule step at `first_slot + index` of
/// `PROBE_FS`, with the rule and the scan state read through their map
/// pointers (no rule copy and no `ScanState` copy in the callback frame —
/// 512 B BPF stack cap). Returns 0 to continue the walk and 1 to stop (the
/// only values the verifier accepts from a `bpf_loop` callback).
///
/// `first_slot` is the tier's const slice offset; it rides as a second
/// argument of the bpf-to-bpf call (2 of the 5 BPF argument registers),
/// which keeps one shared body for both tiers.
#[inline(never)]
unsafe fn tier_step(index: u64, first_slot: u32) -> u64 {
    // SAFETY: bpf_loop passes the zero-indexed loop counter; the walk count
    // is PROBE_TIER_SLOTS, so the u64-to-u32 narrowing is lossless.
    let index = index as u32;
    let Some(state_ptr) = STATE.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: the pointer references the live map value owned by this CPU; a
    // bpf_loop walk stays in one softirq context, so it never migrates
    // between CPUs.
    let state: &mut ScanState = unsafe { &mut *state_ptr };
    if state.stop != Stop::Keep {
        return 1;
    }
    // first_slot is const per tier and index < PROBE_TIER_SLOTS, so the sum
    // stays inside PROBE_FS; the map's own bounds check is still what the
    // verifier sees for the pointer.
    let rule_id = first_slot + index;
    let Some(rule_ptr) = PROBE_FS.get_ptr(rule_id) else {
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
