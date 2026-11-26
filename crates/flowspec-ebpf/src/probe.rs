//! Load-only verifier probes for the 0.3.0 capacity work.
//!
//! The only probe left after the interpreter rewrite is the capacity probe:
//! it runs the shipped walk (`engine::scan`) as a load-only program, so a
//! future capacity question (0.4.0 and beyond) re-measures the verifier cost
//! of the shipped configuration with one VM run instead of a bisect. The
//! study probes that chose the interpreter construction (chunk widths, the
//! flat-descriptor walk, the plain bounded loop) were deleted with the chain
//! machinery; their verdicts live in `.omo/study-1024/` and
//! `.omo/plans/rule-scaling-1024.md`.
//!
//! eBPF constraints this file still honours: the carried state is plain
//! scalars in map memory (no `Option` field, no enum packed into a pointer —
//! the shipped E20 failure), no `saturating_mul`/`checked_mul` (a 128-bit
//! product lowers to a `__multi3` helper that does not exist in the eBPF
//! runtime), and the `bpf_loop` callback context stays NULL because the
//! measured stack-context variant re-walked the callback per iteration
//! (peak_states 131319 at 64 slots).

use aya_ebpf::bindings::xdp_action;
use aya_ebpf::macros::xdp;
use aya_ebpf::programs::XdpContext;

use crate::engine;
use crate::packet::XdpPacket;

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
