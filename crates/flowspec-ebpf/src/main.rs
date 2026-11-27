//! The eBPF data plane: the XDP and TC entries, the tier chain that walks the
//! generation-pinned rule table, and the load-only capacity probes.
//!
//! The entries run the containment walk ([`contain`]): parse, pin the
//! generation, look the destination up in that generation's LPM trie, plan the
//! packet's candidate runs (the containing buckets' rules plus the always
//! suffix), and walk at most 64 of them. A packet whose candidates exceed the
//! cap evaluates nothing and tail-calls slot 0 of the tier chain, which is the
//! full ordered walk over the stored rule table — so the walk cost no longer
//! scales with the populated rule count, and the tier chain stays the exact
//! behaviour every overflowed packet still gets.
//!
//! The rate-limit token model lives in `flowspec_common::rate`, so the host
//! tests exercise exactly the arithmetic the verifier loads.
//! Credit is fractional — `floor(elapsed_ns * per_sec / NS_PER_SEC)` folded
//! into whole seconds plus a sub-second remainder, with the horizon advancing
//! only by the time the credit buys — the minimum byte burst is one 1500-octet
//! frame, and the supported rate ceiling is `flowspec_common::rate::MAX_RATE`
//! (about 147.6 Gbit/s).
//! `engine::take_tokens` is the map half of the model: it reads the bucket,
//! asks the model for the credit, advances the refill horizon, and charges or
//! drops the packet.
#![no_std]
#![no_main]

mod contain;
mod engine;
mod maps;
mod packet;
mod parse;
mod probe;

use crate::maps::{TIERS_TC, TIERS_XDP};
use aya_ebpf::{
    bindings::{xdp_action, TC_ACT_OK, TC_ACT_SHOT},
    helpers::{bpf_redirect, bpf_redirect_neigh},
    programs::{TcContext, XdpContext},
};
use contain::ContainOutcome;
use engine::Verdict;
use packet::{TcPacket, XdpPacket};

// The XDP entry: the containment walk, or the shipped tier chain when the
// packet's candidate set overflows the cap. The fallback tail call is a
// whole-or-nothing switch — a packet that overflows evaluated no rule here, so
// the chain walks it exactly once, and a tail call that cannot be taken falls
// through to the pass the shipped trampoline returned (fail-open, nothing
// counted).
#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let xdp_ctx = XdpContext::new(ctx);
    let packet = XdpPacket::new(&xdp_ctx);
    match contain::contain_walk(&packet) {
        ContainOutcome::Walked => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        ContainOutcome::Overflow => {
            // SAFETY: a tail call never returns on success; the tier programs
            // verify independently and are wired before this entry attaches.
            unsafe {
                let _ = TIERS_XDP.tail_call(&xdp_ctx, 0);
            }
            xdp_action::XDP_PASS as i32
        }
        ContainOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier00(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 0) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 1);
            }
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier00(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 0) {
        engine::TierOutcome::Keep => {
            // SAFETY: as in the XDP tier.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 1);
            }
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier01(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 1) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 2);
            }
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier01(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 1) {
        engine::TierOutcome::Keep => {
            // SAFETY: as in the XDP tier.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 2);
            }
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier02(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 2) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 3);
            }
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier02(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 2) {
        engine::TierOutcome::Keep => {
            // SAFETY: as in the XDP tier.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 3);
            }
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier03(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 3) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 4);
            }
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier03(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 3) {
        engine::TierOutcome::Keep => {
            // SAFETY: as in the XDP tier.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 4);
            }
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier04(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 4) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 5);
            }
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier04(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 4) {
        engine::TierOutcome::Keep => {
            // SAFETY: as in the XDP tier.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 5);
            }
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier05(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 5) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 6);
            }
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier05(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 5) {
        engine::TierOutcome::Keep => {
            // SAFETY: as in the XDP tier.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 6);
            }
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier06(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 6) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 7);
            }
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier06(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 6) {
        engine::TierOutcome::Keep => {
            // SAFETY: as in the XDP tier.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 7);
            }
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier07(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 7) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 8);
            }
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier07(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 7) {
        engine::TierOutcome::Keep => {
            // SAFETY: as in the XDP tier.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 8);
            }
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier08(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 8) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 9);
            }
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier08(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 8) {
        engine::TierOutcome::Keep => {
            // SAFETY: as in the XDP tier.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 9);
            }
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier09(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 9) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 10);
            }
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier09(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 9) {
        engine::TierOutcome::Keep => {
            // SAFETY: as in the XDP tier.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 10);
            }
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier10(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 10) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 11);
            }
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier10(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 10) {
        engine::TierOutcome::Keep => {
            // SAFETY: as in the XDP tier.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 11);
            }
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier11(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 11) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 12);
            }
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier11(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 11) {
        engine::TierOutcome::Keep => {
            // SAFETY: as in the XDP tier.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 12);
            }
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier12(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 12) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 13);
            }
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier12(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 12) {
        engine::TierOutcome::Keep => {
            // SAFETY: as in the XDP tier.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 13);
            }
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier13(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 13) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 14);
            }
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier13(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 13) {
        engine::TierOutcome::Keep => {
            // SAFETY: as in the XDP tier.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 14);
            }
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier14(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 14) {
        engine::TierOutcome::Keep => {
            // SAFETY: a tail call never returns on success; on failure control
            // falls through and this tier's collected state still applies.
            unsafe {
                let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 15);
            }
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier14(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 14) {
        engine::TierOutcome::Keep => {
            // SAFETY: as in the XDP tier.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 15);
            }
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // A rule in this tier stopped the scan: the collected state applies.
        engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        // The parse rejected the packet and the scratch was never written:
        // pass unfiltered without consulting the previous packet's state.
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_xdp_tier15(ctx: *mut aya_ebpf::bindings::xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    match engine::tier_walk(&packet, 15) {
        // The last tier: the collected state (or this tier's walk) is the
        // final verdict.
        engine::TierOutcome::Keep | engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_xdp_i32(engine::hook_verdict())
        }
        engine::TierOutcome::BeginFailed => xdp_action::XDP_PASS as i32,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc_tier15(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    let tc_ctx = TcContext::new(unsafe {
        // SAFETY: the classifier entry point always receives a live skb
        // pointer from the kernel; it is never null.
        core::ptr::NonNull::new_unchecked(ctx)
    });
    let packet = TcPacket::new(&tc_ctx);
    match engine::tier_walk(&packet, 15) {
        engine::TierOutcome::Keep | engine::TierOutcome::Stopped => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        engine::TierOutcome::BeginFailed => TC_ACT_OK,
    }
}

// The XDP verdict mapping, shared by the shipped entries and the
// containment probes (a probe measures the same verdict path it measures).
pub(crate) fn map_xdp_i32(verdict: Verdict) -> i32 {
    match verdict {
        Verdict::Pass => xdp_action::XDP_PASS as i32,
        Verdict::Drop => xdp_action::XDP_DROP as i32,
        Verdict::Redirect(ifindex) => {
            let code = unsafe { bpf_redirect(ifindex, 0) };
            if code < 0 {
                xdp_action::XDP_PASS as i32
            } else {
                code as i32
            }
        }
    }
}
#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
#[inline(never)]
pub extern "C" fn flowspec_tc(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    // SAFETY: the classifier entry point always receives a live skb pointer
    // from the kernel; it is never null.
    let tc_ctx = TcContext::new(unsafe { core::ptr::NonNull::new_unchecked(ctx) });
    let packet = TcPacket::new(&tc_ctx);
    match contain::contain_walk(&packet) {
        ContainOutcome::Walked => {
            engine::finish(&packet);
            map_classifier(engine::hook_verdict())
        }
        ContainOutcome::Overflow => {
            // SAFETY: as in the XDP entry: a tail call never returns on
            // success, and the chain is wired before this entry attaches.
            unsafe {
                let _ = TIERS_TC.tail_call(&tc_ctx, 0);
            }
            TC_ACT_OK
        }
        ContainOutcome::BeginFailed => TC_ACT_OK,
    }
}

// The TC verdict mapping: the shipped classifier entries and the TC
// containment probe measure the same verdict path they map.
pub(crate) fn map_classifier(verdict: Verdict) -> i32 {
    match verdict {
        Verdict::Pass => TC_ACT_OK,
        Verdict::Drop => TC_ACT_SHOT,
        Verdict::Redirect(ifindex) => {
            // Plain bpf_redirect would carry fs-a's ethernet header onto the
            // new egress device, whose link drops frames addressed to another
            // MAC. redirect_neigh re-resolves the L2 header on the target
            // device (tc-only helper); a resolution failure passes the packet
            // on its normal path, like an unresolved redirect id does.
            let code = unsafe { bpf_redirect_neigh(ifindex, core::ptr::null_mut(), 0, 0) };
            if code < 0 {
                TC_ACT_OK
            } else {
                code as i32
            }
        }
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
