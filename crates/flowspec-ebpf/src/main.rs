#![no_std]
#![no_main]

mod engine;
mod maps;
mod packet;
mod parse;

use aya_ebpf::{
    bindings::{xdp_action, TC_ACT_OK, TC_ACT_SHOT},
    helpers::{bpf_redirect, bpf_redirect_neigh},
    macros::{classifier, xdp},
    programs::{TcContext, XdpContext},
};
use engine::Verdict;
use packet::{TcPacket, XdpPacket};

#[xdp]
pub fn flowspec_xdp(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::run(&packet) {
        Verdict::Pass => xdp_action::XDP_PASS,
        // Counters are the drop observability surface (E15): one aya-log
        // record per drop storms the agent's ring buffer exactly when drops
        // are what an operator is looking at.
        Verdict::Drop => xdp_action::XDP_DROP,
        Verdict::Redirect(ifindex) => {
            let code = unsafe { bpf_redirect(ifindex, 0) };
            if code < 0 {
                xdp_action::XDP_PASS
            } else {
                code as u32
            }
        }
    }
}

#[classifier]
pub fn flowspec_tc(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::run(&packet) {
        Verdict::Pass => TC_ACT_OK,
        // See the XDP arm: per-drop logging removed (E15).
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
