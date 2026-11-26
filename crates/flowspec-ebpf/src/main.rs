#![no_std]
#![no_main]

mod engine;
mod maps;
mod packet;
mod parse;
mod probe;

use aya_ebpf::{
    bindings::{xdp_action, TC_ACT_OK, TC_ACT_SHOT},
    helpers::{bpf_redirect, bpf_redirect_neigh},
    macros::{classifier, xdp},
    programs::{TcContext, XdpContext},
};
use engine::Verdict;
use packet::{TcPacket, XdpPacket};

use crate::maps::{CHUNKS_TC, CHUNKS_XDP};

#[xdp]
#[inline(never)]
pub fn flowspec_xdp(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    if !engine::begin(&packet) {
        return xdp_action::XDP_PASS;
    }
    match engine::chunk::<XdpPacket>(&packet, 0) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

fn map_xdp(verdict: Verdict) -> u32 {
    match verdict {
        Verdict::Pass => xdp_action::XDP_PASS,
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
#[inline(never)]
pub fn flowspec_tc(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    if !engine::begin(&packet) {
        return TC_ACT_OK;
    }
    match engine::chunk::<TcPacket>(&packet, 0) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

fn map_classifier(verdict: Verdict) -> i32 {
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
#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk00(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 0) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk01(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 1) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk02(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 2) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk03(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 3) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk04(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 4) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk05(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 5) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk06(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 6) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk07(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 7) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk08(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 8) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk09(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 9) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk10(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 10) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk11(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 11) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk12(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 12) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk13(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 13) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk14(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 14) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk15(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 15) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk16(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 16) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk17(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 17) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk18(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 18) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk19(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 19) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk20(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 20) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk21(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 21) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk22(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 22) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk23(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 23) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk24(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 24) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk25(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 25) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk26(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 26) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk27(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 27) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk28(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 28) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk29(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 29) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk30(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 30) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[xdp]
#[inline(never)]
pub fn flowspec_xdp_chunk31(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    match engine::chunk::<XdpPacket>(&packet, 31) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_XDP.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_xdp(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk00(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 0) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk01(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 1) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk02(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 2) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk03(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 3) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk04(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 4) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk05(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 5) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk06(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 6) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk07(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 7) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk08(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 8) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk09(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 9) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk10(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 10) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk11(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 11) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk12(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 12) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk13(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 13) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk14(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 14) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk15(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 15) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk16(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 16) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk17(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 17) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk18(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 18) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk19(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 19) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk20(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 20) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk21(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 21) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk22(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 22) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk23(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 23) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk24(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 24) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk25(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 25) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk26(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 26) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk27(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 27) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk28(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 28) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk29(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 29) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk30(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 30) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[classifier]
#[inline(never)]
pub fn flowspec_tc_chunk31(ctx: TcContext) -> i32 {
    let packet = TcPacket::new(&ctx);
    match engine::chunk::<TcPacket>(&packet, 31) {
        engine::Exit::Tail(next) => {
            let _ = unsafe { CHUNKS_TC.tail_call(&ctx, next) };
        }
        engine::Exit::Done => {}
    }
    map_classifier(engine::hook_verdict())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
