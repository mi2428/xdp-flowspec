//! Load-only verifier probes for the 0.3.0 rule-scaling study (E-exp1 and
//! E-exp2 in `.omo/plans/rule-scaling-1024.md`). A probe program is never
//! attached: `flowspec-agent` only loads it (`FLOWSPEC_PROBE=<name>`), so its
//! sole consumer is the BPF verifier and the shipped data plane is unchanged.
//!
//! Two constructions are measured, and each probe states why it uses its
//! own:
//!
//! - the chunk-width probes instantiate the shipped per-rule body
//!   ([`engine::probe_scan`]) with a compile-time width, so the measured
//!   processed-insn count is directly comparable with the shipped 2-rule
//!   chunk (~2k processed insns at MAX_RULES = 64);
//! - `flowspec_probe_interp_trivial` walks the probe table with a plain
//!   bounded loop: its body is branch-minimal, so unrolling all 1024 entries
//!   costs a few insns each and needs no callback ABI;
//! - `flowspec_probe_interp_flat` walks the same table through `bpf_loop`
//!   (raw helper binding, ID 181): a branchy flat match body multiplied by
//!   1024 bounded-loop iterations is the construction that already hit the
//!   1M-insn limit with 5 shipped rule bodies, while the helper verifies the
//!   callback once.
//!
//! eBPF constraints the probes are written against: the carried state is
//! plain scalars in map memory (no `Option` field, no enum packed into a
//! pointer — the shipped E20 failure); no `saturating_mul`/`checked_mul`
//! (a 128-bit product lowers to `__multi3`, which the eBPF runtime does not
//! provide); the callback is a static two-argument function, within the
//! five-argument bpf-to-bpf limit; no probe touches a `ProgramArray`, so the
//! u32-count and unsafe-`tail_call` contracts stay confined to `main.rs`.

use aya_ebpf::bindings::xdp_action;
use aya_ebpf::helpers::bpf_loop;
use aya_ebpf::macros::xdp;
use aya_ebpf::programs::XdpContext;

use core::ffi::c_void;

use crate::engine;
use crate::maps::{
    ProbeRule, PROBE_COUNTER, PROBE_INTERP_ENTRIES, PROBE_RULES, PROBE_RULE_DROP, PROBE_SCRATCH,
    PROBE_TRIVIAL_WORD, PROBE_WORDS,
};
use crate::packet::XdpPacket;
use crate::parse::parse;

/// Chunk-width probes: the shipped chunk body at 4/8/16/32 rules per
/// program. The answered question is the per-program capacity margin between
/// the proven 2-rule shape and candidate A's 32-rule chunk.
#[xdp]
#[inline(never)]
pub fn flowspec_probe_chunk04(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    engine::probe_scan::<XdpPacket, 4>(&packet);
    xdp_action::XDP_PASS
}

#[xdp]
#[inline(never)]
pub fn flowspec_probe_chunk08(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    engine::probe_scan::<XdpPacket, 8>(&packet);
    xdp_action::XDP_PASS
}

#[xdp]
#[inline(never)]
pub fn flowspec_probe_chunk16(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    engine::probe_scan::<XdpPacket, 16>(&packet);
    xdp_action::XDP_PASS
}

#[xdp]
#[inline(never)]
pub fn flowspec_probe_chunk32(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    engine::probe_scan::<XdpPacket, 32>(&packet);
    xdp_action::XDP_PASS
}

/// Trivial interpreter probe: reads the two-byte word of each of the 1024
/// probe entries, compares it against a constant, and bumps the probe
/// counter on a hit. All accumulated state is the map counter; the bounded
/// loop is the control measurement for the raw per-entry verifier cost.
#[xdp]
#[inline(never)]
pub fn flowspec_probe_interp_trivial(_ctx: XdpContext) -> u32 {
    for index in 0..PROBE_INTERP_ENTRIES {
        let Some(word) = PROBE_WORDS.get(index) else {
            continue;
        };
        if *word != PROBE_TRIVIAL_WORD {
            continue;
        }
        if let Some(counter) = PROBE_COUNTER.get_ptr_mut(0) {
            // SAFETY: the slot belongs to the current CPU and an XDP program
            // does not preempt itself on the same CPU.
            unsafe {
                *counter = (*counter).wrapping_add(1);
            }
        }
    }
    xdp_action::XDP_PASS
}

/// Realistic interpreter probe: walks the 1024 flat per-rule descriptors
/// through `bpf_loop` and mirrors the shipped match semantics (destination
/// prefix /32 plus destination port, then terminal-CLEAR stop and terminal
/// drop). The packet facts are parsed once and left in map scratch; the
/// callback receives a NULL context because the measured stack-context
/// variant re-walked the callback per iteration.
#[xdp]
#[inline(never)]
pub fn flowspec_probe_interp_flat(ctx: XdpContext) -> u32 {
    let packet = XdpPacket::new(&ctx);
    let Some(parsed) = parse(&packet) else {
        return xdp_action::XDP_PASS;
    };
    let Some(scratch) = PROBE_SCRATCH.get_ptr_mut(0) else {
        return xdp_action::XDP_PASS;
    };
    // SAFETY: the slot belongs to the current CPU; the callback on the same
    // CPU reads and rewrites it, and every field is a plain scalar.
    unsafe {
        (*scratch).dst = [
            parsed.view.dst_addr[0],
            parsed.view.dst_addr[1],
            parsed.view.dst_addr[2],
            parsed.view.dst_addr[3],
        ];
        (*scratch).dport = parsed.view.dst_port;
        (*scratch).l4_ok = u8::from(parsed.view.l4_ok);
        (*scratch).matched = 0;
        (*scratch).stop = 0;
    }
    // SAFETY: bpf_loop (helper 181) is available to XDP programs on the
    // kernel this data plane targets; the callback is a static function of
    // the same object and the context is NULL.
    unsafe {
        bpf_loop(
            PROBE_INTERP_ENTRIES,
            flowspec_probe_flat_cb as *mut c_void,
            core::ptr::null_mut(),
            0,
        );
    }
    xdp_action::XDP_PASS
}

/// One flat descriptor step. Returns 0 to continue the walk and 1 to stop
/// (the only values the verifier accepts from a `bpf_loop` callback).
unsafe extern "C" fn flowspec_probe_flat_cb(index: u64, _ctx: u64) -> u64 {
    // SAFETY: bpf_loop passes the zero-indexed loop counter; nr_loops is
    // PROBE_INTERP_ENTRIES, so the u64-to-u32 narrowing is lossless.
    let index = index as u32;
    let Some(rule_ptr) = PROBE_RULES.get_ptr(index) else {
        return 0;
    };
    let Some(scratch_ptr) = PROBE_SCRATCH.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: both pointers reference live map values owned by this CPU.
    let rule = unsafe { *rule_ptr };
    let scratch = unsafe { &mut *scratch_ptr };
    if scratch.stop != 0 {
        return 1;
    }
    let addr_match = u32::from_be_bytes(scratch.dst) == rule.addr;
    let port_match = rule.dport == 0 || (scratch.l4_ok != 0 && scratch.dport == rule.dport);
    if !(addr_match && port_match) {
        return 0;
    }
    scratch.matched = 1;
    // RFC 8955 §7.3: terminal SET continues the walk; CLEAR stops at this
    // rule. PROBE_RULE_DROP mirrors a drop action and stops as well.
    if rule.kind == PROBE_RULE_DROP || rule.terminal == 0 {
        scratch.stop = 1;
        return 1;
    }
    if let Some(counter) = PROBE_COUNTER.get_ptr_mut(0) {
        // SAFETY: as in the trivial probe: one per-CPU counter slot.
        unsafe {
            *counter = (*counter).wrapping_add(1);
        }
    }
    0
}

// The flat descriptor is 8 bytes; the size assert pins the layout the map
// hands to the callback so a field addition cannot silently grow it.
const _: () = assert!(core::mem::size_of::<ProbeRule>() == 8);
