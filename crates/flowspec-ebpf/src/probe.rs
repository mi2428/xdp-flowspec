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
//! candidate E', §5) needs programs the shipped tables never hold, so it
//! adds three of its own: `flowspec_probe_contain` (the capped branch over
//! the v4 trie), `flowspec_probe_contain6` (the same over the v6 trie) and
//! `flowspec_probe_overflow` (the fill pass past the cap, the fallback tail
//! call and the fail-open verdict behind it). They need no userspace
//! population: verifier cost does not depend on map contents, so the maps
//! stay empty and the probes measure the shape alone.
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

use crate::engine;
use crate::maps::{
    contain_add, read_state, rules_for_generation, BUCKETSA, CAND, CONTAIN_CANDIDATES,
    CONTAIN_CAPPED, CONTAIN_CFG, CONTAIN_FALLBACKS, LPM4A, LPM6A, MAX_CANDIDATES, MAX_DEPTH, STATE,
    TIERS_XDP,
};
use crate::packet::XdpPacket;

/// The "no containing bucket" sentinel: bucket id 0 is a real bucket, so the
/// chain end cannot reuse it — the same reason `parent_plus1` carries a
/// plus-one sentinel one level down (§3.3).
const NO_BUCKET: u32 = u32::MAX;

/// The candidate fill pass's result: the candidate count, or that the list
/// did not fit. Plain scalars, so the whole thing stays in registers.
struct Fill {
    total: u32,
    overflow: bool,
}

/// Fills `CAND` with the packet's candidate slot ids — the containing
/// buckets deepest first, each run ascending, then the family's always
/// suffix (§2.2) — and returns the count, or an overflow when the list or
/// the parent chain exceeds its cap.
///
/// The pass reads rules and buckets and writes only the per-CPU candidate
/// scratch, so an overflowed packet leaves no rule counter, token charge or
/// collected action behind for the fallback walk to see (§2.5). The caps are
/// applied to a run before it is copied, and each loop's trip count is
/// bounded by a constant comparison, which is what keeps the verifier's loop
/// analysis on a scalar it can bound.
#[inline(never)]
fn fill_candidates(deepest: u32, suffix_start: u32, suffix_end: u32) -> Fill {
    let mut total: u32 = 0;
    let mut current = deepest;
    let mut overflow = false;
    for _ in 0..MAX_DEPTH {
        if current == NO_BUCKET {
            break;
        }
        let Some(bucket) = BUCKETSA.get(current) else {
            overflow = true;
            break;
        };
        let first = bucket.first;
        let count = bucket.count;
        let parent_plus1 = bucket.parent_plus1;
        if count > MAX_CANDIDATES || total > MAX_CANDIDATES - count {
            overflow = true;
            break;
        }
        let mut i = 0;
        while i < count {
            if let Some(slot) = CAND.get_ptr_mut(total + i) {
                // SAFETY: the candidate array is this CPU's scratch, written
                // inside the packet's own softirq context.
                unsafe {
                    *slot = first.wrapping_add(i);
                }
            }
            i += 1;
        }
        total += count;
        current = if parent_plus1 == 0 {
            NO_BUCKET
        } else {
            parent_plus1 - 1
        };
    }
    // A chain that still has a parent after MAX_DEPTH hops overflows even
    // when its rules would fit: the cap covers the chain itself (§2.1).
    if !overflow && current != NO_BUCKET {
        overflow = true;
    }
    if overflow {
        return Fill { total, overflow };
    }
    // The family's always suffix is one more run of the same flat list: no
    // offset-0-prefix rule can interleave with it (§1.6).
    let suffix = suffix_end.saturating_sub(suffix_start);
    if suffix > MAX_CANDIDATES || total > MAX_CANDIDATES - suffix {
        return Fill {
            total,
            overflow: true,
        };
    }
    let mut i = 0;
    while i < suffix {
        if let Some(slot) = CAND.get_ptr_mut(total + i) {
            // SAFETY: as in the bucket copy above.
            unsafe {
                *slot = suffix_start.wrapping_add(i);
            }
        }
        i += 1;
    }
    Fill {
        total: total + suffix,
        overflow: false,
    }
}

/// One candidate-walk iteration: the flat list's slot id selects the rule
/// and the shipped [`engine::scan_step`] body runs on it, so the stop, the
/// collected actions and the counters are the shipped ones (§1.7). Returns 0
/// to continue the walk and 1 to stop — the only values a `bpf_loop`
/// callback may return.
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
    let Some(candidate) = CAND.get_ptr(index) else {
        return 1;
    };
    // SAFETY: the fill pass wrote this slot on the same CPU.
    let rule_id = unsafe { core::ptr::read(candidate) };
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

/// The capped branch's walk half, shared by the v4 and v6 probes: count the
/// walk, run the shipped per-rule step over the candidate list, and map the
/// verdict. An overflowed packet evaluates no rule at all (§2.5).
#[inline(never)]
fn run_capped(packet: &XdpPacket, fill: Fill) -> i32 {
    if fill.overflow {
        // The shipped program tail-calls the tier chain here;
        // `flowspec_probe_overflow` measures that site.
        return xdp_action::XDP_PASS as i32;
    }
    contain_add(CONTAIN_CAPPED, 1);
    contain_add(CONTAIN_CANDIDATES, u64::from(fill.total));
    // SAFETY: bpf_loop (helper 181) is available to XDP programs on the
    // kernels this data plane targets, the callback is a static function of
    // the same object, and the context stays NULL (see the crate header).
    unsafe {
        bpf_loop(
            fill.total,
            contain_scan_cb as *mut c_void,
            core::ptr::null_mut(),
            0,
        );
    }
    engine::finish(packet);
    crate::map_xdp_i32(engine::hook_verdict())
}

/// The capped branch over the v4 trie: the shipped `begin()` (parse and
/// generation pin), one lookup for the packet's destination, the fill pass,
/// and the walk. No tail call, so the manual `i32` entry the check_btf
/// hardening requires of tail-calling programs is not needed here (§5).
#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_probe_contain(ctx: *mut xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    if !engine::begin(&packet) {
        return xdp_action::XDP_PASS as i32;
    }
    let Some(state) = read_state() else {
        return xdp_action::XDP_PASS as i32;
    };
    let Some(cfg) = CONTAIN_CFG.get(0) else {
        return xdp_action::XDP_PASS as i32;
    };
    let dst = state.parsed.view.dst_addr;
    // The key's data width is what fixes the address width the kernel
    // derives, so a 32-bit lookup can only answer with a prefix of at most
    // 32 bits (§3.2). The key is the parsed destination rather than a fixed
    // pattern: the verifier's cost is content-independent.
    let deepest = match LPM4A.get(&Key::new(32, [dst[0], dst[1], dst[2], dst[3]])) {
        Some(bucket) => *bucket,
        None => NO_BUCKET,
    };
    run_capped(
        &packet,
        fill_candidates(deepest, cfg.v4_always_start, cfg.v4_family_end),
    )
}

/// The capped branch over the v6 trie: the same shape at a 20-octet key
/// width, which is where the 129 reachable prefix lengths and the longer
/// trie lookups show up (§5).
#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_probe_contain6(ctx: *mut xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    if !engine::begin(&packet) {
        return xdp_action::XDP_PASS as i32;
    }
    let Some(state) = read_state() else {
        return xdp_action::XDP_PASS as i32;
    };
    let Some(cfg) = CONTAIN_CFG.get(0) else {
        return xdp_action::XDP_PASS as i32;
    };
    let dst = state.parsed.view.dst_addr;
    let deepest = match LPM6A.get(&Key::new(128, dst)) {
        Some(bucket) => *bucket,
        None => NO_BUCKET,
    };
    run_capped(
        &packet,
        fill_candidates(deepest, cfg.v6_always_start, cfg.v6_family_end),
    )
}

/// The overflow branch: the same fill pass, the fallback tail call into the
/// shipped tier chain at slot 0, and the shipped fail-open verdict behind
/// it. Nothing is evaluated before the call, so the fallback branch walks
/// the packet exactly once and the capped walk is `flowspec_probe_contain`'s
/// business (§2.5, C8).
///
/// This is the one containment probe that tail-calls, so it carries the
/// manual `i32` entry the check_btf hardening requires (§5).
#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
#[inline(never)]
pub extern "C" fn flowspec_probe_overflow(ctx: *mut xdp_md) -> i32 {
    let packet = XdpPacket::new(&XdpContext::new(ctx));
    if !engine::begin(&packet) {
        return xdp_action::XDP_PASS as i32;
    }
    let Some(state) = read_state() else {
        return xdp_action::XDP_PASS as i32;
    };
    let Some(cfg) = CONTAIN_CFG.get(0) else {
        return xdp_action::XDP_PASS as i32;
    };
    let dst = state.parsed.view.dst_addr;
    let deepest = match LPM4A.get(&Key::new(32, [dst[0], dst[1], dst[2], dst[3]])) {
        Some(bucket) => *bucket,
        None => NO_BUCKET,
    };
    let fill = fill_candidates(deepest, cfg.v4_always_start, cfg.v4_family_end);
    if fill.overflow {
        contain_add(CONTAIN_FALLBACKS, 1);
        // SAFETY: a tail call never returns on success; on failure control
        // falls through to the verdict, which is the shipped entry's own
        // fail-open contract. The loader wires every tier before an entry
        // attaches, so an empty slot is a startup bug, and nothing was
        // evaluated here for a later walk to double-count.
        unsafe {
            let _ = TIERS_XDP.tail_call(&XdpContext::new(ctx), 0);
        }
    }
    engine::finish(&packet);
    crate::map_xdp_i32(engine::hook_verdict())
}
