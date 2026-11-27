use flowspec_common::eval::{rule_matches, MarkedDscp};
use flowspec_common::fib::{
    FsRuleEntry, StatsKind, ACTION_MARKING, ACTION_RATE_BYTES, ACTION_RATE_PACKETS,
    ACTION_REDIRECT, ACTION_TRAFFIC_ACTION, MAX_ACTIONS,
};
use flowspec_common::rate::{
    refill_span_ns, refill_tokens, MAX_RATE, MIN_BYTE_BURST, MIN_BYTE_COST, MIN_PACKET_BURST,
};
use flowspec_common::wire::{TA_SAMPLE, TA_TERMINAL};

use aya_ebpf::helpers::bpf_loop;

use core::ffi::c_void;

use crate::maps::{
    active_generation, bump, bump_global, read_state, rules_for_generation, write_state, REDIR,
    STATE, TIER_SLOTS, TOKENS,
};
use crate::packet::PktIo;
use crate::parse::{apply_dscp, parse, Parsed};
use aya_ebpf::helpers::bpf_ktime_get_ns;

pub enum Verdict {
    Pass,
    Drop,
    Redirect(u32),
}

enum Outcome {
    Drop,
    /// Every traffic filtering action of the rule was applied without a
    /// drop. `terminal` is the rule's T bit. Any rt-redirect the rule
    /// resolved is recorded through the caller's redirect state (plain
    /// scalars) instead of riding in this enum: an `Option<u32>` field made
    /// LLVM pack the value with `<<= 32` into a register the verifier still
    /// types as a pointer, and pointer shifts are rejected outright (E20).
    Pass {
        terminal: bool,
    },
}

/// The first redirect in evaluation order, shared by the interpreter walk
/// and `apply_actions` through one pointer: two separate `&mut` scalars pushed
/// the call past the five-register BPF calling convention and the spilled
/// sixth argument became an invalid stack-arg read in the callee (E21).
#[derive(Clone, Copy)]
pub struct RedirectState {
    id: u32,
    active: bool,
}

pub struct Rate {
    per_sec: u64,
    cost: u64,
    burst: u64,
}

pub struct RuleRef<'a> {
    id: u32,
    entry: &'a FsRuleEntry,
}

/// Interfering DSCP marks collect here during the walk and apply once per
/// packet in the entry: a `bpf_loop` callback cannot reach the packet
/// context, and RFC 8955 §7.3 leaves interfering marks to the
/// implementation — the last mark in evaluation order wins, so the packet
/// sees exactly what sequential writes would have left, and Marked counts
/// only the write that lands (E14).
#[derive(Clone, Copy)]
pub struct PendingMark {
    pub active: bool,
    pub dscp: u8,
    pub rule_id: u32,
}

/// The per-packet scan state carried through the interpreter walk in the
/// per-CPU scratch: the parsed packet view (the walk re-parses nothing), the
/// generation the packet pinned at entry (a commit flipping ACTIVE mid-walk
/// must not tear one packet's scan across two rule sets), the collected
/// redirect, the pending mark, and the scan stop flag.
#[derive(Clone, Copy)]
pub struct ScanState {
    pub parsed: Parsed,
    pub generation: u32,
    /// Base slot of the tier currently being walked: the one `scan_cb`
    /// serves every tier through this field, written before each `bpf_loop`.
    pub tier_base: u32,
    pub redirect: RedirectState,
    pub matched: bool,
    pub pending: PendingMark,
    pub stop: Stop,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Keep,
    /// RFC 8955 §7.3: a rule whose terminal bit is CLEAR stops the scan.
    Terminal,
    Drop,
}

// The entry hook: parse, initialize the scratch, and tell the caller to
// walk the ACTIVE table. A packet the parser cannot attribute passes now and is
// counted in the global (no-match) row: the data plane cannot attribute it
// to a rule, so no per-rule counter can hold it (E5).
pub fn begin<P: PktIo>(io: &P) -> bool {
    match parse(io) {
        Some(parsed) => {
            // The generation is pinned at entry: a commit flipping ACTIVE
            // mid-walk must not tear one packet's scan across two rule
            // sets (the design review's HIGH blocker).
            let generation = active_generation();
            write_state(&ScanState {
                parsed,
                generation,
                tier_base: 0,
                redirect: RedirectState {
                    id: 0,
                    active: false,
                },
                matched: false,
                pending: PendingMark {
                    active: false,
                    dscp: 0,
                    rule_id: 0,
                },
                stop: Stop::Keep,
            });
            true
        }
        None => {
            bump_global(StatsKind::Passed);
            false
        }
    }
}

/// The interpreter walk: `bpf_loop` over the ACTIVE rule table with the
/// callback running the shipped per-rule body. The loop is verified once —
/// the callback's carried state lives in the map scratch, not in the loop
/// frame — so the rule count scales with the map instead of the verifier
/// budget: measured on kernel 7.2.11, 1024 real-entry iterations verify at
/// 437,581 processed instructions (43.8% of the 1M budget) where the plain
/// bounded loop over the same body is rejected at the wall.
/// Walks tier `tier` of the ACTIVE table: `bpf_loop` over the tier's
/// [`TIER_SLOTS`]-slot slice, with the scan state carried in the per-CPU
/// scratch. Tier 0 parses the packet and initialises the scratch; the later
/// tiers re-derive the packet view from the scratch. Returns whether the stop
/// flag is still `Keep` after the walk — the caller tail-calls the next tier in
/// that case (it owns the raw context the tail call needs), and otherwise
/// applies the pending mark and maps the verdict from the scratch.
///
/// The entry is not a trampoline: `flowspec_xdp` inlines this function — parse,
/// containment lookup, plan and `bpf_loop` — and still tail-calls the tier
/// chain, so "the call graph carries the parse subprograms" is not what decides
/// the load. Two things do, and neither is the graph: the tail call must sit in
/// the program's main frame, which is why the body is `#[inline(always)]` and
/// the entry is the manual `#[unsafe(no_mangle)] extern "C" fn … -> i32` shape
/// (an `int` BTF return, the form the kernel's check_btf hardening requires for
/// a tail-calling program — `probe.rs`'s header carries the measurement), and
/// the graph must stay under the verifier budget, where inlining is the cheaper
/// shape: behind one call boundary the same graph verified at 831,856 processed
/// instructions against ~772,829 inline (`contain.rs`'s walk notes).
/// The result of one tier's walk: `BeginFailed` means the parse rejected
/// the packet and the scratch was never written (the caller must pass the
/// packet unfiltered and skip the finish/verdict — the scratch still holds
/// the previous packet's state on this CPU), `Stopped` means a rule in this
/// tier stopped the scan (the collected state applies), `Keep` means the
/// walk reached the tier's end with no stop (the caller continues the chain).
pub enum TierOutcome {
    BeginFailed,
    Stopped,
    Keep,
}

pub fn tier_walk<P: PktIo>(io: &P, tier: u32) -> TierOutcome {
    if tier == 0 && !begin(io) {
        return TierOutcome::BeginFailed;
    }
    let first = tier * TIER_SLOTS as u32;
    let Some(state_ptr) = STATE.get_ptr_mut(0) else {
        return TierOutcome::BeginFailed;
    };
    // SAFETY: the slot belongs to the current CPU and XDP/TC programs do not
    // preempt each other on the same CPU.
    let state = unsafe { &mut *state_ptr };
    state.tier_base = first;
    if state.stop == Stop::Keep {
        // SAFETY: bpf_loop (helper 181) is available to XDP and TC programs
        // on the kernels this data plane targets; the callback is a static
        // function of the same object and the context is NULL — the measured
        // stack-context variant re-walked the callback per iteration
        // (peak_states 131319 at 64 slots), so the walk carries everything
        // in map scratch instead.
        unsafe {
            bpf_loop(TIER_SLOTS, scan_cb as *mut c_void, core::ptr::null_mut(), 0);
        }
    }
    if state.stop == Stop::Keep {
        TierOutcome::Keep
    } else {
        TierOutcome::Stopped
    }
}

/// Applies the pending mark after the walk, where the packet context is
/// live: a `bpf_loop` callback cannot store into the packet, so the walk
/// records the last mark in evaluation order and this applies exactly one
/// DSCP write per packet, bumping Marked only when the rewrite lands (E14).
/// A dropped packet applies no mark and charges no Marked: `Stop::Drop` is
/// already decided, the packet never reaches the wire, so the write would be
/// spent on a frame the hook discards and the counter would report marks no
/// receiver can see (0.7.0 dp F3, pinned by S53/S54/S56).
pub fn finish<P: PktIo>(io: &P) {
    let Some(state) = read_state() else {
        return;
    };
    if state.stop == Stop::Drop || !state.pending.active {
        return;
    }
    if apply_dscp(io, &state.parsed, state.pending.dscp) {
        bump(state.pending.rule_id, StatsKind::Marked);
    }
}

/// One interpreter step: the shipped per-rule body applied to one slot of
/// the ACTIVE table, with the rule and the scan state read through their map
/// pointers (no rule copy and no scan-state copy in the callback frame —
/// 512 B BPF stack cap). Production verdicts come through [`scan`]; the
/// load-only capacity probe reuses this step to measure the shipped
/// configuration's verifier cost.
///
/// Returns whether the walk stops at this rule (a drop or a terminal-CLEAR
/// match). Matching is branch-light by construction: rule_matches() returns
/// false for disabled/empty slots, so every slot is evaluated
/// unconditionally — no data-dependent bound for the verifier to range.
pub fn scan_step(rule_id: u32, entry: &FsRuleEntry, state: &mut ScanState) -> bool {
    // The pending mark rides in as an argument rather than a view field: a
    // mark collected earlier in this walk is what the deferred packet write
    // will put on the wire, so a dscp-match here compares against it, and
    // the parsed view stays read-only (the 0.5.0 scratch-view write crossed
    // the 1M wall with peak_states 149114 from an 11-instruction body change).
    let marked = MarkedDscp {
        active: state.pending.active,
        dscp: state.pending.dscp,
    };
    if !rule_matches(entry, &state.parsed.view, marked) {
        return false;
    }
    state.matched = true;
    bump(rule_id, StatsKind::Matched);
    let rule = RuleRef { id: rule_id, entry };
    match apply_actions(&state.parsed, rule, &mut state.redirect, &mut state.pending) {
        Outcome::Drop => {
            bump(rule_id, StatsKind::Dropped);
            state.stop = Stop::Drop;
            true
        }
        Outcome::Pass { terminal } => {
            bump(rule_id, StatsKind::Passed);
            // RFC 8955 §7.3: terminal SET keeps evaluating subsequent
            // rules; CLEAR stops at this rule.
            if !terminal {
                state.stop = Stop::Terminal;
                true
            } else {
                false
            }
        }
    }
}

/// One `bpf_loop` iteration: fetch the rule through the generation-pinned
/// table and the scan state through the scratch, both by map pointer, and
/// run one step. Returns 0 to continue the walk and 1 to stop (the only
/// values the verifier accepts from a `bpf_loop` callback).
unsafe extern "C" fn scan_cb(index: u64, _ctx: u64) -> u64 {
    // SAFETY: bpf_loop passes the zero-indexed loop counter; the walk count
    // is TIER_SLOTS, so the u64-to-u32 narrowing is lossless.
    let index = index as u32;
    let Some(state_ptr) = STATE.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: the pointer references the live map value owned by this CPU; a
    // bpf_loop walk stays in one softirq context, so it never migrates
    // between CPUs.
    let state = unsafe { &mut *state_ptr };
    if state.stop != Stop::Keep {
        return 1;
    }
    // The tier base was written before the loop: this callback serves every
    // tier through the scratch field, and the generation pinned at entry
    // selects the table for EVERY step (a commit flipping ACTIVE mid-walk
    // must not tear one packet's scan across two rule sets — the design
    // review's HIGH blocker, I7).
    let rule_id = state.tier_base + index;
    let Some(rule_ptr) = rules_for_generation(state.generation).get_ptr(rule_id) else {
        return 0;
    };
    // SAFETY: the pointer references the live map value for this slot.
    let entry = unsafe { &*rule_ptr };
    if scan_step(rule_id, entry, state) {
        1
    } else {
        0
    }
}

// The final verdict from the scratch state: the global row is the no-match
// row (E5), a dropped packet wins, and a collected redirect resolves
// through REDIR — an id without an entry fails open as a pass (visible as
// the rule's passed counter).
pub fn hook_verdict() -> Verdict {
    let Some(state) = read_state() else {
        return Verdict::Pass;
    };
    if !state.matched {
        bump_global(StatsKind::Passed);
    }
    if state.stop == Stop::Drop {
        return Verdict::Drop;
    }
    if state.redirect.active {
        if let Some(ifindex) = redirect_ifindex(state.redirect.id) {
            return Verdict::Redirect(ifindex);
        }
    }
    Verdict::Pass
}

#[inline(never)]
fn apply_actions(
    parsed: &Parsed,
    rule: RuleRef<'_>,
    redirect: &mut RedirectState,
    pending: &mut PendingMark,
) -> Outcome {
    let rule_id = rule.id;
    let entry = rule.entry;
    let mut terminal = false;
    let action_count = usize::from(entry.action_count).min(MAX_ACTIONS);
    // Index-based access on the fixed-size array: slicing a map pointer with
    // a runtime length does pointer math the verifier cannot bound.
    for i in 0..MAX_ACTIONS {
        if i >= action_count {
            break;
        }
        let Some(action) = entry.actions.get(i) else {
            break;
        };
        match action.kind {
            ACTION_RATE_BYTES => {
                let per_sec = rate_to_u64(action.rate);
                if per_sec == 0 {
                    return Outcome::Drop;
                }
                // E17 design values: the burst is one second of the
                // configured rate or the frame floor (MIN_BYTE_BURST),
                // whichever is larger; the cost is the packet length with a
                // 64-octet floor so tiny frames cannot ride the byte rate.
                // With fractional refill (flowspec_common::rate) this is the
                // whole burst tolerance the model grants: it no longer has to
                // absorb a whole refill period for a slow rule. TOKENS is
                // keyed by the rule slot, so a rule carrying both a byte and
                // a packet rate shares one bucket and the two actions
                // interfere — explicitly allowed by RFC 8955 §7.1/§7.2.
                let rate = Rate {
                    per_sec,
                    cost: u64::from(parsed.view.packet_len).max(MIN_BYTE_COST),
                    burst: per_sec.max(MIN_BYTE_BURST),
                };
                if !take_tokens(rule_id, rate) {
                    return Outcome::Drop;
                }
            }
            ACTION_RATE_PACKETS => {
                let per_sec = rate_to_u64(action.rate);
                if per_sec == 0 {
                    return Outcome::Drop;
                }
                let rate = Rate {
                    per_sec,
                    cost: 1,
                    burst: per_sec.max(MIN_PACKET_BURST),
                };
                if !take_tokens(rule_id, rate) {
                    return Outcome::Drop;
                }
            }
            ACTION_TRAFFIC_ACTION => {
                if action.flags & TA_SAMPLE != 0 {
                    bump(rule_id, StatsKind::Sampled);
                }
                terminal = action.flags & TA_TERMINAL != 0;
            }
            ACTION_MARKING => {
                // Marking is deferred to the end of the walk: a bpf_loop
                // callback cannot reach the packet context, and RFC 8955
                // §7.3 leaves interfering marks to the implementation — the
                // last mark in evaluation order wins, so the packet sees
                // exactly what sequential writes would have left. Marked
                // counts only the write that lands, applied once per packet
                // in the entry (E14).
                pending.active = true;
                pending.dscp = action.dscp;
                pending.rule_id = rule_id;
            }
            ACTION_REDIRECT => {
                // Defer the redirect to the end of the action list: redirect
                // interferes with no other action (RFC 8955 §7.4), so a
                // mark+redirect rule must mark the packet before forwarding
                // it, whichever order the actions arrived in. The first
                // redirect in evaluation order wins (E2).
                if !redirect.active {
                    redirect.active = true;
                    redirect.id = action.redirect_id;
                }
            }
            _ => {}
        }
    }
    Outcome::Pass { terminal }
}

// inline(never) keeps each action's locals out of apply_actions' frame:
// bpf-linker caps a BPF function's stack at 512 bytes.
#[inline(never)]
fn take_tokens(rule_id: u32, rate: Rate) -> bool {
    // SAFETY: bpf_ktime_get_ns is available to XDP and TC programs.
    let now = unsafe { bpf_ktime_get_ns() };
    let pointer = match TOKENS.get_ptr_mut(rule_id) {
        Some(pointer) => pointer,
        None => return true,
    };
    // SAFETY: the slot belongs to the current CPU and XDP/TC programs do not
    // preempt each other on the same CPU.
    let bucket = unsafe { &mut *pointer };
    if bucket.last_ns == 0 {
        bucket.tokens = rate.burst;
        bucket.last_ns = now;
    } else {
        // last_ns is the REFILL HORIZON, not the last packet time: it moves
        // only by the time the credited tokens buy (refill_span_ns), so the
        // sub-token remainder stays pending. Crediting whole seconds only
        // (as this code once did) made a flow that never went quiet for a
        // full second refill nothing, so the policer passed its burst and
        // then dropped every packet of a continuous stream (E1); moving the
        // horizon to `now` per packet would discard that remainder and starve
        // a rule slower than its own packet rate. The credit is
        // flowspec_common::rate's: whole seconds plus the sub-second
        // remainder, both plain 64-bit multiplies (a 128-bit product would
        // need the __multi3 helper, which the eBPF runtime lacks).
        let elapsed = now.saturating_sub(bucket.last_ns);
        let credit = refill_tokens(elapsed, rate.per_sec, rate.burst);
        // The step never exceeds `elapsed`, so the horizon never passes
        // `now`; a credit clamped to the burst discards its excess and still
        // advances by the time it bought. Both adds are bounded: the credit
        // and the tokens are each at most the burst, and `refill_span_ns` of a
        // credit below the burst is at most the elapsed time.
        bucket.tokens = (bucket.tokens + credit).min(rate.burst);
        bucket.last_ns += refill_span_ns(credit, rate.per_sec);
    }
    if bucket.tokens >= rate.cost {
        bucket.tokens -= rate.cost;
        true
    } else {
        false
    }
}

// inline(never): f32 decode locals stay off the apply_actions frame (512B
// BPF stack cap).
#[inline(never)]
fn rate_to_u64(rate: f32) -> u64 {
    let bits = rate.to_bits();
    if bits & 0x8000_0000 != 0 {
        return 0;
    }
    let exponent = ((bits >> 23) & 0xff) as i32;
    // E18: exponent 0xff covers +inf and NaN, and 0 covers subnormals and
    // +0; every one of them decodes to 0, which the caller turns into
    // "drop everything". RFC 8955 §7.1 assigns all-drop only to a negative
    // rate, so this is a last-resort bound for a map written around the
    // agent: the agent rejects NaN/negative/sub-1 rates at install and a
    // parallel lane adds the +inf rejection there.
    if exponent == 0 || exponent == 0xff {
        return 0;
    }
    let unbiased = exponent - 127;
    if unbiased >= 51 {
        return MAX_RATE;
    }
    if unbiased < -1 {
        // A rate below 1.0 B/s decodes to 0, which the caller turns into
        // discard-all: sub-byte rates are not expressible in the integer
        // token model, and RFC 8955 §7.1 leaves the sub-rate case to the
        // implementation.
        return 0;
    }
    let mantissa = u64::from(bits & 0x007f_ffff) | 0x0080_0000;
    // value = mantissa * 2^(unbiased - 23). The shift amount is clamped to
    // [-63, 63]: an unbounded shift register makes the verifier reject the
    // program (E22). A large negative shift saturates to 0, which is the
    // correct decode for tiny rates; a value above the supported ceiling is
    // clamped by .min(MAX_RATE) afterwards.
    let shift = (unbiased - 23).clamp(-63, 63);
    let value = if shift >= 0 {
        mantissa << (shift as u32)
    } else {
        mantissa >> ((-shift) as u32)
    };
    value.min(MAX_RATE)
}

// inline(never): map-lookup locals stay off the apply_actions frame (512B
// BPF stack cap).
#[inline(never)]
fn redirect_ifindex(redirect_id: u32) -> Option<u32> {
    let pointer = REDIR.get_ptr(&redirect_id)?;
    // SAFETY: get_ptr points at the live map value for this lookup key.
    Some(unsafe { core::ptr::read(pointer) })
}
