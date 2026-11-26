use aya_ebpf::helpers::bpf_ktime_get_ns;
use flowspec_common::eval::rule_matches;
use flowspec_common::fib::{
    FsRuleEntry, StatsKind, ACTION_MARKING, ACTION_RATE_BYTES, ACTION_RATE_PACKETS,
    ACTION_REDIRECT, ACTION_TRAFFIC_ACTION, MAX_ACTIONS,
};
use flowspec_common::wire::{TA_SAMPLE, TA_TERMINAL};

use crate::maps::{bump, bump_global, selected_rules, REDIR, RULE_SLOTS, TOKENS};
use crate::packet::PktIo;
use crate::parse::{apply_dscp, parse, Parsed};

const NS_PER_SEC: u64 = 1_000_000_000;
const MIN_BYTE_BURST: u64 = 64 * 1024;
const MIN_BYTE_COST: u64 = 64;
const MIN_PACKET_BURST: u64 = 1;
const MAX_RATE: u64 = 1 << 50;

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

/// The first redirect in evaluation order, shared by `run` and
/// `apply_actions` through one pointer: two separate `&mut` scalars pushed
/// the call past the five-register BPF calling convention and the spilled
/// sixth argument became an invalid stack-arg read in the callee (E21).
struct RedirectState {
    id: u32,
    active: bool,
}

struct Rate {
    per_sec: u64,
    cost: u64,
    burst: u64,
}

struct RuleRef<'a> {
    id: u32,
    entry: &'a FsRuleEntry,
}

#[inline(never)]
pub fn run(io: &impl PktIo) -> Verdict {
    let parsed = match parse(io) {
        Some(parsed) => parsed,
        None => {
            // Malformed and unsupported frames pass like a no-match packet
            // and are counted in the global (no-match) row: the data plane
            // cannot attribute them to a rule, so no per-rule counter can
            // hold them (E5).
            bump_global(StatsKind::Passed);
            return Verdict::Pass;
        }
    };
    let rules = selected_rules();
    // Branch-light scan: rule_matches() returns false for disabled/empty
    // slots, so every slot is evaluated unconditionally (no data-dependent
    // break per slot). The per-hit branches below are linear in the rule
    // count, which keeps the verifier's state space linear.
    let mut matched = false;
    // First redirect in evaluation order wins; a T=1 rule keeps the scan
    // going so its redirect and the later rules' actions are collected
    // together (RFC 8955 §7.3, E2). Plain scalars behind one pointer: an
    // Option made LLVM pack the value with `<<= 32` into a register the
    // verifier still types as a pointer (E20), and separate &mut scalars
    // pushed apply_actions past the five-register BPF calling convention so
    // the sixth argument spilled to the stack, which a callee may not read
    // (invalid read from stack arg). One pointer stays inside the budget.
    let mut redirect = RedirectState {
        id: 0,
        active: false,
    };
    for rule_id in 0..RULE_SLOTS {
        let entry = match rules.get(rule_id) {
            Some(entry) => entry,
            None => break,
        };
        if !rule_matches(entry, &parsed.view) {
            continue;
        }
        matched = true;
        bump(rule_id, StatsKind::Matched);
        let rule = RuleRef { id: rule_id, entry };
        match apply_actions(io, &parsed, rule, &mut redirect) {
            Outcome::Drop => {
                bump(rule_id, StatsKind::Dropped);
                return Verdict::Drop;
            }
            Outcome::Pass { terminal } => {
                bump(rule_id, StatsKind::Passed);
                // RFC 8955 §7.3: terminal SET keeps evaluating subsequent
                // rules; CLEAR stops at this rule.
                if !terminal {
                    break;
                }
            }
        }
    }
    // The global row is the no-match row (maps.rs, store/mod.rs): a packet
    // any rule matched is already charged to that rule, so the global
    // counter advances only when the scan matched nothing (E5).
    if !matched {
        bump_global(StatsKind::Passed);
    }
    if redirect.active {
        // An id without a REDIR entry fails open: the packet keeps its
        // normal path (visible as the rule's passed counter).
        match redirect_ifindex(redirect.id) {
            Some(ifindex) => Verdict::Redirect(ifindex),
            None => Verdict::Pass,
        }
    } else {
        Verdict::Pass
    }
}

#[inline(never)]
fn apply_actions(
    io: &impl PktIo,
    parsed: &Parsed,
    rule: RuleRef<'_>,
    redirect: &mut RedirectState,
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
                // configured rate or 64 KiB, whichever is larger, so a
                // 1000 B/s rule still admits a 64 KiB burst; the cost is the
                // packet length with a 64-octet floor so tiny frames cannot
                // ride the byte rate. TOKENS is keyed by the rule slot, so a
                // rule carrying both a byte and a packet rate shares one
                // bucket and the two actions interfere — explicitly allowed
                // by RFC 8955 §7.1/§7.2.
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
                // Marked counts rewrites that landed, not attempts (E14).
                if apply_dscp(io, parsed, action.dscp) {
                    bump(rule_id, StatsKind::Marked);
                }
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
        // only by the whole seconds actually credited. Setting it to `now`
        // per packet (as this code once did) made a flow that never went
        // quiet for a full second refill nothing, so the policer passed its
        // burst and then dropped every packet of a continuous stream (E1).
        let elapsed = now.saturating_sub(bucket.last_ns);
        let seconds = elapsed / NS_PER_SEC;
        // seconds * NS_PER_SEC <= elapsed by construction, and elapsed is a
        // ktime delta, so the product cannot wrap: a plain multiply keeps the
        // 128-bit saturating_mul (which lowers to a __multi3 helper the eBPF
        // runtime does not provide) out of the object.
        bucket.last_ns = bucket.last_ns.saturating_add(seconds * NS_PER_SEC);
        let refill = refill_tokens(rate.per_sec, seconds, rate.burst);
        bucket.tokens = bucket.tokens.saturating_add(refill).min(rate.burst);
    }
    if bucket.tokens >= rate.cost {
        bucket.tokens -= rate.cost;
        true
    } else {
        false
    }
}

/// Whole-second refill. The sub-second remainder is intentionally not
/// accumulated in the bucket: an ns-level accumulator term made the
/// verifier's precision tracking explode (mark_precise walks over the rule
/// loop × token paths), so `last_ns` keeps the remainder implicitly by only
/// advancing across credited seconds and at most one second of credit is
/// deferred. The elapsed division lives in `take_tokens`; the per_sec == 0
/// guard here keeps a corrupt zero rate from crediting tokens (the action
/// paths already drop a zero rate before calling in). Clamped to burst.
fn refill_tokens(per_sec: u64, seconds: u64, burst: u64) -> u64 {
    if per_sec == 0 {
        return 0;
    }
    // a plain multiply, not saturating_mul: the helper call a 128-bit
    // product needs (__multi3) does not exist in the eBPF runtime, and the
    // result is clamped to burst right after, so a wrap on absurd inputs is
    // invisible here
    (per_sec * seconds).min(burst)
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
        return 0;
    }
    let mantissa = u64::from(bits & 0x007f_ffff) | 0x0080_0000;
    // value = mantissa * 2^(unbiased - 23). The shift amount is clamped to
    // [-63, 63]: an unbounded shift register makes the verifier reject the
    // program (E22). A large negative shift saturates to 0, which is the
    // correct decode for tiny rates; positive overflow is clamped by
    // .min(MAX_RATE) afterwards.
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
