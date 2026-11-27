//! Load-only verifier probe mode (`FLOWSPEC_PROBE=<program-name>`).
//!
//! The mode exists for the 0.3.0 rule-scaling study: it loads exactly one
//! program from the embedded eBPF object into the kernel verifier and never
//! attaches it, so a probe program's verifier acceptance and cost can be
//! measured without touching the data plane. The program may come from either
//! section this crate declares — an XDP entry or probe, or a TC classifier
//! (the containment probe's TC twin) — and both load without an attach. The
//! output is one line on stdout so a guest driver can forward it to the
//! serial console:
//!
//! ```text
//! PROBE_RESULT=<name> outcome=loaded [insns=unavailable states=unavailable verified_insns=<n>]
//! PROBE_RESULT=<name> outcome=rejected reason=<one verifier-log line> [insns=<n> states=<peak>]
//! PROBE_RESULT=<name> outcome=error reason=<one line>
//! ```
//!
//! The bracketed fields appear only under `FLOWSPEC_VERIFIER_LOG=debug`.
//! `insns`/`states` on a rejection are the verifier's `processed` and
//! `peak_states` counters. A successful load has no verifier log through
//! aya 0.16's public API (its loader keeps only the failure log), so the
//! loaded line reports those two as unavailable and appends the kernel's
//! `verified_insns` count under its own name. That count is the verifier's
//! **processed-instruction** total, not the post-DCE program length that
//! aya's `verified_instruction_count()` doc comment describes: the
//! `flowspec_probe_chunk04` probe reports 539,222 for a 293-instruction
//! program, so a loaded probe's number is directly comparable with the
//! 1,000,000-insn verifier wall.

use std::env;

use aya::programs::{Program, ProgramError};
use aya::{EbpfLoader, VerifierLogLevel};

use crate::loader::EBPF_ELF;

const REASON_LIMIT: usize = 240;

/// Runs the probe and returns the process exit code: 0 when the program
/// loaded, 1 otherwise.
pub(crate) fn run(name: &str) -> i32 {
    let debug = matches!(env::var("FLOWSPEC_VERIFIER_LOG").as_deref(), Ok("debug"));
    match load(name, debug) {
        Ok(insns) => {
            let mut line = format!("PROBE_RESULT={name} outcome=loaded");
            if debug {
                line.push_str(" insns=unavailable states=unavailable");
                match insns {
                    Some(insns) => line.push_str(&format!(" verified_insns={insns}")),
                    None => line.push_str(" verified_insns=unavailable"),
                }
            }
            println!("{line}");
            0
        }
        Err(Failure::Rejected {
            reason,
            insns,
            states,
            log,
        }) => {
            let mut line = format!("PROBE_RESULT={name} outcome=rejected reason={reason}");
            if debug {
                if let Some(insns) = insns {
                    line.push_str(&format!(" insns={insns}"));
                }
                if let Some(states) = states {
                    line.push_str(&format!(" states={states}"));
                }
            }
            println!("{line}");
            if debug {
                // The one-line reason can miss the actual complaint when the
                // verifier log's shape differs from the extraction patterns;
                // the full log lets the host-side read decide.
                for entry in log.lines() {
                    eprintln!("VERIFIER {entry}");
                }
            }
            1
        }
        Err(Failure::Error(reason)) => {
            println!(
                "PROBE_RESULT={name} outcome=error reason={}",
                one_line(&reason)
            );
            1
        }
    }
}

enum Failure {
    Rejected {
        reason: String,
        insns: Option<u64>,
        states: Option<u64>,
        log: String,
    },
    Error(String),
}

/// Builds the embedded object and loads only `name`, returning its verified
/// instruction count when the kernel exposes it.
fn load(name: &str, debug: bool) -> Result<Option<u32>, Failure> {
    let level = if debug {
        VerifierLogLevel::DEBUG | VerifierLogLevel::STATS
    } else {
        VerifierLogLevel::empty()
    };
    let mut bpf = EbpfLoader::new()
        .verifier_log_level(level)
        .load(EBPF_ELF)
        .map_err(|err| Failure::Error(format!("loading the embedded eBPF object: {err}")))?;
    let program = bpf
        .program_mut(name)
        .ok_or_else(|| Failure::Error(format!("the eBPF object has no {name} program")))?;
    let verified = match program {
        Program::Xdp(program) => match program.load() {
            Ok(()) => program
                .info()
                .ok()
                .and_then(|info| info.verified_instruction_count()),
            Err(err) => return Err(rejected(name, err)),
        },
        Program::SchedClassifier(program) => match program.load() {
            Ok(()) => program
                .info()
                .ok()
                .and_then(|info| info.verified_instruction_count()),
            Err(err) => return Err(rejected(name, err)),
        },
        _ => {
            return Err(Failure::Error(format!(
                "{name} is not an XDP or TC program"
            )))
        }
    };
    Ok(verified)
}

/// Classifies a failed load: a `BPF_PROG_LOAD` that returned a verifier log
/// was rejected by the verifier, and everything else (EPERM without CAP_BPF,
/// ENOMEM before check) never reached it.
fn rejected(name: &str, err: ProgramError) -> Failure {
    match err {
        ProgramError::LoadError {
            io_error,
            verifier_log,
        } => {
            let log = verifier_log.to_string();
            if log.trim().is_empty() {
                return Failure::Error(format!("loading {name}: {io_error}"));
            }
            let reason = rejection_reason(&log).unwrap_or_else(|| io_error.to_string());
            Failure::Rejected {
                reason,
                insns: verifier_stat(&log, "processed"),
                states: verifier_stat(&log, "peak_states"),
                log,
            }
        }
        err => Failure::Error(format!("loading {name}: {err}")),
    }
}

/// Reads `<key> <number>` from the verifier's stats line
/// (`processed 1000001 insns (limit 1000000) ... peak_states 131319 ...`).
fn verifier_stat(log: &str, key: &str) -> Option<u64> {
    let line = log.lines().find(|line| line.contains("processed "))?;
    let mut tokens = line.split_whitespace();
    while let Some(token) = tokens.next() {
        if token == key {
            return tokens.next().and_then(|value| value.parse().ok());
        }
    }
    None
}

/// Picks the verifier's complaint out of the log: the last line carrying an
/// error marker, else the last line that is neither the stats line nor an
/// instruction dump.
fn rejection_reason(log: &str) -> Option<String> {
    const MARKERS: [&str; 8] = [
        "invalid",
        "not allowed",
        "too complex",
        "unbounded",
        "unsupported",
        "unknown",
        "cannot",
        "exceed",
    ];
    let mut marked = None;
    for line in log.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("processed ") {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if MARKERS.iter().any(|marker| lower.contains(marker)) {
            marked = Some(line);
        }
    }
    if let Some(line) = marked {
        return Some(one_line(line));
    }
    let fallback = log.lines().rev().map(str::trim).find(|line| {
        !line.is_empty() && !line.starts_with("processed ") && !looks_like_dump(line)
    })?;
    Some(one_line(fallback))
}

fn looks_like_dump(line: &str) -> bool {
    line.as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_digit())
        && line.contains(": (")
}

fn one_line(text: &str) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= REASON_LIMIT {
        collapsed
    } else {
        let mut truncated: String = collapsed.chars().take(REASON_LIMIT).collect();
        truncated.push_str("...");
        truncated
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REJECTED: &str = "\
0: (bf) r6 = r1
invalid bpf_context access off=0 size=4
R1 type=scalar expected=fp
processed 1000001 insns (limit 1000000) max_states_per_insn 41 total_states 54591 peak_states 3703 mark_read 116";

    #[test]
    fn verifier_stats_come_from_the_processed_line() {
        assert_eq!(verifier_stat(REJECTED, "processed"), Some(1_000_001));
        assert_eq!(verifier_stat(REJECTED, "peak_states"), Some(3703));
        assert_eq!(verifier_stat("", "processed"), None);
    }

    #[test]
    fn rejection_reason_prefers_the_error_line() {
        assert_eq!(
            rejection_reason(REJECTED).as_deref(),
            Some("invalid bpf_context access off=0 size=4")
        );
    }

    #[test]
    fn rejection_reason_falls_back_past_the_stats_line_and_dumps() {
        let log = "\
0: (bf) r6 = r1
last insn is not an exit or jmp
processed 6 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0";
        assert_eq!(
            rejection_reason(log).as_deref(),
            Some("last insn is not an exit or jmp")
        );
    }

    #[test]
    fn one_line_collapses_whitespace_and_caps_length() {
        let long = "x ".repeat(REASON_LIMIT);
        let line = one_line(&long);
        assert!(!line.contains('\n'));
        assert_eq!(line.chars().count(), REASON_LIMIT + 3);
    }
}
