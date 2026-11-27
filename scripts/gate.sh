#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Formatting first: it needs no compilation, so style drift fails fastest.
cargo fmt --all --check
# Every markdown prose line is one sentence: it ends with a period+newline and
# carries no mid-sentence period (fences, headings, table rows, blockquotes
# (GitHub alerts) and indented continuations are exempt).
md_violations=$(awk '/^```/ { fence = !fence; next } fence { next } /^#/ { next } /^\|/ { next } /^>/ { next } /^[[:space:]]*$/ { next } $0 !~ /[.。]$/ { print FILENAME ":" FNR ": missing terminal period"; next } $0 ~ /[.。][[:space:]]/ { print FILENAME ":" FNR ": mid-sentence period" }' README.md CHANGELOG.md)
[ -z "$md_violations" ] || { echo "::error::markdown lines must end with a period:"; echo "$md_violations"; exit 1; }
cargo build --workspace --exclude flowspec-ebpf
# flowspec-common is the no_std contract between the control plane and the
# data plane; the default-feature build above does not prove it still
# compiles without std.
cargo build -p flowspec-common --no-default-features
cargo clippy -p flowspec-common -p flowspec-agent -p flowspec-ctl -p flowspec-gobgp -p flowspec-qa -p flowspec-metrics --all-targets -- -D warnings
cargo nextest run --no-tests=pass -p flowspec-common -p flowspec-agent -p flowspec-ctl -p flowspec-gobgp -p flowspec-qa -p flowspec-metrics
# nextest does not run doc tests, so they are exercised here explicitly.
cargo test --doc --workspace --exclude flowspec-ebpf
# The eBPF ELF's verifier budget is measured, not built: qa/probe.sh fails when
# an entry verifies above the 800,000-instruction guard, and the CI probe job
# runs it for both shipped entries whenever crates/flowspec-ebpf changes. This
# gate stays VM-free on purpose; the QA batch that boots the VM is separate.
cargo +nightly build -p flowspec-ebpf --target bpfel-unknown-none -Z build-std=core --release
echo GATE_OK
