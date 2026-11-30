#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Formatting first: it needs no compilation, so style drift fails fastest.
cargo fmt --all --check
# Every markdown prose line is one sentence: it ends with a period+newline and
# carries no mid-sentence period (fences, headings, table rows, blockquotes
# (GitHub alerts) and indented continuations are exempt).
# docs/ may be empty and SECURITY.md may not exist yet, so the optional files
# join the list only when present: an unmatched glob must never reach awk as a
# literal filename.
md_files=(README.md CHANGELOG.md)
for f in docs/*.md; do
    if [ -f "$f" ]; then
        md_files+=("$f")
    fi
done
if [ -f SECURITY.md ]; then
    md_files+=(SECURITY.md)
fi
md_violations=$(awk '/^```/ { fence = !fence; next } fence { next } /^#/ { next } /^\|/ { next } /^>/ { next } /^\[!\[/ { next } /^[[:space:]]*$/ { next } $0 !~ /[.。]$/ { print FILENAME ":" FNR ": missing terminal period"; next } $0 ~ /[.。][[:space:]]/ { print FILENAME ":" FNR ": mid-sentence period" }' "${md_files[@]}")
[ -z "$md_violations" ] || { echo "::error::markdown lines must end with a period:"; echo "$md_violations"; exit 1; }
# The QA battery and the host scripts that drive it are shell: static analysis
# is part of the gate so a quoting or guard regression fails here, not in a VM.
echo "shellcheck: $(shellcheck --version | sed -n 's/^version: //p')"
shellcheck qa/*.sh scripts/*.sh pkg/deb/*.sh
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
# The explicit build uses the channel pinned in rust-toolchain.toml, matching
# flowspec-agent/build.rs, so the gate and the shipped ELF share one compiler.
channel=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
if [ -z "$channel" ]; then
    echo "::error::no channel pinned in rust-toolchain.toml"
    exit 1
fi
cargo +"$channel" build -p flowspec-ebpf --target bpfel-unknown-none -Z build-std=core --release
# The README's Capacity and Boundaries section quotes the digest of the ELF the
# release agent embeds, which crates/flowspec-agent/build.rs publishes to
# target/qa/release/flowspec-ebpf -- the same bytes qa/vm.sh holds a round's
# guest to. The ELF carries the build's absolute paths, so the digest only
# reproduces in the workspace the receipt was taken in: GATE_RELEASE=1 builds
# that artifact and holds the README to it, while the default gate (the one CI
# runs) stays independent of the checkout path.
if [ "${GATE_RELEASE:-0}" = 1 ]; then
    cargo build --release --workspace --exclude flowspec-ebpf
    digest=$(md5sum target/qa/release/flowspec-ebpf | cut -d' ' -f1)
    # The sed script is single-quoted on purpose: \( and \) are sed groups,
    # not shell expansions.
    # shellcheck disable=SC2016
    documented=$(sed -n 's/.*release ELF.s digest is `\([0-9a-f]\{32\}\)`.*/\1/p' README.md)
    if [ "$digest" != "$documented" ]; then
        echo "::error::README quotes the release ELF digest '${documented}' but this build produced '${digest}' (target/qa/release/flowspec-ebpf): update the README line"
        exit 1
    fi
    echo "release ELF digest $digest matches README"
fi
echo GATE_OK
