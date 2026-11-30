# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.9.2] - 2026-11-30

### Added

- A tag-triggered release workflow that builds x86_64 and aarch64 on GitHub-hosted runners inside Debian 12 containers, publishes both AUR packages, and then publishes the GitHub Release.
- `xdp-flowspec-bin` on the AUR, plus `scripts/aur-publish.sh` to fill its checksums from a release and push both AUR repositories.
- A `pkg/deb/build-deb.sh` builder for the release `.deb`, and a Debian 12 install smoke test in `scripts/build-in-debian12.sh`.

### Fixed

- The gRPC bindings build with the protoc and well-known includes from `protoc-bin-vendored`, so Debian 12's protoc 3.21 no longer rejects `debug_redact` and a clean chroot needs no distro protobuf.
- The agent's eBPF build uses the channel pinned in `rust-toolchain.toml` instead of whatever `rustup run nightly` resolves to, so a distro build installs rust-src once and stays on the validated compiler.

### Changed

- Version 0.9.2; the data plane sources are unchanged from 0.9.1.
- The release binaries are built in Debian 12 containers and require glibc 2.34 or newer.
- The release workflow requires a public repository, because AUR and release assets are fetched anonymously.
- The README documents the AUR, `.deb` and tarball install channels.

## [0.9.1] - 2026-11-30

### Added

- `SECURITY.md`, a `Makefile` and a pre-commit helper.
- The gate runs shellcheck over every tracked script and holds `docs/*.md` and `SECURITY.md` to the prose rule.

### Changed

- The README restructured as an onboarding document, with the recorded corrections applied.
- The systemd units hardened; the crate manifests carry 0.9.1 and the crates.io metadata.
- The PKGBUILD gained `backup=()` for the installed `/etc/conf.d` files.
- The probe re-run on the 0.9.1 ELF: 769,734 / 720,222 / 668,298 instructions, unchanged from 0.9.0.

## [0.9.0] - 2026-11-30

### Fixed

- A staged withdrawal keeps its ownership proof until publication, so a failed publish, an agent death or a failed sweep commit stays recoverable.
- Withdrawals are corroborated against the instance dump; a stale recorded id can no longer delete another identity's rule, and an unreadable dump holds the withdrawal.
- The startup sweep records its staged withdrawals, so a failed sweep commit re-delivers on the next poll.
- The discharge verifies the data plane before dropping proofs.

### Added

- S88: a kill-storm scenario pinning the withdrawal durability end to end.

### Changed

- Only `flowspec-gobgp` changed; the eBPF and every other tree are source-identical to v0.8.0, and four battery runs report `pass=95 fail=0` on one ELF digest.

## [0.8.0] - 2026-11-29

### Fixed

- VPN rules keep their route-distinguisher coverage across restarts (`RULE_RDS`).
- The adapter withdraws only rules it can prove it installed, and the startup sweep holds while any RD is unreadable.
- A refused VPN replacement restores the working rule it had staged for removal.
- The NLRI decode canonicalizes the wire forms gobgpd emits; conflicting actions and malformed shapes are refused.

### Added

- The battery grows from 72 to 94 scenarios: the RD lifecycle, IPv6, native and generic XDP, exporter faults, and the refusal receipt.
- The probe re-run: 769,734 / 720,222 / 668,298 instructions, inside the 800,000 guard.

### Changed

- Handler panics are contained; the hook watchdog exits the agent on a detached interface.
- The pin root is locked against a second agent; unknown predecessor pins are parked.

## [0.7.0] - 2026-11-28

### Fixed

- The silent in-place 0.5.0 to 0.6.0 upgrade: the agent re-adopts the pinned rule set at startup.
- VPN withdrawals deleted by numeric id across instances; action changes and RD remaps replace correctly now.
- The PKGBUILD builds in a clean chroot and passes `FLOWSPEC_OPTS` as an argument list.

### Added

- The control protocol names the instance end to end: `--vrf` and `--rd` selectors, `dump --all`, staged listings, commit skips, `ambiguous_rule`.
- SAFI 134 records per-RD coverage; `del --rd` drops one RD while the rest keep enforcing.
- `flowspec-metrics` follows every VRF instance and exports the unenforced-rule set.
- The QA suite grows from 53 to 72 scenarios.

### Changed

- IPv6 fragments attribute their transport protocol; a dropped packet no longer counts as marked.
- The ELF identity gate reads the agent's own reported digest; the probe fails the gate above 800,000 instructions.
- `flush --stage` is connection-scoped; every scenario starts from a flushed table.

## [0.6.0] - 2026-11-27

### Added

- The containment walk: a longest-prefix trie evaluates at most 64 candidates and overflows to the 16-tier walk.
- Per-VRF eBPF instances (up to 8), multi-NIC attach, the VRF inventory file, and SAFI 134 enforcement into the mapped VRF.
- `flowspecctl` gains `--vrf`; `flowspec-metrics` labels every series with its instance.
- The QA batch grows to 52 scenarios with a multi-veth, multi-netns topology.

### Changed

- SAFI 134 rules commit on the add itself, because the default-scoped cycle commit cannot publish them.
- DSCP mark-then-match measured at 773,440 instructions and pinned by a scenario over real traffic.
- The eBPF hot path stays byte-identical across the per-VRF work.

## [0.5.0] - 2026-11-27

### Added

- QinQ, single-label MPLS and PPPoE parse; unmodeled frames pass unfiltered with every case named.
- Slot-shift migration keeps per-rule counters and token buckets across higher-precedence installs.
- The FS-FIB maps pin under bpffs; a crashed agent's stale egress filter is replaced at attach.
- `--redirect-table` maps route targets to egress ifindexes per target.
- `flowspec-metrics`, the systemd units and the PKGBUILD land.

### Changed

- Fractional token refill removes the 64 KiB minimum burst; the ceiling is `u64::MAX / 1e9`.
- The composed containment probe measures 772,168 instructions, a 3.5% margin on the 800,000 guard.

## [0.4.0] - 2026-11-26

### Added

- 16 precedence tiers of 1,024 slots chained by tail calls scale the table to 16,384 rules.
- The undo log replaces the per-request whole-set clone; the adapter lands one commit per cycle.
- S34 derives the sustained walked rate from the sample counter over a fixed window.

### Changed

- The tail-calling programs declare manual BTF entries returning `i32` (kernel 7.2.11 rejects `unsigned int`).

## [0.3.0] - 2026-11-26

### Added

- A `bpf_loop` interpreter walk scales the table to 1,024 rules at 43.8% of the verifier budget.
- The load-only verifier probe mode (`FLOWSPEC_PROBE`).

### Changed

- DSCP marking defers to the end of the walk; the last mark wins and a dropped packet applies none.
- The REDIR map grows to 1,024 targets.

### Removed

- The chunked tail-call chain: the CHUNKS program arrays and the loader wiring.

## [0.2.0] - 2026-11-26

### Added

- 32 chunk programs of 2 rules chain the table to 64 rules, each verified on its own.
- `flowspec-common` pins the capacity contract; the agent wires the chunk arrays before attach.
- QA: per-slot stats isolation, `rule_table_full`, and a 4 GiB verifier VM.

## [0.1.0] - 2026-11-26

### Added

- `flowspec-common`: the no_std NLRI codec, the match evaluator, the FS-FIB contract and the JSON protocol.
- `flowspec-ebpf`: the XDP and TC programs enforcing the double-buffered rule table.
- `flowspec-agent`: the daemon staging rules over a unix socket with atomic double-buffer publishes.
- `flowspecctl`, `flowspec-gobgp` (the adapter and the inject tool), `flowspec-qa` and the VM harness with the gate.
