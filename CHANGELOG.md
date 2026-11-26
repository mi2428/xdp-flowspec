# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-11-26

### Added

- The table-driven interpreter walk scales the enforced rule table from 64 to 1024 rules: one `bpf_loop` per packet runs the shipped per-rule body with every scan value in map scratch, so the walk verifies once — 437,581 processed instructions at 1024 entries, 43.8% of the verifier budget — instead of paying per-chunk programs.
- `flowspec-agent`: the load-only verifier probe mode (`FLOWSPEC_PROBE=<program-name>`), which measures a single program's verifier cost inside the QA VM without attaching it.
- `qa/`: the capacity scenarios S34 (the sustained delivered rate at a full table, published as a measurement) and the 1024-slot S32/S33 analogs.

### Changed

- DSCP marking defers to the end of the packet's walk (a `bpf_loop` callback cannot reach the packet context): the last mark in evaluation order wins and only that rule's Marked counter advances, a dropped packet applies no mark, and a later dscp-match rule sees the packet's original TOS — RFC 8955 §7.3 leaves interfering marks to the implementation.
- The REDIR map matches the rule table (1024 redirect targets), and the gobgp sync test's full-table fill spans four /24s for its 1022 distinct /32 prefixes.

### Removed

- The chunked tail-call chain: the CHUNKS program arrays, the generated chunk programs, and the loader's two-phase chunk wiring.

## [0.2.0] - 2026-11-26

### Added

- The chunked tail-call chain scales the enforced rule table from 2 to 64 rules: the data plane walks the table through 32 chunk programs of 2 rules each, and every chunk program is verified on its own, so the rule count no longer competes for the single-program verifier budget.
- `flowspec-common`: the rule capacity contract (`MAX_RULES`, `RULES_PER_CHUNK`, `CHUNK_COUNT`) and the chunk program array names.
- `flowspec-ebpf`: the XDP and TC chunk programs that continue the scan across the chain, with the per-packet scan state carried in a per-CPU scratch map.
- `flowspec-agent`: loads every chunk program and wires the chunk program arrays before the entry programs attach, so a chunk that fails to verify aborts startup instead of silently passing traffic.
- `qa/`: the capacity scenarios S32 (per-rule stats isolation across all 64 slots) and S33 (the 65th add is rejected with `rule_table_full`), and a 4 GiB QA VM for the scaled verifier workload.

### Fixed

- Nothing user-facing this release beyond the S12 battery rework (a validation-battery premise fix, not a product fix).

## [0.1.0] - 2026-11-26

### Added

- `flowspec-common`: `no_std` shared types — the FlowSpec NLRI wire codec for RFC 8955 and RFC 8956, the packet match evaluator, the FS-FIB contract (`#[repr(C)]` rule entries, stats kinds, capacities), and the JSON control protocol.
- `flowspec-ebpf`: the `flowspec_xdp` and `flowspec_tc` programs — packet classification over the double-buffered rule table with discard, rate-limit, rate-limit (packets), DSCP marking, sample/terminal, and redirect actions.
- `flowspec-agent`: the tokio daemon that loads and attaches the programs, stages rules over a newline-delimited JSON unix-socket API, and publishes them with atomic double-buffer swaps (200 ms grace) plus `REDIR` map programming.
- `flowspecctl`: the control CLI (`add`, `add-nlri`, `del`, `flush`, `commit`, `dump`, `stats`).
- `flowspec-gobgp`: the GoBGP v4 gRPC integration — `flowspec-gobgpd` (polls the FlowSpec table and reconciles the agent) and `flowspec-gobgp-inject` (pushes a FlowSpec route into gobgpd).
- `flowspec-qa`: the UDP traffic generator used by the QA VM.
- `qa/`: the virtme-ng/QEMU-based VM harness exercising the data plane with real traffic (discard, atomic commit under load, rate limiting, marking, sampling, redirect, IPv6, validation batteries, GoBGP round trip).
- `scripts/gate.sh`: the one-command gate (build, clippy `-D warnings`, nextest, eBPF build).

### Known boundaries

- The rule table holds 2 rule slots with 4 flattened match slots per rule (the BPF verifier's explored-state budget caps the linear scan).
- Rate limiting is a per-CPU token bucket; on an N-CPU box the aggregate rate can reach N times the configured value.
- RFC 8955 section 6 / RFC 8956 section 5 route validation is delegated to the BGP speaker.
- VPN FlowSpec (SAFI 134) is not implemented; the adapter speaks SAFI 133.
