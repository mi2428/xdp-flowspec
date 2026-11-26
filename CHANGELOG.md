# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
