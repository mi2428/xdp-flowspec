# xdp-flowspec

A BGP FlowSpec data plane for Linux, built to RFC 8955 and RFC 8956.
FlowSpec routes learned from GoBGP are enforced by XDP and TC eBPF programs, at kernel speed and without recompiling anything on a rule change.

## Architecture

```mermaid
flowchart TB
    gobgpd["gobgpd (BGP daemon)"] -- "FlowSpec routes" --> adapter["flowspec-gobgpd"]
    ctl["flowspecctl"] -- "NDJSON" --> agent["flowspec-agent"]
    adapter -- "NDJSON" --> agent
    exporter["flowspec-metrics"] -- "poll" --> agent

    subgraph kernel["Kernel — data plane"]
        direction TB
        pin(["packets in"]) --> xdp["flowspec_xdp — XDP ingress"]
        xdp -- "match + act" --> tc["flowspec_tc — TC egress"]
        tc -- "pass / redirect" --> pout(["packets out"])
        xdp -.-> fib[("FS-FIB (BPF maps)<br/>RULES0 / RULES1 + ACTIVE double-buffered,<br/>REDIR, STATS / TOKENS")]
        tc -.-> fib
    end

    agent -- "attach hooks, stage + commit rules, pin maps" --> fib
```

Rule updates are data-only: a commit swaps between two rule buffers atomically, and the programs are never recompiled or reloaded while rules change.

## Features

- 16,384-rule table enforced at XDP ingress and TC egress, with a containment walk that evaluates the rules a packet can match instead of the populated table size.
- Multi-NIC and VRF support: one agent serves up to 8 VRF instances with per-instance eBPF objects, and SAFI 134 (VPN FlowSpec) rules install into the VRF their route distinguisher maps to.
- Per-rule counters and per-CPU token-bucket rate limiting (discard, rate-limit, DSCP mark, sample, redirect), exported as Prometheus metrics.
- A 95-scenario VM QA battery that drives the real data plane with forged traffic, plus a load-only verifier probe measuring every shipped program against an 800,000-instruction guard.

## Quick start

Build with the pinned nightly toolchain ([`rust-toolchain.toml`](rust-toolchain.toml)) plus `bpf-linker` and `cargo-nextest`.

```sh
make build   # the host workspace (the eBPF ELF is built and digest-checked by make gate)
make test    # the nextest suite
```

On Arch Linux, [`pkg/PKGBUILD`](pkg/PKGBUILD) packages the agent, the CLI, the adapter and the exporter with their systemd units and `/etc/conf.d` files.

## Usage

Set the interface in `/etc/conf.d/flowspec-agent` (`FLOWSPEC_IFACE=eth0`, optionally `FLOWSPEC_OPTS="--xdp-mode native --iface eth1"` and `FLOWSPEC_VRF_TABLE=/etc/flowspec/vrf-table.json`), the pairing in `/etc/conf.d/flowspec-gobgpd` (`FLOWSPEC_GOBGP=127.0.0.1:50051`, `FLOWSPEC_FAMILY=v4`, `FLOWSPEC_POLL_SECS=5`), then enable the units.

```sh
systemctl enable --now flowspec-agent flowspec-gobgpd-adapter flowspec-metrics
```

`flowspecctl` speaks newline-delimited JSON over the agent's unix socket (`--socket`, default `/run/flowspec/agent.sock`; `--vrf NAME` scopes a request to one instance), and stages rules until a commit.

```console
$ flowspecctl add-nlri --nlri 060120c0a86402 --action '[{"kind":"discard"}]' --commit
rule 1 added in default
$ flowspecctl dump
vrf: default
active: true
[
  {
    "rule_id": 1,
    "actions": [
      {
        "kind": "discard"
      }
    ],
    "nlri_hex": "060120c0a86402",
    "vrf": "default"
  }
]
$ flowspecctl stats
rule_id  matched  passed  sampled  dropped  marked
1        20       0       20       0        0
GLOBAL   20       0       20       0        0
contain: capped=0 fallbacks=0 candidates=1
```

`add` and `add-nlri` stage rules until `--commit` (or a later `commit`), `del` and `flush` publish right away unless `--stage` is passed, and a staged flush must span every connection with `--all-staged` because each flowspecctl run opens its own connection.
Structured rules without an address or flow-label component default to the IPv4 family; pass `--family` explicitly for family-independent matches.

Pair it with GoBGP: `flowspec-gobgpd` polls gobgpd's FlowSpec table every `--poll-secs` (default 5) and reconciles the agent's rule set from each full snapshot, so a lost connection or an agent restart self-heals on the next poll.

```sh
flowspec-gobgpd --gobgp 127.0.0.1:50051 --agent /run/flowspec/agent.sock --family v4 --redirect-ifindex 5
```

`--family` takes `v4`, `v6`, `vpn-v4` or `vpn-v6`; the `vpn-*` families poll the RD-scoped table and install SAFI 134 rules into the VRF their route distinguisher maps to.
A BGP-learned redirect needs an egress interface the route target does not carry: `--redirect-ifindex N` maps every redirect target to one interface, and the agent's `--redirect-table <FILE>` maps them per target for rules submitted over the JSON API.

## Monitoring

The exporter serves the counters as Prometheus text.

```console
$ curl -s 127.0.0.1:9105/metrics | grep flowspec_agent_up
flowspec_agent_up 1
flowspec_vrf_up{vrf="default"} 1
```

Alert on `flowspec_agent_up` and `flowspec_vrf_up` for outages, on `flowspec_hooks_attached{vrf, iface}` for a detached interface, and on `flowspec_unsatisfied_rules` for a FlowSpec that is advertised but not enforced.
The journal carries the rule lifecycle, greppable by product.

```sh
journalctl -u flowspec-agent -g 'FLOWSPEC_ELF_MD5|flowspec-agent running'
journalctl -u flowspec-gobgpd-adapter -g 'flowspec rule installed|a FlowSpec rule is NOT enforced'
```

## Capacity and limits

- The rule table holds 16,384 slots; a rule carries at most 4 flattened match slots and 4 actions, and a rule with an empty action list (match-and-count) stops the evaluation scan for matching traffic.
- Each commit partitions the published rules by first-component destination prefix into a longest-prefix trie with a 64-candidate cap, and a packet past the cap (or the 8-prefix chain depth) tail-calls the full 16-tier interpreter walk, so the worst case stays correct while the count scales with the tier count.
- The measured floors: the fallback tier drains 500,000 packets through all 16,384 slots at ~2,500 pps, and the containment fast path absorbs a 100,000-pps offer at candidate counts 1, 16 and 64 (the receipts are referenced in [`docs/OPERATIONS.md`](docs/OPERATIONS.md)), so the table is a policy-capacity boundary, not a line-rate claim.
- The kernel verifies each program at load against a 1,000,000-instruction budget, and the release ELF's digest is `d547f0d740020754fe24d95eca2fd829`: the containment entry measures 769,734 and the fallback tier 668,298 processed instructions, re-measured by the load-only probe on every data-plane change because the counts drift with the ELF layout.
- Rate limiting is a per-CPU token bucket, so an N-CPU host can pass up to N times a rule's configured rate.
- Each VRF instance is one full eBPF object load with its own pinned map set under `/sys/fs/bpf/flowspec/<vrf>`, and a global (SAFI 133) rule is never merged into named VRFs.

> [!IMPORTANT] Requirements
> - The agent needs root or CAP_BPF plus CAP_NET_ADMIN, `/sys/fs/bpf` mounted as bpffs, and Linux 6.6 or newer for TCX egress.
> - The build needs the pinned nightly toolchain with `rust-src`, plus `bpf-linker` and `cargo-nextest`.

> [!IMPORTANT] Operational semantics
> - Enforcement is fail-open by design: packets the parser does not model (three or more VLAN tags, MPLS multicast and multi-label stacks, PPPoE discovery, non-IP payloads) pass unfiltered, and a crashed agent stops enforcing instead of dropping traffic.
> - The adapter withdraws only rules its ownership state file (`/run/flowspec/installed-<family>.json`) proves it installed, so run one adapter per agent, family and SAFI table.
> - An upgrade whose map layout changed parks the old pin directory under a versioned name and starts with an empty rule set, which the adapter republishes at its next poll.

## Documentation

- [`docs/OPERATIONS.md`](docs/OPERATIONS.md) — the `FLOWSPEC_*` knobs per unit, the `flowspecctl` command reference, the journal log products and the metric catalogue, with the capacity receipts.
- [`docs/rfc/rfc8955.txt`](docs/rfc/rfc8955.txt) and [`docs/rfc/rfc8956.txt`](docs/rfc/rfc8956.txt) — the FlowSpec specifications this data plane implements.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [GPL-2.0](LICENSE-GPL-2.0), matching the crates' SPDX identifier `MIT OR GPL-2.0-or-later`.
