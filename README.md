# xdp-flowspec

A BGP FlowSpec data plane for Linux, built to RFC 8955 and RFC 8956.
GoBGP advertises traffic policies as FlowSpec routes; the flowspec-gobgpd adapter reconciles them into flowspec-agent, the agent holds the rule table in BPF maps, and two eBPF programs (flowspec_xdp at XDP ingress, flowspec_tc at TC egress) classify every packet against that table in the kernel.
Both planes are written in Rust: the control plane runs on tokio, the data plane is compiled to eBPF with Aya.
Rule updates are data-only: a commit publishes a new table with an atomic double-buffer swap, and the programs are never recompiled or reloaded while rules change.

## How to Use

### Build and Install

```sh
make build   # build the host workspace (the eBPF ELF is built and digest-checked by make gate)
make test    # run the nextest suite
make lint    # fmt, clippy, shellcheck and the markdown prose rule
make gate    # the full gate (scripts/gate.sh), prints GATE_OK when everything passes
make qa      # the QA VM battery (qa/vm.sh)
```

The build needs the nightly toolchain pinned by [`rust-toolchain.toml`](rust-toolchain.toml) with its `rust-src` component, plus `bpf-linker` and `cargo-nextest` (`cargo install bpf-linker --locked`, `cargo install cargo-nextest --locked`).
On Arch Linux, [`pkg/PKGBUILD`](pkg/PKGBUILD) packages the agent, the CLI, the adapter and the exporter with their systemd units and `/etc/conf.d` files: build it with makepkg and install the resulting package.

### Start the Daemons

Set the interface in `/etc/conf.d/flowspec-agent` (`FLOWSPEC_IFACE=eth0`, optionally `FLOWSPEC_OPTS="--xdp-mode native --iface eth1"` and `FLOWSPEC_VRF_TABLE=/etc/flowspec/vrf-table.json`), the pairing in `/etc/conf.d/flowspec-gobgpd` (`FLOWSPEC_GOBGP=127.0.0.1:50051`, `FLOWSPEC_FAMILY=v4`, `FLOWSPEC_POLL_SECS=5`), then enable the units.

```sh
systemctl enable --now flowspec-agent flowspec-gobgpd-adapter flowspec-metrics
```

One agent process attaches one XDP and one TC program to every interface named with `--iface` (repeatable); `--xdp-mode` takes `native` (driver XDP) or `generic` (SKB XDP, the default).
`--vrf-table <FILE>` assigns interfaces to VRF instances and maps route distinguishers to them (a JSON object with an `ifaces` section of `{"iface", "vrf"}` entries and an `rds` section of `rd-as2`/`rd-ipv4`/`rd-as4` entries); without it every interface belongs to the instance named `default`.
Without systemd the same flags run directly: `flowspec-agent --iface eth0 --xdp-mode native --socket /tmp/flowspec.sock` needs root, or CAP_BPF plus CAP_NET_ADMIN.

### Drive It with flowspecctl

`flowspecctl` speaks newline-delimited JSON over the agent's unix socket (`--socket`, default `/run/flowspec/agent.sock`; `--vrf NAME` scopes a request to one instance).

```sh
# Discard traffic toward one host, published immediately
flowspecctl add --match '[{"type":"dst-prefix","addr":"192.0.2.1","prefix_len":32}]' --action '[{"kind":"discard"}]' --commit

# Stage from raw framed NLRI hex, then publish
flowspecctl add-nlri --nlri 060120c0a86402
flowspecctl commit

flowspecctl del 1        # remove by id, published immediately
flowspecctl flush        # remove every rule, published immediately
flowspecctl stats
```

`add` and `add-nlri` stage rules until `--commit` (or a later `commit`), `del` and `flush` publish right away unless `--stage` is passed, and a staged flush must span every connection with `--all-staged` because each flowspecctl run opens its own connection.
Within one component, `"and": true` ANDs a pair with the previous one (RFC 8955 §4.2.1) and bitmask components accept `"any": true` for the any-of match.
A refusal renders on stderr with a non-zero exit, for example `error: rule_table_full: the rule table already holds 16384 rules`.

### Pair It with GoBGP

flowspec-gobgpd polls gobgpd's FlowSpec table every `--poll-secs` (default 5) and reconciles the agent's rule set from each full snapshot, so a lost connection or an agent restart self-heals on the next poll.

```sh
flowspec-gobgpd --gobgp 127.0.0.1:50051 --agent /run/flowspec/agent.sock --family v4 --redirect-ifindex 5
```

`--family` takes `v4`, `v6`, `vpn-v4` or `vpn-v6`; the `vpn-*` families poll the RD-scoped table and install SAFI 134 rules into the VRF their route distinguisher maps to.
gobgpd v4 lists a neighbor's ADJ-RIB-In only by name, so per-neighbor semantics need `--neighbor NAME`; by default the global table is polled.
A BGP-learned redirect needs an egress interface the route target does not carry: `--redirect-ifindex N` maps every redirect target to one interface, and the agent's `--redirect-table <FILE>` (a JSON array of `{target-as2 | target-ipv4 | target-as4, ifindex}` entries) maps them per target for rules submitted over the JSON API.
An action the gobgp proto cannot represent (traffic-rate-packets, 0x800c) refuses the rule with an error instead of installing it actionless.
`flowspec-gobgp-inject add|list|del` pushes and reads test routes into gobgpd for lab runs.

## What Output Appears

The journal carries one identity line per agent start and one lifecycle line per rule change.

```sh
journalctl -u flowspec-agent -g 'FLOWSPEC_ELF_MD5|flowspec-agent running'
journalctl -u flowspec-agent -g 'rebuilt the containment walk from the pinned rule buffers'
journalctl -u flowspec-gobgpd-adapter -g 'flowspec rule installed|a FlowSpec rule is NOT enforced'
```

`FLOWSPEC_ELF_MD5` names the digest of the embedded eBPF object the process loads, the rebuilt line marks a restart that re-adopted the pinned rule set, and the adapter logs `flowspec rule installed`, `flowspec rule replaced` and `a FlowSpec rule is NOT enforced` per transition.
A start that exhausts its restart attempts fires the `OnFailure` hook, which re-emits the agent's last 50 journal lines under the `flowspec-agent-failure` tag at daemon.alert.
`flowspecctl dump` prints the published set (the rules still staged follow under `staged:`), and `flowspecctl stats` prints the per-rule counters (`rule_id`, `matched`, `passed`, `sampled`, `dropped`, `marked`) with a `GLOBAL` row and a `contain: capped=<n> fallbacks=<n> candidates=<n>` trailer.

```text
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
```

The exporter (`flowspec-metrics`, compiled defaults `--listen 127.0.0.1:9105`, `--socket /run/flowspec/agent.sock`, `--poll-secs 10`) serves the counters as Prometheus text at `/metrics`.

- `flowspec_rule_matched_packets`, `flowspec_rule_passed_packets`, `flowspec_rule_sampled_packets`, `flowspec_rule_dropped_packets` and `flowspec_rule_marked_packets`, labelled `{vrf, rule_id}` per rule with the instance aggregate as `rule_id="global"`.
- `flowspec_agent_up`, `flowspec_vrf_up{vrf}` and `flowspec_agent_uptime_seconds` for reachability, with the last counters kept served next to `flowspec_agent_up 0` during an outage.
- `flowspec_contain_capped_packets`, `flowspec_contain_fallback_packets` and `flowspec_contain_candidate_total` for the containment walk's routing.
- `flowspec_hooks_attached{vrf, iface}` for the hook watchdog's per-interface liveness verdict.
- `flowspec_unsatisfied_rules` and `flowspec_unsatisfied{reason}` for the advertised FlowSpecs the adapter has not installed.

## How to Observe

Scrape `http://127.0.0.1:9105/metrics` and alert on `flowspec_agent_up` and `flowspec_vrf_up` for outages, on `flowspec_hooks_attached` for a detached interface, and on `flowspec_unsatisfied_rules` for a FlowSpec that is advertised but not enforced.
Follow the journal greps above for the rule lifecycle, and run the QA battery with `make qa` (or `bash qa/vm.sh`): it builds the release binaries, boots a `qemu-system-aarch64` VM (KVM when available, TCG otherwise) and runs the 95-scenario suite over a veth topology, printing one `SCENARIO <name> PASS/FAIL` line per scenario plus a final `QA_RESULT pass=N fail=M`.
The round fails unless the agent's logged `FLOWSPEC_ELF_MD5` matches the host build, logs land in `qa/out/` (`serial.log`), and each scenario's premise and RFC reference sit next to its implementation in [`qa/qa-scenarios.sh`](qa/qa-scenarios.sh).

> [!IMPORTANT]
> - The agent needs root or CAP_BPF plus CAP_NET_ADMIN, `/sys/fs/bpf` mounted as bpffs, and Linux 6.6 or newer for TCX egress (on older kernels the TC filter is a netlink attachment that survives an agent crash and is replaced by the next start).
> - The kernel verifies each program at load against a 1,000,000-instruction budget: the shipped containment entry measures 769,734 and the fallback tier 668,298 processed instructions on kernel 7.2.11, re-measured by the load-only probe on every data-plane change because the counts drift with the ELF layout (the release ELF's digest is `d547f0d740020754fe24d95eca2fd829`).

> [!IMPORTANT]
> - Enforcement is fail-open by design: packets the parser does not model (three or more VLAN tags, MPLS multicast and multi-label stacks, PPPoE discovery, non-IP MPLS and PPP payloads) pass unfiltered, and a crashed agent stops enforcing instead of dropping traffic.
> - Rate limiting is a per-CPU token bucket, so an N-CPU host can pass up to N times a rule's configured rate; per-flow policing needs map state the verifier budget does not cover.
> - An upgrade whose map layout changed makes the agent park the old pin directory under a versioned name and start with an empty rule set (the adapter republishes at its next poll; a hand-driven flowspecctl deployment restates its rules itself), and a pin set written before the RULE_RDS map rehydrates VPN rules without their route-distinguisher coverage until the policy is re-stated.
> - The adapter withdraws only rules its ownership state file (`/run/flowspec/installed-<family>.json`) proves it installed, so run one adapter per agent, family and SAFI table; a lost file degrades to "nothing is provably ours" and can only stop a withdrawal, never cause one.

## Capacity and Boundaries

The rule table holds 16,384 slots.
A packet is evaluated against the rules its destination can reach: each commit partitions the published rules by first-component destination prefix into a longest-prefix trie with a 64-candidate cap and a depth cap of 8 containing prefixes, and a packet past either cap (or in a family whose always suffix alone exceeds the cap) tail-calls the full 16-tier interpreter walk instead.
The tiers chain by tail calls with the entry pinned to one generation, so the rule count scales with the tier count and the tail-call budget allows up to 32 tiers.
The measured floors pin the two walks: the fallback tier drains 500,000 packets through all 16,384 slots at ~2,500 pps in scenario S34 (~0.4 ms per packet, the offer fully absorbed with zero drops, over the send's own measured window of about 202 s; receipt `.omo/evidence/080-p5-s34-floor.log`), while the containment fast path absorbs a 100,000-pps offer at candidate counts 1, 16 and 64 (scenario S66's ladder; receipt `.omo/evidence/080-p5-s66-window.log`), so the table is a policy-capacity boundary, not a line-rate claim.
Both shapes fit the verifier budget above, and the digest ties the numbers to the release ELF.
A rule carries at most 4 flattened match slots and 4 actions and fails at install time past that; redirect ids cap at 16,384 with the `REDIR` map; rule ids are u32 and never reused, and a rule that shifts slots keeps its counters and token bucket.
A rule with an empty action list (match-and-count) stops the evaluation scan for matching traffic and hides lower-precedence rules.
Structured rules without an address or flow-label component default to the IPv4 family; pass `--family` explicitly for family-independent matches.
Each VRF instance is one full eBPF object load with its own pinned map set under `/sys/fs/bpf/flowspec/<vrf>`, capped at 8 instances per agent, and a global (SAFI 133) rule is never merged into named VRFs.
RFC 8955 §6 validation (originator and more-specific checks) is the BGP speaker's job; enable flowspec validation in gobgpd.
DSCP marking defers to the end of the packet's walk, so when several marking rules match one packet the last mark in evaluation order wins and a dropped packet applies no mark.

### Availability

The crash default is fail-open: the XDP hook and the TCX attachment die with the process, and enforcement stops the moment the agent exits.
The FS-FIB maps (RULES0, RULES1, ACTIVE, STATS, TOKENS, REDIR, LPM4A, LPM4B, LPM6A, LPM6B, BUCKETSA, BUCKETSB, CONTAIN_CFG, CONTAIN_STATS, RULE_RDS) are pinned under `/sys/fs/bpf/flowspec`, so a restart reuses them, rebuilds the containment plan from the pinned rule buffers, rehydrates the store, and keeps enforcing the previous set before any interface attaches.
RULE_RDS carries each published rule's route-distinguisher coverage, so a rehydrated SAFI 134 rule keeps its RDs across a restart (a pin set written before RULE_RDS existed re-enforces without coverage and recovers when the policy is re-stated).
Counters and token buckets survive the restart in their maps, and `flowspecctl dump` after a restart lists the set the maps serve, which is the comparison point for an upgrade.

## More Reading

- [`CHANGELOG.md`](CHANGELOG.md) covers every release with dense per-version bullets, and [`docs/OPERATIONS.md`](docs/OPERATIONS.md) documents the `FLOWSPEC_*` knobs per unit, the flowspecctl command reference, the journal log products and the metric catalogue.
- [`docs/rfc/rfc8955.txt`](docs/rfc/rfc8955.txt) and [`docs/rfc/rfc8956.txt`](docs/rfc/rfc8956.txt) are the FlowSpec specifications this data plane implements.
