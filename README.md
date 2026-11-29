# xdp-flowspec

A BGP FlowSpec data plane for Linux, built to RFC 8955 and RFC 8956.
FlowSpec routes learned from a BGP daemon are installed into a rule table held in BPF maps (the FlowSpec FIB), and XDP and TC eBPF programs classify packets against that table in the kernel.
Both planes are written in Rust: the control plane runs on tokio, the data plane is compiled to eBPF with Aya.

## Architecture

```mermaid
flowchart LR
    pin["packets in"] --> xdp
    xdp -- "match + act" --> tc
    tc -- "pass / redirect" --> pout["packets out"]

    subgraph userspace["Control plane — userspace"]
        direction LR
        ctl["flowspecctl"]
        gobgpd["gobgpd (BGP daemon)"]
        adapter["flowspec-gobgpd"]
        agent["flowspec-agent"]
    end

    subgraph kernel["Kernel — data plane"]
        direction LR
        subgraph fib["FS-FIB (BPF maps)"]
            rules["RULES0 / RULES1 + ACTIVE<br/>double-buffered rule table"]
            redir["REDIR<br/>redirect id → ifindex"]
            counters["STATS / TOKENS<br/>counters · token buckets"]
        end
        xdp["flowspec_xdp<br/>XDP ingress"]
        tc["flowspec_tc<br/>TC egress"]
    end

    ctl -- "NDJSON" --> agent
    gobgpd -- "FlowSpec routes" --> adapter
    adapter -- "NDJSON" --> agent
    agent -- "attach" --> xdp
    agent -- "attach" --> tc
    agent -- "commit" --> rules
    agent -- "program" --> redir
    xdp -.-> fib
    tc -.-> fib
```

Rule updates are data-only.
The programs are never recompiled or reloaded while rules change; on commit, the agent swaps between two rule buffers and publishes the new one atomically, so packets in flight keep seeing a consistent table.

| Crate | Role |
|---|---|
| `flowspec-common` | `no_std` shared types: the FlowSpec NLRI wire codec, the match evaluator, the FIB contract (rule entries, stats kinds, rule capacity), and the JSON control protocol. |
| `flowspec-ebpf` | The `flowspec_xdp` and `flowspec_tc` programs, both running the same match engine over the FS-FIB maps; the map set and entry layout contract live in [`flowspec-common/src/fib.rs`](crates/flowspec-common/src/fib.rs). |
| `flowspec-agent` | Tokio daemon: embeds the eBPF ELF, attaches XDP (ingress) and TC (egress), serves newline-delimited JSON over a unix socket, and publishes rule sets with atomic double-buffer swaps. |
| `flowspecctl` | CLI client for the agent's control socket. |
| `flowspec-gobgp` | GoBGP v4 gRPC integration: `flowspec-gobgpd` reconciles the agent's rule set from gobgpd's FlowSpec table; `flowspec-gobgp-inject` pushes a FlowSpec route into gobgpd. |
| `flowspec-qa` | Traffic generator and receiver used by the QA VM: paced UDP plus raw senders for optioned IPv4, ICMP, TCP flags, fragment pairs, full IPv6 datagrams, and forged QinQ/MPLS/PPPoE Ethernet frames. The `send` and `forge-send` subcommands accept `--cpu N` to pin the sending thread, which the per-CPU policer scenarios use so a scheduler hop does not swap the bucket under test. |
| `flowspec-metrics` | Prometheus exporter: polls the agent's control socket and serves the data plane counters as text. |

## Build

[`rust-toolchain.toml`](rust-toolchain.toml) pins the nightly toolchain.
The `flowspec-ebpf` crate targets `bpfel-unknown-none` and compiles `core` from source (`-Z build-std=core`), so the nightly install needs the `rust-src` component, and the gate needs [`cargo-nextest`](https://nexte.st) (`cargo install cargo-nextest --locked`) plus the eBPF linker (`cargo install bpf-linker --locked`).

```sh
bash scripts/gate.sh
```

The gate ([`scripts/gate.sh`](scripts/gate.sh)) checks formatting, builds the workspace plus the `no_std` build of `flowspec-common`, runs clippy with `-D warnings` and the test suite including doc tests, builds the eBPF ELF, and prints `GATE_OK` when everything passes.

## Usage

Start the agent on the interface whose traffic you want policed.

> [!WARNING]
> The agent needs root, or a user with CAP_BPF and CAP_NET_ADMIN, and it warns when run unprivileged.

```sh
flowspec-agent --iface eth0 --xdp-mode native --socket /tmp/flowspec.sock
```

`--iface` may repeat: one agent process attaches XDP ingress and TC egress on every named interface.
`--vrf-table <FILE>` assigns each interface to a VRF and maps route distinguishers to VRFs (see the VPN FlowSpec boundary under Capacity and Boundaries); without it every interface belongs to the VRF named `default`.
`--xdp-mode` takes `native` (driver XDP) or `generic` (SKB XDP, the default).
`--socket` defaults to `/run/flowspec/agent.sock`, and `--log-level` takes a tracing filter (default `info`; `RUST_LOG` wins).
`--redirect-table <FILE>` loads the operator's route-target redirect table (a JSON array of `{target-as2 | target-ipv4 | target-as4, ifindex}` entries; see the redirect boundary under Capacity and Boundaries), and a redirect action that names only its `redirect_id` resolves through it at commit.

Rules are per address family: an IPv4 FlowSpec rule (RFC 8955) only ever sees IPv4 packets and an IPv6 rule (RFC 8956) only IPv6 packets, so the two families can share one table without interfering.

Redirect actions name a `redirect_id` and the egress interface as `ifindex`; the agent programs that mapping into the `REDIR` map at commit and removes it when no published rule references it anymore.
On the TC data plane the packet leaves with a fresh L2 header resolved from its L3 destination; on the XDP data plane the original L2 header is carried (suited to bridge or tunnel targets).
A redirect whose id has no map entry passes the packet on its normal path (fail-open, visible in the per-rule stats), and a redirect to a target that cannot forward is dropped by the kernel after the data plane let it go — an unreachable target shows up as passed-but-lost rather than fail-open.

Then drive the agent with `flowspecctl`.

```sh
# Discard traffic toward one host
flowspecctl --socket /tmp/flowspec.sock add \
  --match '[{"type":"dst-prefix","addr":"192.0.2.1","prefix_len":32}]' \
  --action '[{"kind":"discard"}]' \
  --commit

# Add a rule from raw framed-NLRI hex; the family is inferred when --family is omitted
flowspecctl --socket /tmp/flowspec.sock add-nlri --nlri 060120c0a86402 --commit

flowspecctl --socket /tmp/flowspec.sock del 1     # remove one rule by id
flowspecctl --socket /tmp/flowspec.sock flush     # remove every rule
flowspecctl --socket /tmp/flowspec.sock commit    # publish staged rules
flowspecctl --socket /tmp/flowspec.sock dump      # print the rule store
flowspecctl --socket /tmp/flowspec.sock stats     # per-rule and global counters
```

`add` and `add-nlri` stage rules; without `--commit` nothing reaches the data plane until you run `commit`.
`del` and `flush` publish to the data plane right away; pass `--stage` to defer them to a later `commit` (a staged flush discards only the rules the same connection staged unless `--all-staged` is given).
`add-nlri` infers the family when only one decodes; a byte string that decodes under both families is rejected, so pass `--family` for numeric-only NLRIs.
Within one component, `"and": true` on a pair ANDs it with the previous pair (RFC 8955 §4.2.1 ranges), and bitmask components accept `"any": true` for the any-of match.
With more than one VRF instance every request names its target: `flowspecctl --vrf blue add ...` scopes the operation to that instance, `dump` and `stats` print a `vrf: <name>` header, and rule ids are per instance.
A request that names an instance the agent does not serve is refused with `unknown_vrf` before any store is touched.

### With GoBGP

```sh
flowspec-gobgp-inject --gobgp 127.0.0.1:50051 --family v4 add \
  --nlri 060120c0a86402 \
  --action '[{"kind":"discard"}]' \
  --agent /run/flowspec/agent.sock
```

The adapter polls gobgpd's FlowSpec global table every `--poll-secs` (default 5) and reconciles the agent's rule set; pass `--neighbor <NAME>` to read one neighbor's ADJ-RIB-In instead (gobgpd v4 cannot list AdjIn without a neighbor name).
`--family` takes `v4`, `v6`, `vpn-v4` or `vpn-v6`; the `vpn-*` families poll the RD-scoped table and install SAFI 134 rules into the VRF their route distinguisher maps to (see the VPN FlowSpec boundary under Capacity and Boundaries).
A learned action the adapter cannot represent (for example `traffic-rate-packets`, 0x800c) refuses the rule with an error instead of installing it actionless.

> [!IMPORTANT]
> A rule whose actions include a redirect needs an operator-chosen egress interface: redirect route targets carry no local interface.
> The simple default is the adapter's `--redirect-ifindex <N>`, which maps every BGP-learned redirect target to one interface; without it, BGP-learned redirect rules are skipped with a warning and never reach the data plane.
> For distinct egress interfaces per route target, give the agent `--redirect-table <FILE>` and submit redirects that carry only their `redirect_id` (see the redirect boundary under Capacity and Boundaries).

`flowspec-gobgp-inject add` pushes one route into gobgpd's global table over the gRPC AddPath API, installing it in the agent too when `--agent` is given, and `flowspec-gobgp-inject list` prints the global table as NLRI hex plus actions JSON.

### Metrics

`flowspec-metrics` polls the agent's control socket on an interval and serves the counters as Prometheus text.

```sh
flowspec-metrics --listen 127.0.0.1:9105 --socket /run/flowspec/agent.sock --poll-secs 10
```

The endpoint exposes `flowspec_rule_matched_packets`, `flowspec_rule_passed_packets`, `flowspec_rule_sampled_packets`, `flowspec_rule_dropped_packets` and `flowspec_rule_marked_packets` with `vrf` and `rule_id` labels per rule, plus the agent's aggregate row as `rule_id="global"` in its own VRF.
The `vrf` label is always emitted, including single-VRF deployments — a rename from 0.5.0's `rule_id`-only series, announced here because a conditional label would silently change series identity when a deployment gained its first VRF.
Every series is keyed by `(vrf, rule_id)` because rule ids are instance-local: an aggregation has to keep both labels (`sum by (vrf, rule_id)`), and the `rule_id="global"` row is that instance's own aggregate rather than one number for the plane, so a cross-instance `max()`/`avg()` needs `by (vrf)` to stay meaningful.
The containment walk's routing counters are `flowspec_contain_capped_packets`, `flowspec_contain_fallback_packets` and `flowspec_contain_candidate_total`, also labelled per VRF, so a rule set that starts overflowing the candidate cap shows up as a rising fallback counter instead of as unexplained work.
`flowspec_agent_up` is 1 while the last poll succeeded and 0 otherwise, `flowspec_vrf_up{vrf=...}` names which instance an outage is in, and `flowspec_agent_uptime_seconds` counts the time the agent has been continuously reachable: the control protocol carries no agent start time, so the clock runs from the first successful poll and resets after any failed poll.
While the agent is down the exporter keeps serving the counters from the last successful poll next to `flowspec_agent_up 0`, so scrape series do not churn on an outage.
The exporter takes the same `--vrf-table <FILE>` the agent does and polls every VRF the table's interfaces name (without it, the single `default` instance), re-reading the file every poll so a staged migration reaches it without a restart.
An instance the agent answers `unknown_vrf` for is reported as not provided — no `flowspec_vrf_up` series, excluded from the `flowspec_agent_up` conjunction, a warning per poll — instead of as an outage, so a table entry the agent has not attached yet cannot turn the plane red; the other direction is a warning per poll for an instance the agent serves while the inventory does not list it, and that check costs one all-instances `dump` per poll, the only request that names every instance the agent serves.
When the gobgpd adapter runs, the exporter also serves `flowspec_unsatisfied_rules` (how many advertised FlowSpecs are not in the data plane) and `flowspec_unsatisfied{reason=...}` (the same count by the adapter's recorded reason), read from the state file the adapter writes (`--unsatisfied-state`, `/run/flowspec/unsatisfied.json` by default).
For systemd deployments [`systemd/`](systemd) ships unit files for the agent, the gobgpd adapter and the exporter, and [`pkg/PKGBUILD`](pkg/PKGBUILD) packages the agent, the CLI, the adapter, the exporter, their units and both licenses for Arch Linux: `flowspec-gobgp-inject` is a lab tool and stays unpackaged, and the package depends on `gcc-libs` because the binaries link `libgcc_s`.

## Capacity and Boundaries

The rule table holds 16,384 rule slots.
A packet is evaluated against the rules its destination can reach: the entry looks the destination up in that generation's longest-prefix trie, walks the containing prefixes' buckets deepest first and then the family's always suffix, and evaluates at most 64 candidate rules — so the per-packet walk follows the rules a packet can match, not the size of the populated table.
A packet whose candidates exceed that cap, or whose containing-prefix chain is deeper than 8, evaluates nothing and tail-calls the full table walk instead.
That fallback is the 16-tier interpreter walk: the table splits into 16 precedence-contiguous tiers of 1,024 slots, each tier its own eBPF program walked by one `bpf_loop` with every scan value carried in map scratch, and the tiers chain by tail calls with the entry pinned to one generation — each tier verifies independently, so the rule count scales with the tier count and the tail-call budget allows up to 32 tiers.
Both shapes fit the kernel's 1M-instruction verifier budget on kernel 7.2.11: the containment entry measured 769,734 processed verifier instructions (96.2% of the 800,000 guard, 77% of the budget) and the walk-only fallback tier 668,298, and the numbers are re-measured on every data-plane change with the load-only probe because they drift with the ELF layout even when the walk itself is untouched; the release ELF's digest is `fde4b66e59139fc311f7e506d1378b06`, and the probe re-run that produced it verified all three release programs at the same instruction counts the block quotes (receipt `.omo/evidence/080-probe-rebind-tree.log`).
The fallback tier's 668,298 is this build's re-probe of `flowspec_xdp_tier01` in `.omo/evidence/080-p5-tier-reprobe.log`, taken on the same 7.2.11 kernel and inside the same 800,000 guard.
The kernel's check_btf hardening requires tail-calling functions to declare an `int` BTF return, which the `#[xdp]` wrapper's `unsigned int` violates, so the tail-calling entries are declared manually.
At 16,384 rules scenario S34 drains 500,000 packets through the full 16-tier fallback and measures the walked rate from the send's own clock: ~2,500 pps (~0.4 ms per packet across all 16,384 slots, the offer fully absorbed with zero drops — receipt `.omo/evidence/080-p5-s34-floor.log`) — the fallback tier's measured floor, while the containment fast path absorbs a 100,000-pps offer at every candidate count (S66's receipt, `.omo/evidence/080-p5-s66-window.log`): the table is a policy-capacity boundary, not a line-rate claim — 10 Gbps small-frame line rate would need ~14.9 Mpps.
A rule may use up to 4 flattened match slots (component types plus their {op, value} pairs) and 4 actions; a rule needing more fails at install time with an error instead of silently matching less.
- **Destination-prefix containment decides which rules a packet walks**: a rule whose first component is a destination prefix makes the packet reachable only from inside that prefix, so each commit partitions the published rules by prefix (with the offsets' windows and the rules without a prefix in each family's always suffix) and installs one trie entry, one bucket row and the containing-prefix links per prefix, and a packet walks its containing buckets deepest first and then the suffix — with the commit removing the trie keys it no longer publishes before it inserts the new ones, so a republish cannot leave a key pointing at another prefix's rules.
  The candidate cap is 64 rules per packet and the chain cap 8 containing prefixes; a packet past either takes the full table walk, which keeps a deployment whose always suffix alone is larger than the cap working correctly and visible rather than failing.
  `stats` reports `capped`, `fallbacks` and `candidates`, and the agent warns at commit when a family's suffix alone passes the cap.

Further boundaries, each rooted in the bounds above or in the BGP-speaker split of responsibilities.

> [!CAUTION]
> Packets the parser does not model — three or more VLAN tags, MPLS multicast (0x8848) and multi-label stacks, PPPoE discovery (0x8863), non-IP MPLS payloads (for example a pseudowire control word), and non-IP PPP protocols — pass unfiltered: the data plane cannot classify them, so they bypass FlowSpec policy rather than being dropped.

> [!WARNING]
> Rate limiting is a per-CPU token bucket; refill is fractional (each packet credits `floor(elapsed_ns * rate / 1e9)` tokens, so a rule polices at its configured rate instead of in whole-second steps), the minimum burst is one 1500-octet frame (or one second of the rate when that is larger), and on an N-CPU box the aggregate rate can reach N times the configured value.
> The supported ceiling is 18,446,744,073 B/s (about 147.6 Gbit/s); a rate above it is policed as the ceiling.
> Per-flow or globally serialized policing needs map state the verifier budget does not cover, and sub-1.0 B/s rates decode to "discard" on the data plane and are rejected at install.

- **Sampling increments a counter** per matching packet (RFC 8955 §9 counting); packet mirroring or flow export is not implemented.
- **`traffic-rate-packets` (0x800c)** works through the JSON API; gobgpd's gRPC API has no variant for it, so BGP-learned 0x800c actions are refused by the adapter with an error instead of installing a rule without its intended action.
- **VPN FlowSpec (SAFI 134) is enforced through per-VRF instances**: the RD-framed NLRI (RFC 8955 §8, RD types 0/1/2) decodes and encodes in `flowspec-common`, `flowspec-gobgp-inject --family vpn-v4|vpn-v6 list|add` lists and injects SAFI 134 paths (gobgpd v4 `ListPath`/`AddPath` both carry `VPNFlowSpecNLRI`), and `flowspec-gobgpd --family vpn-v4|vpn-v6` installs a learned VPN rule into the VRF its route distinguisher maps to.
  The interface-to-VRF assignment and the RD-to-VRF mapping live in the agent's `--vrf-table <FILE>`: a JSON object with `ifaces` (`{"iface", "vrf"}` entries) and `rds` (one `rd-as2 {asn, assigned}` / `rd-ipv4 {addr, assigned}` / `rd-as4 {asn, assigned}` spelling per entry, RFC 4364 §4.2), re-read when a VPN rule is staged so an out-of-band edit takes effect at the next such rule.
  Each VRF instance is one full eBPF object load — programs, maps and pins under `/sys/fs/bpf/flowspec/<vrf>`, with `default` keeping the flat base directory — and the VRF count is capped at 8 per agent, with a ninth refused at attach before anything loads.
  A VPN rule whose RD the table does not map is refused with `vpn_rd_unmapped`, a rule installed in a VRF never applies to another VRF's traffic, and a global (SAFI 133) rule is never merged into named VRFs: install it per VRF with `--vrf` when that is the intent.
  The adapter names the instance a rule landed in on every add reply (`rule <id> added in <vrf>`) and drives the whole VPN lifecycle through it: an add reply, a per-RD dump (`flowspecctl dump --rd <RD>`) and a withdrawal all resolve through the RD, a withdrawn or changed path is deleted from (or replaced in) the VRF that enforced it, a remapped RD is withdrawn from the old instance before the new install, and a rule two RDs share prints both (`rds` in a dump row) so one RD's withdrawal leaves the other enforced.
  The first poll of a restarted adapter withdraws every SAFI-134 rule the current snapshot does not advertise, attributing only rules that name SAFI 134 and its own family — a rule an operator installed with `flowspecctl` is never swept — so a route withdrawn while the adapter was down does not stay enforced.
  One adapter per (agent, family, SAFI-134 table) is the deployment shape: the sweep cannot tell two adapters' VPN rules apart.
- **RFC 8955 §6 validation** (originator / more-specific checks) is the BGP speaker's job; the adapter consumes already-validated Adj-RIB-In.
  Enable flowspec validation in gobgpd.
- **Staging is shared between control clients, and only the discard is scoped**: the agent numbers every accepted connection, records on each staged rule the connection that staged it, and a staged flush (`flush --stage`) discards only the rules that connection staged.
  `flush --stage --all-staged` is the spanning form: it discards every connection's staged rules, which is what an operator abandoning an earlier ctl's staged add uses, because each `flowspecctl` invocation is its own connection (and the adapter opens one per request too).
  A plain `flush` still empties and publishes the whole staged set of the instance it names, so a reset of a live instance is unchanged.
  A `commit` keeps that spanning meaning on purpose: it publishes every staged rule of the instance it names, whoever staged it, because the staged set is the operator's desired table and publishing is constructive.
  The asymmetry is the remaining boundary: one client's commit can still land another client's staged work, so point one adapter per family at one agent and let it own that instance's staging.
  `dump` prints the rules still staged under `staged:`, each row naming the `staged_by` connection that staged it, so a pending add is visible where its published sibling would be and whose work it is.
  A `commit` that could not publish a staged rule (a redirect with no table entry) names it in the reply's `skipped` list, and an add that asked for its own commit answers `rule_redirect_unresolved` instead of `ok`.
  The adapter reconciles in batched cycles — it stages every change of a poll and lands them with one commit at the cycle's end, and a failed commit leaves the set staged for the next poll's retry.
- **Rule ids are u32 and never reused**; a slot's per-rule stats reset only when a rule is replaced there (a new rule id starts from zero), and the global row is cumulative since the maps were pinned, so it survives an agent restart.
  A rule that shifts slots because a higher-precedence rule was installed keeps its counters and token bucket: the commit copies the per-CPU STATS/TOKENS rows into the rule's new slot before ACTIVE flips, so the summed counters the API serves do not change.
- **A rule with an empty action list** (match-and-count) stops the evaluation scan for matching traffic, hiding lower-precedence rules; exact duplicates of a staged or published rule are rejected.
- **Packets the parser does not model** pass unfiltered (see the caution above).
- **Structured rules without an address or flow-label component default to the IPv4 family**; pass `--family` explicitly for family-independent rules such as icmp-type or port-only matches.
- **Redirect to distinct VRFs per route target** is available through the agent's `--redirect-table <FILE>`: a JSON array of `{target-as2 | target-ipv4 | target-as4, ifindex}` entries mapping one route target (RFC 8955 §7.4) to one egress interface, keyed for the REDIR map by the target's local-administrator value.
  A redirect action submitted without an `ifindex` resolves through this table at commit; a target with no entry leaves the rule unpublished (skipped with a warning) until the table covers it, while explicit (`redirect_id`, `ifindex`) pairs stay authoritative and never consult the table.
  The agent re-reads the file at every commit, so an out-of-band edit takes effect without a restart, and a malformed file keeps the previous table.
  The `REDIR` map is per VRF instance but an ifindex is global, so an entry pointing at another VRF's interface redirects into it: keep the table's targets VRF-local by policy, the plane does not prevent the crossing.
  The adapter's single `--redirect-ifindex` remains the simple default and still governs BGP-learned redirect rules: the adapter fills the ifindex before the rule reaches the agent (or skips the rule when it is unset), so per-target egress through the table applies to rules submitted over the JSON API.
- **TC egress filters survive an agent crash on kernels without TCX** (< 6.6): TC attachments made via netlink are not file-backed.
  On TCX kernels (≥ 6.6) and for XDP the attachment dies with the process.
  The next agent start replaces the stale filter; see the Availability subsection.
- **DSCP marking defers to the end of the packet's walk** (a `bpf_loop` callback cannot reach the packet context): when several marking rules match one packet, the last mark in evaluation order wins and only that rule's Marked counter advances (RFC 8955 §7.3 leaves interfering marks to the implementation); a dropped packet applies no mark.
  A later dscp-match rule in the same walk sees the marked value — what the packet will carry — when the marking rule pairs its mark with the terminal action (RFC 8955 §7.3: T set evaluates the subsequent Flow Specifications, T unset stops there), and a packet no marking action has touched matches on its parse-time TOS exactly as before.
- **Redirect ids cap at 16,384** (the REDIR map matches the rule table): the 16,385th distinct redirect target fails its commit while rule slots remain.

### Availability

The crash default is fail-open: a crashed agent stops enforcement and never drops traffic.
The XDP hook and the TCX attachment (kernels ≥ 6.6) die with the process, so their filtering stops the moment the agent exits.
On kernels without TCX, the TC egress filter survives the crash as a netlink attachment (see the boundary above); the next agent start detects it by its `flowspec_tc` name and replaces it before attaching.
The detection cannot tell that filter's owner from a filter a second, still-running agent attached, cannot see filters attached under any other name, and cannot tell whether the stale filter carries a different program build.
The FS-FIB maps (`RULES0`, `RULES1`, `ACTIVE`, `STATS`, `TOKENS`, `REDIR`, `LPM4A`, `LPM4B`, `LPM6A`, `LPM6B`, `BUCKETSA`, `BUCKETSB`, `CONTAIN_CFG`, `CONTAIN_STATS`) are pinned under `/sys/fs/bpf/flowspec`, so a restart reuses them and keeps enforcing the rule set the previous process published.
Named VRF instances pin their own map sets under `/sys/fs/bpf/flowspec/<vrf>`; the `default` instance keeps the flat base directory, so a 0.5.0 deployment upgrades without losing its pins.
A restart reconciles what the pins hold before any interface attaches: the rule buffers are read back, and both generations' containment tables are rebuilt from them with the same derivation a commit runs.
That is what keeps an upgrade from a release that pinned fewer maps enforcing: 0.5.0 pinned the six rule-table maps, so the agent that starts over them creates the eight containment maps empty, and without the reconcile it would attach a walk that plans no rule and pass every packet while reporting itself up.
The same read-back rehydrates the store, so `dump` lists the set the maps serve, `del <id>` resolves against the ids the restart assigned, and the next `commit` publishes that set again together with whatever was staged — a rule added right after a restart no longer replaces the policy.
The maps carry neither rule ids nor route distinguishers, so rehydrated ids follow the published slot order (the slot whose counters they own) and a rehydrated SAFI-134 rule is logged as having lost its RD: it keeps enforcing, its dump shows no RD, and no withdraw can name it by RD.
When the read-back is not a state this agent writes — a rule buffer whose slots are not one contiguous run of enabled rules, an unknown family byte, or a redirect action whose id the `REDIR` map does not hold — the agent refuses to start with the offending slot named, instead of attaching a walk that cannot see the rules.
The containment tables are pinned with them because the next commit rewrites a whole generation: the tries are cleaned by reading what the map holds, which is how a restart over reused pins removes a crashed process's keys instead of trusting a memory the new process does not have.
Counters and token buckets survive the restart with their maps, and a rehydrated rule keeps the rows of the slot it occupies.
A control client that owns its whole set (the BGP adapter) re-stages the RIB at its next poll, which replaces the reconciled set wholesale; a hand-driven `flowspecctl` deployment has no such poll, which is why the reconcile and the rehydrated ids exist.
An upgrade therefore has a procedure rather than a surprise: `flowspecctl dump` after the restart lists the set the maps serve with ids assigned in published slot order, comparing it against the source of truth (the gobgpd RIB, or the operator's own copy) shows whether anything drifted, and a rehydrated VPN rule — logged as having lost its RD — recovers its coverage when the policy is re-stated from its RD-framed NLRI: the re-add arrives as a duplicate of the held rule and the store binds the RD into it, so the dump shows the coverage again and a later `del --rd` names it (a del that still finds no such coverage is refused as `rd_not_bound` and retried, never mistaken for a withdrawal).
`/sys/fs/bpf` must be mounted as bpffs and the pin directory is created on start.
After an upgrade whose map layout changed, the agent moves the incompatible pin directory aside under a versioned name (for example `/sys/fs/bpf/flowspec-pre-1-1732771200`), logs a warning that names the parked path and that the parked enforcement set is gone by design, and starts a fresh boot with an empty rule set, which the BGP adapter republishes at its next poll (a hand-driven `flowspecctl` deployment restates its rules itself); removing the parked directory finishes the cleanup.


## QA

```sh
bash qa/vm.sh
```

This builds release binaries, packs a custom initramfs, and boots a `qemu-system-aarch64` VM (KVM when available, TCG otherwise; `KERNEL=...` overrides the kernel, `QA_TIMEOUT=...` the timeout).
The agent runs as root on a veth topology with three hooked interfaces (one in the default VRF, two in the blue VRF) whose peers sit in separate network namespaces, so traffic actually crosses the hooked interfaces, and the scenario driver exercises every RFC 8955 and RFC 8956 match type and action over the wire — one scenario per behavior, S3 through S65 (S32 fills all 16,384 slots and checks per-rule stats isolation across the 16-tier walk, S33 checks that the 16,385th add is refused with `rule_table_full`, S34 derives the sustained walked rate from the sample counter over a fixed 5-second window, S35 pins the cross-tier stop carry, S39 enforces a SAFI 134 rule in its mapped VRF and refuses an unmapped one, S39b pins the VPN withdrawal and S39c the RD remap, S40 drives the QinQ/MPLS/PPPoE parser coverage, S57/S58 pin the receive-side verdicts (a discard and a redirect at the XDP hook), S59-S61 the candidate and depth caps with their commit warning, S62 the named-VRF exporter series next to an instance-scoped `del`, S63/S64 the SIGKILL fault injection, S65 the `ambiguous_rule` guard, S41 pins the counter and token-bucket migration across a slot shift, S43 the reduced one-frame burst floor, S44 through S47 the containment walk's equivalence, stale-key, offset and overflow obligations, S48 and S49 the per-VRF independent tables and the multi-NIC shared policy, S50 the nine-VRF attach failure, S51 the two-CPU policer aggregate, S52 the same-walk DSCP mark-then-match).
Each scenario's premise and its RFC reference are documented next to its implementation in [`qa/qa-scenarios.sh`](qa/qa-scenarios.sh).

The harness prints one `SCENARIO <name> PASS/FAIL` line per scenario and a final `QA_RESULT pass=N fail=M`; the identity the agent logs for the object it embedded (`FLOWSPEC_ELF_MD5`) must match the host's `target/qa/release/flowspec-ebpf` or the round fails even when every scenario passes.
Logs land in `qa/out/` (`serial.log`).
The build gate and the XDP+TC attach are exercised outside the scenario list: by [`scripts/gate.sh`](scripts/gate.sh), and by the agent's startup inside the VM.

## More Reading

- [`docs/rfc/rfc8955.txt`](docs/rfc/rfc8955.txt) (Dissemination of Flow Specification Rules for IPv4).
- [`docs/rfc/rfc8956.txt`](docs/rfc/rfc8956.txt) (the IPv6 variant).
