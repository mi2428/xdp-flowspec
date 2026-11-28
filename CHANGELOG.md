# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.7.0] - 2026-11-28

### Added

- The agent reconciles the pinned rule set at startup: when the FS-FIB maps are reused, it reads the ACTIVE buffer, rebuilds both generations' containment plans with the same population path a commit runs, and rehydrates the store image so `dump` lists the live set and the next commit publishes it plus whatever is staged — closing the in-place 0.5.0→0.6.0 upgrade that reported `up` while passing every packet.
  The reconstruction is strict for the served buffer (an unreadable map aborts startup with the buffer and slot named) and lenient for the retired one (a commit interrupted between removing a redirect id and rewriting that buffer legitimately leaves it naming a removed id); ids continue in published slot order, keeping the per-rule STATS and TOKENS rows continuous, and rehydrated VPN rows keep enforcing with a warning that their route distinguishers are lost.
- The control protocol carries the instance dimension end to end: an add reply names the instance the rule landed in (`rule <id> added in <vrf>`), `del_rule`/`commit`/`dump` accept an `rd` selector that resolves through the VRF table, `dump --all` and `stats --all` cover every instance the agent serves, and a dump lists the rules still staged under `staged:` so a pending add is visible where its published sibling would be.
  A `commit` that could not publish a staged rule names it in the reply's `skipped` list, and a committed add whose redirect cannot resolve answers `rule_redirect_unresolved` instead of `ok`.
  A `del` that names neither an instance nor an RD resolves the single instance holding the id and refuses an id two instances answer to (`ambiguous_rule`).
- A SAFI-134 rule records every route distinguisher that resolves to it and a dump prints them (`rds`), so two RDs mapped to one instance state one policy the inventory can see; a `del --rd` drops one RD's coverage and leaves the rule enforcing for the rest, while a `del` by id refuses (`rd_in_use`) to take down an RD the table still maps unless it carries `--force`.
- `flowspec-metrics` follows the agent's instances: the exporter takes `--vrf-table`, polls every served instance, warns about an instance its table does not list, and exports the adapter's unenforced-rule set (`unsatisfied`, via a state file both daemons already share) next to the per-instance series.
- `flowspec-gobgp-inject` gains `del --nlri`, so a lab run can withdraw a path, and `list` warns when the requested family's table is empty while the other SAFI of the same family holds paths.
- The QA suite grows from 53 to 72 scenarios: S36 pins the startup reconcile through a 0.5.0-shaped restart, S39b pins the VPN withdrawal and S39c the RD remap, S24d-S24g pin the IPv6 fragment attribution table and S53-S56 the co-match semantics (the mark/rate/drop/terminal interactions), S57/S58 pin the XDP-ingress verdicts (a discard and a redirect at the hook, the latter measured in generic XDP mode with the peer owning the carried MAC), S59-S61 pin the candidate-cap equality, the 65th candidate's fallback and the depth refusal, S62 pins the named-VRF exporter series next to an instance-scoped `del`, S63/S64 pin the SIGKILL fault injection (the staged set discarded, the published set surviving the restart), and S65 pins the `ambiguous_rule` guard (battery receipt: `.omo/evidence/070-release-vm-batch.log`).

### Changed

- A non-first IPv6 fragment whose Fragment header names a transport now attributes that protocol, so a protocol-scoped rule polices the fragments that carry its header; the "cannot attribute ⇒ satisfied" exemption narrows to the packets whose L4 header genuinely cannot exist (an over-budget extension chain, a chain leaving the datagram, a non-first fragment naming an extension header, and an RFC 7112 first fragment missing the header it names), with the attribute-direction table as module docs in `flowspec_common::eval`.
- A packet that a rule DROPS no longer charges the mark rule's Marked counter: `finish` checks the stop state before the packet write, so Marked counts what reaches the wire (pinned by the S53/S54 co-match pairs in both rule orders).
- The ELF identity gate compares the digest the agent itself reports: build.rs embeds a profile-specific copy of the eBPF object, so the old gate (comparing a `target/` file the agent never loads) verified the wrong bytes; the agent now logs its embedded copy's md5 at startup and `qa/vm.sh` compares that.
- `qa/probe.sh` exits non-zero when a program's `verified_insns` exceeds the 800,000 guard, and a CI job runs both shipped probes when `crates/flowspec-ebpf` changes — the budget is enforced, not just recorded.
- A `flush --stage` now discards only the staging connection's own staged rules: every staged rule records the connection that staged it (and the dump's `staged:` rows carry that attribution), `flush --stage --all-staged` spans every connection's staged rules, and `commit` keeps its spanning publish-by-design semantics — the established staged-adds-then-one-commit pattern is unchanged, while the cross-client discard that could silently erase another client's pending work is gone.
- Every scenario starts from a flushed table and the driver kills the daemons a scenario spawned (plus an exit trap), so a failed scenario no longer leaks its rules into the next one.
- The redirect-table read moved onto the blocking pool off the tokio async path.
- `FsRuleEntry` lost its dead `priority` field (the slot shrinks 168 to 160 bytes, both sides compile the same crate, and the verifier budget improved: the shipped XDP entry measures 769,734 processed instructions and the TC entry 720,222 — both below the 800,000 guard, with the headroom up from the 0.6.0 numbers (gate receipt: `.omo/evidence/070-release-gate-review.md`).

### Fixed

- The BGP adapter reconciles a VPN rule in the instance that enforces it: `Installed` records `(vrf, rule_id, rd)`, the withdraw path deletes through the recorded instance and RD, the comparison reads that instance's dump, a changed action set really replaces the rule, a remapped RD is withdrawn from the old instance before the new install, and an unmapped RD withdraws with a log line that names the instance it left.
  Previously a VPN withdrawal deleted an unrelated rule holding the same numeric id in `default`, an action change kept the old policy enforcing, and an RD remap left the old VRF enforcing with a log that said the opposite.
- The first poll of a restarted adapter withdraws every SAFI-134 rule the snapshot no longer advertises, attributing only rules that name SAFI 134 and its own family, so a route withdrawn while the adapter was down does not stay enforced; a SAFI-133 rule an operator installed is never swept.
- The orphan-recovery commit names the instance it publishes, instead of publishing `default`'s staging set and another client's half-finished work with it.
- The packaging builds in a clean chroot (`bpf-linker` and `rust-src` in makedepends) and ships both licenses; the systemd units pass `FLOWSPEC_OPTS` as an argument list (the previous single-argument expansion crashed a unit whose options carried a value), and the agent reads `FLOWSPEC_VRF_TABLE`.
- A sub-1-byte-per-second rate value is rejected at decode instead of decoding into the discard-all behavior, and `flowspec-gobgp`'s crate docs describe SAFI 134 as enforced rather than refused.

## [0.6.0] - 2026-11-27

### Added

- The containment decomposition is the shipped data plane: the entry looks the destination up in that generation's longest-prefix trie, walks the containing prefixes' buckets deepest first and then the family's always suffix, and evaluates at most 64 candidate rules, so the per-packet walk follows the rules a packet can match instead of the populated table size; a packet past the candidate cap or the 8-prefix chain depth evaluates nothing and tail-calls the full 16-tier walk and keeps the worst case correct.
  The containment integration shipped with `engine.rs` byte-identical to 0.5.0 (the empty `crates/flowspec-ebpf` diff at `616df96`, the Phase B batch receipt); the same-walk DSCP change later added the pending-mark select to `scan_step`, so the released walk carries it.
- The verifier budgets of the objects the containment integration shipped, measured with one QA VM boot per probe: `flowspec_xdp` 772,794 processed verifier instructions and `flowspec_tc` 721,282, with the walk-only fallback tier at 667,609 unchanged; the release ELF re-measures at 773,487 and 721,975, the +693 the same-walk DSCP change added (see Changed), and the probe twins pin every number to its ELF (`PROBE_RESULT` lines under `.omo/study-060/`).
- The Phase A probes settled the walk-cost hypotheses: the tier-base map round-trip costs 395 processed instructions (the per-tier callback specialization is dropped) and the same walk body at two ELF offsets loads identically (position sensitivity zero), so the recorded 0.4.0 ladder numbers retire and every quoted number now carries its ELF md5.
- `flowspec-agent`: per-VRF FIB instances — one eBPF object load per VRF with per-instance stores, generation pairing and pins, the VRF count capped at 8 with a ninth refused at attach before anything loads (all-or-nothing attach), one control socket serving every instance, and the repeatable `--iface` attach loop that puts XDP ingress and TC egress on every configured interface.
- `flowspec-agent`: the VRF inventory (`--vrf-table <FILE>`), a JSON mapping of interfaces to VRFs and route distinguishers to VRFs (RFC 4364 §4.2 types), re-read when a VPN rule is staged so an out-of-band edit takes effect at the next such rule, with fail-fast validation at startup.
- `flowspec-gobgp`: SAFI 134 enforcement — `flowspec-gobgpd --family vpn-v4|vpn-v6` installs a learned VPN rule into the VRF its RD maps to, with the `vpn_rd_unmapped` refusal for an unmapped RD, and the containment publish path is written once and instantiated per VRF.
- `flowspecctl`: the global `--vrf` selector, `vrf: <name>` headers on `dump`/`stats`, and the per-instance containment trailer `contain: capped=<n> fallbacks=<n> candidates=<n>`.
- `flowspec-metrics`: the exporter takes `--vrf-table` and polls every configured VRF, and `flowspec_vrf_up{vrf=...}` names the instance an outage is in.
- `qa/`: S39 reworked from pinning the SAFI 134 refusal to enforcing the mapped RD in its VRF while refusing the unmapped one; S44-S47 pinning the containment walk's four obligations (capped-vs-fallback equivalence, stale trie keys across commits, offset rules, suffix overflow under load); S48-S51 (per-VRF independent tables, multi-NIC shared policy, the nine-VRF attach failure, the deliberate two-CPU policer aggregate); S52 (the same-walk DSCP mark-then-match); and the multi-veth/multi-netns topology with the batch-wide VRF table.

### Changed

- The control protocol carries a `vrf` selector on every request (absent means `default`) and a `safi` selector on rules; `FsRuleEntry` and the matcher stay VRF-free — a VPN rule resolves its target instance from its RD at staging time, and the per-VRF and SAFI-134 work left the hot path byte-identical (`git diff 616df96..2129c1d -- crates/flowspec-ebpf` is empty and the ELF md5 `3fd1160710bb98930a139ef31d91f829` held through Phase C, the receipt the Phase C batch ran under); the same-walk DSCP change then added the pending-mark select to `scan_step`, moving the shipped entries to 773,487 (XDP) and 721,975 (TC) processed instructions on the release ELF `333637e50c999aa2eaa04b5e8ecde8b9`.
- `flowspec-metrics` labels every series with its VRF instance (always emitted, including single-VRF deployments — a rename from the 0.5.0 `rule_id`-only series) and `flowspec_agent_up` becomes the conjunction over the configured VRFs next to the per-instance `flowspec_vrf_up`.
- The adapter installs SAFI 134 rules with the commit carried on the add itself: the mapped instance is one the adapter's default-scoped cycle commit cannot publish, and the default-scoped dump cannot see it for the duplicate binding either (caught as S39's failure in the first Phase C batch round).
- A dscp-match component evaluated after a marking action in the same walk compares against the marked value instead of the parse-time TOS (RFC 8955 §7.3) when the marking rule pairs its mark with the terminal action (T set evaluates the subsequent Flow Specifications; T unset stops there): the probe-measured change — `flowspec_probe_dscp_marked` loads at 773,440 processed instructions, +693 (+0.090%) over the paired twin, 96.68% of the 800,000 guard — lands the candidate 0.5.0 deferred at the wall, and scenario S52 pins mark-then-match over real traffic; the shipped entries re-measure at 773,487 (XDP) and 721,975 (TC), both exactly +693 over their pre-change objects, on the ELF the release ships.
- The per-CPU policer aggregate is asserted by a deliberate two-CPU scenario (S51) instead of staying a documented boundary, and the modelled-window scenarios pin their senders to one CPU.

## [0.5.0] - 2026-11-27

### Added

- The parser classifies QinQ (two VLAN tags), MPLS unicast single-label stacks and PPPoE session frames: a version dispatch resolves each encapsulation to the same IP offset and version scalars with one call site per family decoder, and a frame the parser still cannot model — three or more VLAN tags, MPLS multicast or multi-label stacks, PPPoE discovery, non-IP payloads — passes unfiltered with every case named in the README caution.
- `flowspec-agent`: a rule's per-CPU `STATS` row and `TOKENS` bucket migrate to the rule's new slot when a commit shifts the slot layout, so monitoring continuity and the policed budget survive higher-precedence installs.
- `flowspec-agent`: the FS-FIB maps pin under bpffs so an agent restart keeps the published rule set, and a stale `cls_bpf` egress filter left by a crashed prior agent is replaced at attach (the crash default stays fail-open).
- `flowspec-agent`: the operator route-target table (`--redirect-table`), a JSON array mapping one redirect target (RFC 8955 §7.4) to one egress ifindex, so distinct VRFs per route target resolve agent-side without the single `--redirect-ifindex`.
- `flowspec-metrics`: a Prometheus exporter that polls the agent's control socket and serves per-rule and global counters, plus systemd unit files for the agent, the gobgpd adapter and the exporter, and a `pkg/PKGBUILD`.
- `flowspec-gobgp`: SAFI 134 (VPN FlowSpec, RFC 8955 §8) decode and encode — the RD-framed NLRI round-trips through gobgpd v4.11's list and inject — while the adapter still installs SAFI 133 only, because the flat rule table has no RD/VRF dimension and the refusal is explicit (`ConvertError::VpnScoped`).
- `qa/`: S40 (parser coverage over real QinQ/MPLS/PPPoE traffic), S41 (counter migration across a slot shift), S43 (the burst floor under the new token model) and the control-plane batch S36-S39 (pinned restart, redirect table, metrics endpoint, SAFI 134 carriage).

### Changed

- Rate limiting refills fractionally: each packet credits `floor(elapsed_ns * rate / 1e9)` tokens (split into whole seconds plus a scaled remainder so no 128-bit product reaches the eBPF runtime), the minimum burst drops from 64 KiB to one 1500-octet frame or one second of the rate, and the supported ceiling is `u64::MAX / 1e9` (about 147.6 Gbit/s), at which a larger rate polices as the ceiling.
- The verifier budgets of the shipped code (re-measured after all four data-plane changes): the composed containment probe loads at 772,168 processed instructions (the 800,000 probe threshold holds, 3.5% margin) and the shipped tier0 head at 771,642 (the 1,000,000 wall holds); the same-walk DSCP visibility change was measured and rejected at the wall, so 0.5.0 ships the 0.3.0 matching semantics unchanged (parse-time TOS snapshot, deferred packet write, last mark wins).

## [0.4.0] - 2026-11-26

### Added

- The tiered interpreter walk scales the enforced rule table from 1,024 to 16,384 rules: the table splits into 16 precedence-contiguous tiers of 1,024 slots, each tier its own eBPF program chained by tail calls with the scan state in the per-CPU scratch, so the count scales with the tier count (the tail-call budget allows up to 32 tiers) instead of any single program's budget.
- `qa/`: the cross-tier stop scenario S35 (a tier-0 discard silences a tier-1 sample rule through the scratch carry) and the S34 redesign that derives the sustained walked rate from the sample counter over a fixed 5-second window (the delivered count reported the offered rate: the socket buffers absorb a burst).
- `flowspec-agent`: the staged-set rollback through an undo log (the per-request whole-set clone cost n²/2 rule copies over a fill) and the load-only verifier probe mode.
- `flowspec-gobgp`: the reconciler stages a cycle's changes and lands one commit, repairing a crashed cycle's staged rules on the next poll.

### Changed

- The kernel's check_btf hardening accepts `bpf_tail_call` only in functions whose BTF return is `int`; the tail-calling entry and tier programs are declared with manual entries returning `i32` (the `#[xdp]`/`#[classifier]` wrappers record `unsigned int` and are rejected on kernel 7.2.11).
- The gobgp adapter's full-table reconcile lands one commit instead of one per rule (a 1,024-rule reconcile took ~205 s of sequential flips).

## [0.3.0] - 2026-11-26

### Added

- The table-driven interpreter walk scales the enforced rule table from 64 to 1024 rules: one `bpf_loop` per packet runs the shipped per-rule body with every scan value in map scratch, so the walk verifies once — 437,581 processed instructions at 1024 entries, 43.8% of the verifier budget — instead of paying per-chunk programs.
- `flowspec-agent`: the load-only verifier probe mode (`FLOWSPEC_PROBE=<program-name>`), which measures a single program's verifier cost inside the QA VM without attaching it.
- `qa/`: the capacity scenarios S34 (the sustained delivered rate at a full table, published as a measurement) and the 1024-slot S32/S33 analogs.

### Changed

- DSCP marking defers to the end of the packet's walk (a `bpf_loop` callback cannot reach the packet context): the last mark in evaluation order wins and only that rule's Marked counter advances, and a dropped packet applies no mark — RFC 8955 §7.3 leaves interfering marks to the implementation.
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
