# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.9.1] - 2026-11-30

### Added

- `docs/OPERATIONS.md` documents the operator surface: the `FLOWSPEC_*` conf.d knobs per unit, a `flowspecctl` command reference with concrete output, the journalctl mapping of the adapter's log products (the 0.9.0 additions included), and the `flowspec-metrics` series catalogue.
- A SECURITY.md is added as the public entry point for reporting security issues.
- A `Makefile` exposes the build/test/lint/QA targets, and a pre-commit helper runs the fast static checks locally.
- The gate gains a shellcheck step over the nine tracked shell scripts (`qa/` and `scripts/`) and extends the markdown prose check to `docs/*.md` and `SECURITY.md`, so one gate run keeps every static check green.
- The probe re-run measures the shipped programs on the 0.9.1 ELF, whose layout the version bump moved: flowspec_xdp 769,734, flowspec_tc 720,222 and the fallback tier 668,298 processed instructions, identical to 0.9.0, and the README carries the new release digest `d547f0d740020754fe24d95eca2fd829`.

### Changed

- The README is restructured as an onboarding document (what this is, how to use it, what concrete output appears, how to observe it); the recorded corrections are applied (the Availability/RULE_RDS contradiction, the tier citation's ELF, the scenario catalogue, the pinned-map list); software cautions are condensed into `> [!IMPORTANT]` callouts and fine-grained cautions live in code comments as XXX markers.
- This CHANGELOG is rewritten as dense short bullets in plain technical writing, covering every release through `[0.9.1]`.
- The systemd units are hardened (`NoNewPrivileges`, `ProtectSystem=strict` with the write paths, `ProtectHome`, `RestrictAddressFamilies` across the four unit files), and the public API doc comments are reviewed for the crates.io publication.
- Versions bump to 0.9.1 across the seven crate manifests, `Cargo.lock` and the PKGBUILD, and the PKGBUILD gains `backup=()` for `/etc/conf.d` so a package upgrade keeps operator edits.

## [0.9.0] - 2026-11-30

### Fixed

- A staged withdrawal no longer revokes its ownership proof before publication: an installed rule's proof now lives until the withdrawal lands, so a failed publish, an agent death between the del and the commit, or a failed startup-sweep commit leaves the identity provable and the withdrawal recoverable on a later poll.
- Every withdrawal is corroborated against the dump before it deletes: the adapter re-reads the instance and checks the recorded id still names the recorded NLRI, so a stale recorded id can no longer withdraw another identity's rule, and a corroboration dump that cannot be read holds the withdrawal instead of acting on a guess.
- The startup sweep records its staged withdrawals in the installed set, so a sweep commit that fails is re-delivered on the next poll with its withdrawals intact.
- Discharging a proof verifies the data plane first: the adapter reads the rule table and drops the proof only when the NLRI is provably gone, a read failure or a still-present rule holds the identity for the next poll's stale loop, and a landed withdrawal ends in the terminal `withdrawal landed` log line.

### Added

- S88 pins the durability end to end: the battery SIGKILLs the adapter anywhere in the del-to-commit window and requires the withdrawal to land after the restart.

### Changed

- This release changes `flowspec-gobgp` only: the eBPF, common, agent, ctl and metrics trees are source-identical to v0.8.0 (the QA battery gains S88), so the shipped ELF digest and the verifier budgets carry over; the battery reports `QA_RESULT pass=95 fail=0` (four batteries on one guest ELF digest) and 523 nextest tests are green at the release head.

## [0.8.0] - 2026-11-29

### Fixed

- The pinned-map store records route-distinguisher coverage (`RULE_RDS`) across restarts: a rehydrated VPN rule keeps the RD set it was installed with, and a rehydrated duplicate is re-adopted with its RD bound.
- The BGP adapter proves rule ownership across restarts: it withdraws only rules it can prove it installed, a restarted identity is re-bound as its own with a log line naming the re-bind, and the startup sweep is held while any RD is unreadable and retries until its withdrawals land.
- A VPN replacement stages the old policy's withdrawal before the new policy publishes, on the agent and adapter paths alike, and a refused replacement restores the working rule it had staged for removal (the refusal receipt is scenario S87).
- The NLRI decode canonicalizes the wire forms gobgpd emits, so one policy keeps one identity across restarts and dumps; a numeric operator on a bitmask-only type is refused, an empty normalized fragment mask is rejected for IPv4, and the same components with a different action are refused as `conflicting_action`.

### Changed

- Control-plane handler panics are contained instead of taking the daemon down, the agent exits when the hook watchdog proves an interface detached (with `flowspec_hooks_attached` reporting the attach verdict to the exporter), the pin root is locked against a second agent (`--pin-root` moves an operator's own instance aside), and an unknown predecessor's pins are parked while the startup starts fresh.
- The default VRF instance loads unconditionally, the operator's VRF table is read on the blocking pool, a staged flush requires `--all-staged` to span other connections, the systemd unit surfaces an exhausted agent start to the operator, and CI runs the VM battery on develop and qa changes with the fallback tier probed on release.

### Added

- The battery grows from 72 to 94 scenarios: the restart-era RD lifecycle, the park-and-fresh start (S69), the hook watch (S70), the second-agent refusal (S71), the adapter driven through the IPv6 flowspec address families with forged IPv6 ICMP and TCP senders, native and generic XDP modes (S79/S80), the family and route-target edge scenarios (S81/S82), the exporter fault injections (S83/S84), and the refused-replacement restore receipt (S87).
- The probe re-run verifies the shipped programs at 769,734 (XDP containment entry), 720,222 (TC) and 668,298 (fallback tier) processed instructions, all inside the 800,000 guard, and the README publishes the release ELF digest `fde4b66e59139fc311f7e506d1378b06` that the digest gate holds the numbers to.

## [0.7.0] - 2026-11-28

### Added

- The agent reconciles the pinned rule set at startup, closing the in-place 0.5.0→0.6.0 upgrade that reported `up` while passing every packet: when the FS-FIB maps are reused it reads the ACTIVE buffer, rebuilds both generations' containment plans with the population path a commit runs, and rehydrates the store image so `dump` lists the live set and the next commit publishes it plus whatever is staged; the reconstruction is strict for the served buffer (an unreadable map aborts startup with the buffer and slot named) and lenient for the retired one (a commit interrupted between removing a redirect id and rewriting that buffer legitimately leaves it naming a removed id), ids continue in published slot order so the per-rule STATS and TOKENS rows stay continuous, and rehydrated VPN rows keep enforcing with a warning that their route distinguishers are lost.
- The control protocol carries the instance dimension end to end: an add reply names the instance (`rule <id> added in <vrf>`), `del_rule`/`commit`/`dump` accept an `rd` selector that resolves through the VRF table, `dump --all` and `stats --all` cover every instance the agent serves, a dump lists the rules still staged under `staged:`, a commit that could not publish a staged rule names it in the reply's `skipped` list, a committed add whose redirect cannot resolve answers `rule_redirect_unresolved`, and a del naming neither an instance nor an RD refuses an id two instances answer to (`ambiguous_rule`).
- A SAFI-134 rule records every route distinguisher that resolves to it and a dump prints them (`rds`); a `del --rd` drops one RD's coverage and leaves the rule enforcing for the rest, while a del by id refuses (`rd_in_use`) to take down an RD the table still maps unless it carries `--force`.
- `flowspec-metrics` follows the agent's instances: the exporter takes `--vrf-table`, polls every served instance, warns about an instance its table does not list, and exports the adapter's unenforced-rule set (`unsatisfied`, via a state file both daemons already share) next to the per-instance series.
- `flowspec-gobgp-inject` gains `del --nlri`, so a lab run can withdraw a path, and `list` warns when the requested family's table is empty while the other SAFI of the same family holds paths.
- The QA suite grows from 53 to 72 scenarios: S36 pins the startup reconcile through a 0.5.0-shaped restart, S39b/S39c the VPN withdrawal and the RD remap, S24d-S24g the IPv6 fragment attribution table, S53-S56 the co-match semantics, S57/S58 the XDP-ingress verdicts (a discard and a redirect at the hook, the redirect measured in generic XDP mode with the peer owning the carried MAC), S59-S61 the candidate-cap equality, the 65th candidate's fallback and the depth refusal, S62 the named-VRF exporter series, S63/S64 the SIGKILL fault injection (staged set discarded, published set surviving), and S65 the `ambiguous_rule` guard.

### Changed

- A non-first IPv6 fragment whose Fragment header names a transport now attributes that protocol, so a protocol-scoped rule polices the fragments carrying its header; the cannot-attribute exemption narrows to packets whose L4 header genuinely cannot exist (an over-budget extension chain, a chain leaving the datagram, a non-first fragment naming an extension header, and an RFC 7112 first fragment missing the header it names), with the attribution table as module docs in `flowspec_common::eval`.
- A packet that a rule DROPS no longer charges the mark rule's Marked counter (`finish` checks the stop state before the packet write, so Marked counts what reaches the wire), and the redirect-table read moved onto the blocking pool off the tokio async path.
- The ELF identity gate compares the digest the agent itself reports (build.rs embeds a profile-specific copy of the eBPF object, the agent logs its embedded copy's md5 at startup, and `qa/vm.sh` compares that), and `qa/probe.sh` exits non-zero when a program's `verified_insns` exceeds the 800,000 guard with a CI job probing both shipped programs when `crates/flowspec-ebpf` changes.
- `flush --stage` discards only the staging connection's own staged rules (every staged rule records the connection that staged it, `--all-staged` spans every connection, and `commit` keeps its spanning publish-by-design semantics), and every scenario starts from a flushed table with the driver killing the daemons a scenario spawned, so a failed scenario no longer leaks its rules into the next one.
- `FsRuleEntry` loses its dead `priority` field, shrinking the slot 168 to 160 bytes: the shipped XDP entry measures 769,734 processed instructions and the TC entry 720,222, both below the 800,000 guard with the headroom up from the 0.6.0 numbers.

### Fixed

- The BGP adapter reconciles a VPN rule in the instance that enforces it: `Installed` records `(vrf, rule_id, rd)`, the withdraw path deletes through the recorded instance and RD, a changed action set really replaces the rule, and a remapped RD is withdrawn from the old instance before the new install; previously a VPN withdrawal deleted an unrelated rule holding the same numeric id in `default`, an action change kept the old policy enforcing, and an RD remap left the old VRF enforcing.
- The first poll of a restarted adapter withdraws every SAFI-134 rule the snapshot no longer advertises (attributing only rules that name SAFI 134 and its own family), so a route withdrawn while the adapter was down does not stay enforced, and the orphan-recovery commit names the instance it publishes instead of publishing `default`'s staging set.
- The packaging builds in a clean chroot (`bpf-linker` and `rust-src` in makedepends, both licenses shipped), the systemd units pass `FLOWSPEC_OPTS` as an argument list (the previous single-argument expansion crashed a unit whose options carried a value), and the agent reads `FLOWSPEC_VRF_TABLE`.
- A sub-1-byte-per-second rate value is rejected at decode instead of decoding into the discard-all behavior, and `flowspec-gobgp`'s crate docs describe SAFI 134 as enforced rather than refused.

## [0.6.0] - 2026-11-27

### Added

- The containment decomposition ships as the data plane: the entry looks the destination up in that generation's longest-prefix trie, walks the containing prefixes' buckets deepest first and then the family's always suffix, and evaluates at most 64 candidate rules, so the per-packet walk follows the rules a packet can match instead of the populated table size; a packet past the candidate cap or the 8-prefix chain depth evaluates nothing and tail-calls the full 16-tier walk, keeping the worst case correct (shipped with `engine.rs` byte-identical to 0.5.0, the empty `crates/flowspec-ebpf` diff at 616df96).
- The containment integration's verifier budgets: `flowspec_xdp` 772,794 and `flowspec_tc` 721,282 processed instructions with the walk-only fallback tier at 667,609, each measured with one QA VM boot per probe and pinned to its ELF md5.
- Per-VRF FIB instances: one eBPF object load per VRF with per-instance stores, generation pairing and pins, a ninth VRF refused at attach before anything loads (all-or-nothing attach), one control socket serving every instance, and the repeatable `--iface` attach loop that puts XDP ingress and TC egress on every configured interface (multi-NIC).
- The VRF inventory (`--vrf-table <FILE>`): a JSON mapping of interfaces to VRFs and route distinguishers to VRFs (RFC 4364 §4.2), re-read when a VPN rule is staged so an out-of-band edit takes effect at the next such rule, with fail-fast validation at startup.
- SAFI 134 enforcement: `flowspec-gobgpd --family vpn-v4|vpn-v6` installs a learned VPN rule into the VRF its RD maps to and refuses an unmapped RD (`vpn_rd_unmapped`), with the containment publish path written once and instantiated per VRF.
- `flowspecctl` gains the global `--vrf` selector, `vrf:` headers on `dump`/`stats` and the per-instance containment trailer; `flowspec-metrics` takes `--vrf-table`, polls every configured VRF, and `flowspec_vrf_up{vrf=...}` names the instance an outage is in.
- QA: S39 reworked from pinning the SAFI 134 refusal to enforcing the mapped RD in its VRF, S44-S47 pinning the containment walk's four obligations (capped-vs-fallback equivalence, stale trie keys across commits, offset rules, suffix overflow under load), S48-S51 pinning per-VRF independent tables, multi-NIC shared policy, the nine-VRF attach failure and the deliberate two-CPU policer aggregate, S52 pinning the same-walk DSCP mark-then-match, and a multi-veth/multi-netns topology with a batch-wide VRF table.

### Changed

- The control protocol carries a `vrf` selector on every request (absent means `default`) and a `safi` selector on rules; `FsRuleEntry` and the matcher stay VRF-free (a VPN rule resolves its target instance from its RD at staging time), and the per-VRF and SAFI-134 work left the hot path byte-identical (the eBPF diff empty across 616df96..2129c1d).
- The adapter installs SAFI 134 rules with the commit carried on the add itself, because the mapped instance is one the adapter's default-scoped cycle commit cannot publish and the default-scoped dump cannot see it for the duplicate binding either.
- DSCP mark-then-match: a dscp-match component evaluated after a marking action in the same walk compares against the marked value instead of the parse-time TOS when the marking rule pairs its mark with the terminal action (RFC 8955 §7.3), measured at 773,440 processed instructions (+693 over the paired twin, 96.68% of the 800,000 guard) and pinned by S52 over real traffic; the shipped entries re-measure at 773,487 (XDP) and 721,975 (TC), both exactly +693 over their pre-change objects, on the release ELF `333637e50c999aa2eaa04b5e8ecde8b9`.
- `flowspec-metrics` labels every series with its VRF instance (a rename from the 0.5.0 `rule_id`-only series, always emitted including single-VRF deployments) and `flowspec_agent_up` becomes the conjunction over the configured VRFs next to the per-instance `flowspec_vrf_up`; the per-CPU policer aggregate is asserted by a deliberate two-CPU scenario (S51) instead of staying a documented boundary.

## [0.5.0] - 2026-11-27

### Added

- The parser classifies QinQ (two VLAN tags), MPLS unicast single-label stacks and PPPoE session frames, resolving each encapsulation to the same IP offset and version scalars with one call site per family decoder, and a frame the parser cannot model (three or more VLAN tags, MPLS multicast or multi-label stacks, PPPoE discovery, non-IP payloads) passes unfiltered with every case named in the README caution.
- A commit that shifts the slot layout migrates a rule's per-CPU STATS row and TOKENS bucket to the rule's new slot, so monitoring continuity and the policed budget survive higher-precedence installs.
- The FS-FIB maps pin under bpffs so an agent restart keeps the published rule set, and a stale `cls_bpf` egress filter left by a crashed prior agent is replaced at attach (the crash default stays fail-open).
- The operator route-target table (`--redirect-table`): a JSON array mapping one redirect target (RFC 8955 §7.4) to one egress ifindex, so distinct VRFs per route target resolve agent-side without the single `--redirect-ifindex`.
- `flowspec-metrics`: a Prometheus exporter polling the agent's control socket and serving per-rule and global counters, plus systemd unit files for the agent, the gobgpd adapter and the exporter, and a `pkg/PKGBUILD`.
- SAFI 134 (VPN FlowSpec, RFC 8955 §8) decode and encode: the RD-framed NLRI round-trips through gobgpd v4.11's list and inject, while the adapter still installs SAFI 133 only because the flat rule table has no RD/VRF dimension (the explicit `ConvertError::VpnScoped` refusal).
- QA: S40 (parser coverage over real QinQ/MPLS/PPPoE traffic), S41 (counter migration across a slot shift), S43 (the burst floor under the new token model) and the control-plane batch S36-S39 (pinned restart, redirect table, metrics endpoint, SAFI 134 carriage).

### Changed

- Rate limiting refills fractionally: each packet credits `floor(elapsed_ns * rate / 1e9)` tokens (split into whole seconds plus a scaled remainder so no 128-bit product reaches the eBPF runtime), the minimum burst drops from 64 KiB to one 1500-octet frame or one second of the rate, and the supported ceiling is `u64::MAX / 1e9` (about 147.6 Gbit/s), at which a larger rate polices as the ceiling.
- Verifier budgets after the four data-plane changes: the composed containment probe loads at 772,168 processed instructions (the 800,000 probe threshold holds, 3.5% margin) and the shipped tier0 head at 771,642 (the 1,000,000 wall holds); the same-walk DSCP visibility change was measured and rejected at the wall, so 0.5.0 ships the 0.3.0 matching semantics unchanged (parse-time TOS snapshot, deferred packet write, last mark wins).

## [0.4.0] - 2026-11-26

### Added

- The tiered interpreter walk scales the enforced rule table from 1,024 to 16,384 rules: the table splits into 16 precedence-contiguous tiers of 1,024 slots, each tier its own eBPF program chained by tail calls with the scan state in the per-CPU scratch, so the count scales with the tier count (the tail-call budget allows up to 32 tiers) instead of any single program's budget.
- QA: S35 pins the cross-tier stop (a tier-0 discard silences a tier-1 sample rule through the scratch carry) and S34 is redesigned to derive the sustained walked rate from the sample counter over a fixed 5-second window (the delivered count had reported the offered rate, because the socket buffers absorb a burst).
- `flowspec-agent`: the staged-set rollback through an undo log (the per-request whole-set clone cost n²/2 rule copies over a fill) and the load-only verifier probe mode.
- `flowspec-gobgp`: the reconciler stages a cycle's changes and lands one commit, repairing a crashed cycle's staged rules on the next poll.

### Changed

- The kernel's check_btf hardening accepts `bpf_tail_call` only in functions whose BTF return is `int`, so the tail-calling entry and tier programs are declared with manual entries returning `i32` (the `#[xdp]`/`#[classifier]` wrappers record `unsigned int` and are rejected on kernel 7.2.11).
- The gobgp adapter's full-table reconcile lands one commit instead of one per rule (a 1,024-rule reconcile took about 205 s of sequential flips).

## [0.3.0] - 2026-11-26

### Added

- The table-driven interpreter walk scales the enforced rule table from 64 to 1,024 rules: one `bpf_loop` per packet runs the shipped per-rule body with every scan value in map scratch, so the walk verifies once (437,581 processed instructions at 1,024 entries, 43.8% of the verifier budget) instead of paying per-chunk programs.
- `flowspec-agent`: the load-only verifier probe mode (`FLOWSPEC_PROBE=<program-name>`), which measures a single program's verifier cost inside the QA VM without attaching it.
- QA: S34 (the sustained delivered rate at a full table, published as a measurement) and the 1,024-slot S32/S33 analogs.

### Changed

- DSCP marking defers to the end of the packet's walk (a `bpf_loop` callback cannot reach the packet context): the last mark in evaluation order wins and only that rule's Marked counter advances, and a dropped packet applies no mark (RFC 8955 §7.3 leaves interfering marks to the implementation).
- The REDIR map matches the rule table (1,024 redirect targets), and the gobgp sync test's full-table fill spans four /24s for its 1,022 distinct /32 prefixes.

### Removed

- The chunked tail-call chain: the CHUNKS program arrays, the generated chunk programs, and the loader's two-phase chunk wiring.

## [0.2.0] - 2026-11-26

### Added

- The chunked tail-call chain scales the enforced rule table from 2 to 64 rules: the data plane walks the table through 32 chunk programs of 2 rules each, and every chunk program is verified on its own, so the rule count no longer competes for the single-program verifier budget.
- `flowspec-common`: the rule capacity contract (`MAX_RULES`, `RULES_PER_CHUNK`, `CHUNK_COUNT`) and the chunk program array names.
- `flowspec-ebpf`: the XDP and TC chunk programs that continue the scan across the chain, with the per-packet scan state carried in a per-CPU scratch map.
- `flowspec-agent`: loads every chunk program and wires the chunk program arrays before the entry programs attach, so a chunk that fails to verify aborts startup instead of silently passing traffic.
- QA: S32 (per-rule stats isolation across all 64 slots), S33 (the 65th add is rejected with `rule_table_full`), a 4 GiB QA VM for the scaled verifier workload, and the S12 battery rework (a validation-battery premise fix, not a product fix).

## [0.1.0] - 2026-11-26

### Added

- `flowspec-common`: `no_std` shared types, the FlowSpec NLRI wire codec for RFC 8955 and RFC 8956, the packet match evaluator, the FS-FIB contract (`#[repr(C)]` rule entries, stats kinds, capacities), and the JSON control protocol.
- `flowspec-ebpf`: the `flowspec_xdp` and `flowspec_tc` programs, packet classification over the double-buffered rule table with discard, rate-limit, rate-limit (packets), DSCP marking, sample/terminal, and redirect actions.
- `flowspec-agent`: the tokio daemon that loads and attaches the programs, stages rules over a newline-delimited JSON unix-socket API, and publishes them with atomic double-buffer swaps (200 ms grace) plus `REDIR` map programming.
- `flowspecctl`: the control CLI (`add`, `add-nlri`, `del`, `flush`, `commit`, `dump`, `stats`).
- `flowspec-gobgp`: the GoBGP v4 gRPC integration, `flowspec-gobgpd` (polls the FlowSpec table and reconciles the agent) and `flowspec-gobgp-inject` (pushes a FlowSpec route into gobgpd).
- `flowspec-qa`: the UDP traffic generator used by the QA VM.
- `qa/`: the virtme-ng/QEMU-based VM harness exercising the data plane with real traffic (discard, atomic commit under load, rate limiting, marking, sampling, redirect, IPv6, validation batteries, GoBGP round trip), and `scripts/gate.sh`, the one-command gate (build, clippy `-D warnings`, nextest, eBPF build).

### Known boundaries

- The rule table holds 2 rule slots with 4 flattened match slots per rule (the BPF verifier's explored-state budget caps the linear scan).
- Rate limiting is a per-CPU token bucket; on an N-CPU box the aggregate rate can reach N times the configured value.
- Route validation (RFC 8955 section 6 / RFC 8956 section 5) is delegated to the BGP speaker, and VPN FlowSpec (SAFI 134) is not implemented (the adapter speaks SAFI 133).
