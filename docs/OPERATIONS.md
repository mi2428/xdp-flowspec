# xdp-flowspec Operations Reference

This file is the operator's reference for a running xdp-flowspec deployment.
It collects the configuration knobs, the `flowspecctl` command reference with its output, the journal log lines and the exported metrics in one place.
Every fact here was read off the source tree this file ships with: the systemd units in [`systemd/`](../systemd), the crate sources under [`crates/`](../crates) and [`pkg/PKGBUILD`](../pkg/PKGBUILD).
Onboarding and architecture live in the [README](../README.md).

## The Services

The Arch package installs four systemd units, two `/etc/conf.d` files and four binaries ([`pkg/PKGBUILD`](../pkg/PKGBUILD)).
gobgpd itself is not part of the package: the adapter drives an existing gobgpd through its gRPC API.

| Unit | Binary | Configuration | Role |
|---|---|---|---|
| `flowspec-agent.service` | `/usr/bin/flowspec-agent` | `EnvironmentFile=/etc/conf.d/flowspec-agent` | Loads the eBPF programs, attaches XDP and TC, serves the control socket. |
| `flowspec-gobgpd-adapter.service` | `/usr/bin/flowspec-gobgpd` | `EnvironmentFile=/etc/conf.d/flowspec-gobgpd` | Reconciles the agent's rule set from gobgpd's FlowSpec table. |
| `flowspec-metrics.service` | `/usr/bin/flowspec-metrics` | command-line defaults plus `FLOWSPEC_VRF_TABLE` and `FLOWSPEC_OPTS` | Serves the data-plane counters as Prometheus text. |
| `flowspec-agent-failure.service` | a shell one-shot | none | OnFailure hook that re-emits the agent's last journal lines at `daemon.alert`. |

The three daemons run with `Restart=always` and `RestartSec=2`; the failure hook is a one-shot.
Every service logs to the systemd journal, read one with `journalctl -u <unit>`.
Note that the adapter's EnvironmentFile is named `/etc/conf.d/flowspec-gobgpd`, without the `-adapter` suffix of the unit itself.

## Configuration Knobs

The binaries treat an empty environment value as unset ([`crates/flowspec-agent/src/args.rs`](../crates/flowspec-agent/src/args.rs)).

### The Agent (systemd/flowspec-agent.service)

The unit reads `/etc/conf.d/flowspec-agent`; [`systemd/flowspec-agent.conf`](../systemd/flowspec-agent.conf) ships the packaged defaults.

| Variable | Default | Meaning |
|---|---|---|
| `FLOWSPEC_IFACE` | none, required | The interface carrying the XDP and TC programs, passed as `--iface`. |
| `FLOWSPEC_OPTS` | empty | An argument list expanded unquoted after `--iface`, for example `--xdp-mode native --iface eth1`. |
| `FLOWSPEC_VRF_TABLE` | empty | Path of the JSON VRF inventory; the binary reads it when `--vrf-table` is not in `FLOWSPEC_OPTS` ([`crates/flowspec-agent/src/main.rs`](../crates/flowspec-agent/src/main.rs)). |

`FLOWSPEC_OPTS` must be expanded unquoted: the quoted `"${FLOWSPEC_OPTS}"` form always yields exactly one argument, which the binary refuses as unknown ([`systemd/flowspec-agent.service`](../systemd/flowspec-agent.service)).
The binary itself accepts the following flags ([`crates/flowspec-agent/src/args.rs`](../crates/flowspec-agent/src/args.rs)).

| Flag | Default | Meaning |
|---|---|---|
| `--iface <IF>` | none, required, repeatable | One XDP and one TC program attach per named interface. |
| `--vrf-table <PATH>` | none | JSON VRF inventory: interface-to-VRF and RD-to-VRF. |
| `--xdp-mode <MODE>` | `generic` | `native` (driver XDP) or `generic` (SKB XDP). |
| `--socket <PATH>` | `/run/flowspec/agent.sock` | Control socket path, created with mode 0660 ([`crates/flowspec-agent/src/server.rs`](../crates/flowspec-agent/src/server.rs)). |
| `--pin-dir <PATH>` | `/sys/fs/bpf/flowspec` | bpffs directory the FS-FIB maps are pinned under. |
| `--hook-watch-secs <SECS>` | `5` | Seconds between hook liveness checks; `0` disables the watchdog. |
| `--hook-state <PATH>` | `/run/flowspec/hooks.json` | JSON file the watchdog publishes its per-interface verdicts to. |
| `--redirect-table <PATH>` | none | JSON route-target table for redirect actions; re-read at every commit. |
| `--log-level <LEVEL>` | `info` | Tracing filter or level; `RUST_LOG` wins. |

Three knobs exist only as environment variables ([`crates/flowspec-agent/src/probe.rs`](../crates/flowspec-agent/src/probe.rs), [`crates/flowspec-agent/src/loader.rs`](../crates/flowspec-agent/src/loader.rs)).

- `FLOWSPEC_PROBE=<program>` runs the load-only verifier probe for one program and exits without attaching.
- `FLOWSPEC_VERIFIER_LOG=debug` prints the kernel verifier's log during the eBPF load.
- `RUST_LOG` overrides `--log-level` as the tracing filter.

The unit names `OnFailure=flowspec-agent-failure.service` and restarts with `Restart=always` and `RestartSec=2`.

An example `/etc/conf.d/flowspec-agent` follows.

```
FLOWSPEC_IFACE=eth0
FLOWSPEC_OPTS=--xdp-mode native
FLOWSPEC_VRF_TABLE=/etc/flowspec/vrf-table.json
```

### The gobgpd Adapter (systemd/flowspec-gobgpd-adapter.service)

The unit reads `/etc/conf.d/flowspec-gobgpd`; [`systemd/flowspec-gobgpd.conf`](../systemd/flowspec-gobgpd.conf) ships the packaged defaults.
The unit pins the agent socket to `/run/flowspec/agent.sock` in its `ExecStart`.

| Variable | Default | Meaning |
|---|---|---|
| `FLOWSPEC_GOBGP` | `127.0.0.1:50051` | gobgpd gRPC endpoint as host:port, passed as `--gobgp`. |
| `FLOWSPEC_FAMILY` | `v4` | `v4`, `v6`, `vpn-v4` or `vpn-v6`, passed as `--family`; the `vpn-*` values poll the RD-scoped SAFI 134 table. |
| `FLOWSPEC_POLL_SECS` | `5` | Seconds between ListPath polls, passed as `--poll-secs`. |
| `FLOWSPEC_OPTS` | empty | An argument list expanded unquoted after the fixed flags. |

The remaining flags go through `FLOWSPEC_OPTS` ([`crates/flowspec-gobgp/src/main.rs`](../crates/flowspec-gobgp/src/main.rs)).

| Flag | Default | Meaning |
|---|---|---|
| `--neighbor <NAME>` | none | Polls this neighbor's ADJ-RIB-In instead of gobgpd's global table. |
| `--redirect-ifindex <N>` | none | Egress interface for BGP-learned redirect actions; without it such rules are skipped with a warning. |
| `--unsatisfied-state <PATH>` | `/run/flowspec/unsatisfied.json` | Where the unenforced-rule set is published for the metrics exporter. |

`RUST_LOG` sets the tracing filter, `info` by default.

An example `/etc/conf.d/flowspec-gobgpd` follows.

```
FLOWSPEC_GOBGP=127.0.0.1:50051
FLOWSPEC_FAMILY=vpn-v4
FLOWSPEC_POLL_SECS=5
FLOWSPEC_OPTS=--redirect-ifindex 5
```

### The Metrics Exporter (systemd/flowspec-metrics.service)

The unit has no EnvironmentFile: the binary's own defaults apply, and the unit passes `FLOWSPEC_OPTS` on the command line ([`systemd/flowspec-metrics.service`](../systemd/flowspec-metrics.service)).

| Flag | Default | Meaning |
|---|---|---|
| `--listen <ADDR>` | `127.0.0.1:9105` | Listen address of the HTTP metrics endpoint. |
| `--socket <PATH>` | `/run/flowspec/agent.sock` | The agent's control socket to poll. |
| `--vrf-table <PATH>` | none | The agent's VRF inventory; its `ifaces` section names the instances to poll, and absence means the single `default` instance. |
| `--unsatisfied-state <PATH>` | `/run/flowspec/unsatisfied.json` | The adapter's unenforced-rule state file. |
| `--hook-state <PATH>` | `/run/flowspec/hooks.json` | The agent's hook-liveness state file. |
| `--poll-secs <SECS>` | `10` | Seconds between polls of the agent's stats. |

`FLOWSPEC_VRF_TABLE` works here too: the binary reads it when `--vrf-table` is absent ([`crates/flowspec-metrics/src/main.rs`](../crates/flowspec-metrics/src/main.rs)).
Override the defaults with a drop-in; the unit's own comment shows the form.

```
systemctl edit flowspec-metrics
# in the drop-in editor:
[Service]
ExecStart=
ExecStart=/usr/bin/flowspec-metrics --listen 0.0.0.0:9105
```

### The Failure Hook (systemd/flowspec-agent-failure.service)

`systemd/flowspec-agent-failure.service` is a one-shot with no configuration.
When the agent's restart attempts are exhausted and the unit ends failed, the hook re-emits the agent's last 50 journal lines at `daemon.alert` under the syslog tag `flowspec-agent-failure`, so a log alert on that tag reaches the operator instead of the failure sitting in the journal alone.

## The flowspecctl Command Reference

`flowspecctl` talks to the agent's control socket ([`crates/flowspec-ctl/src/args.rs`](../crates/flowspec-ctl/src/args.rs), [`crates/flowspec-ctl/src/client.rs`](../crates/flowspec-ctl/src/client.rs)).
Two global flags work on every subcommand: `--socket <PATH>` (default `/run/flowspec/agent.sock`) and `--vrf <NAME>` (targets one VRF instance, `default` when omitted).
With more than one instance every request names its target, and an unknown instance is refused with `unknown_vrf` before the store is touched.
Rule ids are per instance, and add replies name the instance that minted the id.
Every invocation opens its own connection: a staged add outlives the invocation, a later `commit` publishes it, and only `flush --stage --all-staged` discards another connection's staged rules.
Success prints to stdout with exit code 0; failure prints one `error: <code>: <message>` line to stderr with exit code 1.

### add

Adds a rule from structured JSON and optionally commits it.

```
flowspecctl --socket /run/flowspec/agent.sock add \
  --match '[{"type":"dst-prefix","addr":"192.0.2.1","prefix_len":32}]' \
  --action '[{"kind":"discard"}]' \
  --commit
```

```
rule 3 added in default
```

`--family` takes `ipv4` or `ipv6` and is inferred from the components when omitted.
Without `--commit` the rule is staged, and nothing reaches the data plane until `commit` runs.

### add-nlri

Adds a rule from raw framed-NLRI hex.

```
flowspecctl add-nlri --nlri 060120c0a86402 --commit
```

```
rule 4 added in default
```

The hex carries its outer length prefix; whitespace is stripped and a `0x` prefix is accepted.
The family is inferred when only one decodes; a byte string that decodes under both families is rejected, so pass `--family` for numeric-only frames.
`--safi 134` installs a VPN rule: the frame carries a route distinguisher, which decides the VRF instance.
`--action` attaches actions to the frame.

### del

Deletes one rule by id.

```
flowspecctl del 3
```

```
ok
```

The removal publishes to the data plane right away; `--stage` defers it to a later `commit`.
An id two instances answer to is refused: name `--vrf` or `--rd` instead of letting the agent guess.
`--rd <RD>` resolves the instance from route-distinguisher coverage, and `--force` deletes even though the rule covers route distinguishers the VRF table still maps.

### flush

Removes every rule of the instance.

```
flowspecctl flush
```

```
ok
```

A plain `flush` empties and publishes the whole staged set of the instance it names.
The staged form is `flush --stage --all-staged`: staging belongs to the connection that made it and `flowspecctl` opens a fresh connection per request, so only the spanning form discards anything and a narrower one would discard nothing while still answering ok.

### commit

Publishes every staged rule of the instance.

```
flowspecctl commit
```

```
ok
```

A commit publishes every staged rule of the instance it names, whoever staged it, because the staged set is the operator's desired table; `--rd <RD>` scopes it to the instance that RD resolves to.
A rule the agent could not publish stays staged, and the warning names it on stderr.

```
warning: rule 4 stays staged: its redirect has no ifindex and the route-target table does not resolve it yet
```

### dump

Prints the rule store, with the rules still staged.

```
flowspecctl dump
```

```
vrf: default
active: true
[
  {
    "rule_id": 1,
    "components": [
      {
        "type": "dst-prefix",
        "addr": "192.0.2.0",
        "prefix_len": 24
      }
    ],
    "vrf": "default"
  }
]
```

Rules still staged print under `staged:` as the same pretty JSON, each row naming the connection that staged it (`"staged_by"`), which is the only place the id of an unpublished rule is visible.
`--all` prints every instance the agent serves (header `vrf: all`, no `active:` line, every row naming its instance), and `--rd <RD>` prints the instance the RD resolves to.

### stats

Prints per-rule and global match counters.

```
flowspecctl --vrf blue stats
```

```
vrf: blue
rule_id  matched  passed  sampled  dropped  marked
      1       10       8        2        1       0
     12        0       0        0        0       0
 GLOBAL       10       8        2        1       0
contain: capped=9 fallbacks=1 candidates=120
```

With `--all` the table leads with the instance column, because a rule id alone does not name a row across instances.

```
vrf: all
    vrf  rule_id  matched  passed  sampled  dropped  marked
   blue        1       10       8        2        1       0
default        1        5       5        0        0       0
      -   GLOBAL       15      13        2        1       0
```

The GLOBAL row is the instance's own aggregate, cumulative since the maps were pinned, so it survives an agent restart.
The `contain:` trailer appears when the reply carries the containment counters: `capped` counts packets the containment walk covered within the candidate cap, `fallbacks` packets that took the full tier walk, and `candidates` the sum of candidate counts evaluated.

## The Log-Line Reference

Both daemons log through tracing at level `info` by default, and `RUST_LOG` raises or lowers the filter.
The message text is the last token of each line, and the structured fields print as `key=value` pairs after it.
Grep a line out of the journal with its message text.

```
journalctl -u flowspec-gobgpd-adapter -g 'flowspec rule installed'
journalctl -u flowspec-agent | grep -F 'commit: published the staged rule set'
```

The tables below list every `tracing::info!`, `tracing::warn!` and `tracing::error!` message of the adapter and the agent; the Message column is the grep target, and rows follow the source order ([`crates/flowspec-gobgp/src/sync.rs`](../crates/flowspec-gobgp/src/sync.rs), [`crates/flowspec-gobgp/src/main.rs`](../crates/flowspec-gobgp/src/main.rs), [`crates/flowspec-agent/src/`](../crates/flowspec-agent/src/)).

### Adapter Log Lines (journalctl -u flowspec-gobgpd-adapter)

| Message | Level | Meaning |
|---|---|---|
| `flowspec-gobgpd running` | INFO | Startup: the fields name the gobgpd endpoint, the agent socket, the family, the SAFI, the polled table, the neighbor and the poll interval. |
| `listing gobgpd FlowSpec paths failed; keeping the installed rules` | WARN | The poll could not read gobgpd; the agent's rules stay until the next poll. |
| `cannot publish the unenforced-rule state; flowspec-metrics keeps the previous set` | WARN | Writing the unsatisfied state file failed; the exporter keeps serving the previous set. |
| `skipping a redirect rule: --redirect-ifindex is not configured` | WARN | A learned rule carries a redirect and the adapter has no egress ifindex, so it is not installed. |
| `reading the agent's rule set failed; re-installing the snapshot` | WARN | The agent dump failed, so the whole snapshot is re-installed. |
| `reading the agent's rule set for this RD failed; leaving its rules alone this poll` | WARN | The dump for one VPN instance failed; its rules are untouched this poll. |
| `withdrawing a flowspec rule failed` | WARN | A withdrawal request failed; the next poll retries. |
| `ignoring a second path for an already-handled FlowSpec NLRI` | WARN | gobgpd holds several paths for one NLRI, so only the first is installed and diverging actions are reported instead of flip-flopping. |
| `the rule moved instances; withdrawing it from the instance that enforced it before re-installing` | WARN | A route-distinguisher remap moved the rule to another VRF, and the old copy is withdrawn first. |
| `withdrawing the rule from its old instance failed` | WARN | That pre-removal failed; the rule is reported unenforced and retried. |
| `the dump already publishes the snapshot's policy; the identity is bound as this adapter's own from the ownership state` | INFO | Re-bind receipt: the rule is already enforced with the right policy and the ownership state proves this adapter installed it, so the binding is kept and no add runs. |
| `the withdrawn flowspec rule is still enforced after the cycle commit; holding the identity for the next poll` | WARN | Hold line: the cycle's commit landed but a dump still lists the rule, so the identity is held for another try. |
| `flowspec rule withdrawal landed after the cycle commit` | INFO | Landed line: a dump no longer lists the withdrawn rule, so the withdrawal is true and the held proof is dropped. |
| `reading the instance to verify the landed withdrawals failed; holding the identities for the next poll` | WARN | Hold line: the verification dump failed, so the identities stay held. |
| `cannot write the ownership state; a restarted adapter cannot prove it installed this poll's rules until it is written` | WARN | The ownership file write failed; after a restart the sweep cannot attribute this poll's rules. |
| `the recorded rule id no longer names this identity's policy (an agent restart renumbers rule ids); treating the identity as unenforced` | INFO | After an agent restart the recorded id drifted, so the identity is re-handled from scratch. |
| `published the staged rules an earlier cycle left behind` | INFO | The staging set of a crashed cycle was published. |
| `the agent still refuses to publish the staged rules of this instance; skipping this poll` | ERROR | That publication keeps failing, so this poll skips the instance. |
| `publishing the staged rules failed; the next poll retries the commit` | ERROR | The cycle-end commit failed; the staged set waits for the next poll. |
| `leaving a duplicate flowspec rule this adapter cannot prove it installed` | INFO | The duplicate stays published because attribution is missing. |
| `withdrew a duplicate flowspec rule left by an interrupted replacement` | INFO | Cleanup of a leftover duplicate from this adapter's own interrupted replacement. |
| `withdrawing a duplicate flowspec rule failed; the next poll retries` | WARN | That cleanup failed; the next poll retries. |
| `the retried vpn withdrawal failed; the next poll retries again` | WARN | A pending VPN removal failed again. |
| `the replaced vpn flowspec rule's old ids are withdrawn; the replacement is landed` | INFO | The retry succeeded: the old ids are gone and the replacement is enforced. |
| `the retried vpn withdrawal could not be verified; the next poll retries` | WARN | The retry's verification failed. |
| `the all-instances dump failed; the startup sweep retries on the next poll` | WARN | The sweep's dump failed. |
| `a SAFI-134 path carries no readable route distinguisher; skipping the startup sweep this poll` | WARN | The sweep holds off while any route distinguisher is unreadable. |
| `withdrew a VPN rule the snapshot no longer advertises (startup sweep)` | INFO | The first poll after a start withdrew a stale SAFI 134 rule. |
| `the startup sweep could not withdraw a stale VPN rule; the next poll retries` | WARN | That sweep withdrawal failed. |
| `the startup sweep leaves a SAFI-133 rule this adapter cannot prove it installed` | INFO | The sweep never touches a SAFI 133 rule it cannot attribute, such as one an operator installed with `flowspecctl`. |
| `withdrew a FlowSpec rule the snapshot no longer advertises (startup sweep)` | INFO | The first poll after a start withdrew a stale SAFI 133 rule. |
| `the startup sweep could not withdraw a stale FlowSpec rule; the next poll retries` | WARN | That sweep withdrawal failed. |
| `startup sweep finished: every rule of the snapshot's family that the snapshot does not advertise is gone or pending` | INFO | The sweep completed; the fields count withdrawn and pending removals. |
| `a FlowSpec rule is NOT enforced` | ERROR | Bookkeeping transition: the `reason` field names why the advertised rule is not in the data plane, and the same reason feeds `flowspec_unsatisfied`. |
| `a previously unenforced FlowSpec rule is enforced again` | INFO | The recovery of a rule from the previous line. |
| `the agent already holds this rule as staged; publishing the staging set a crashed cycle left behind` | WARN | A previous cycle crashed between stage and commit; its staging set is published. |
| `the agent already publishes this policy under this adapter's own rule; keeping the binding` | INFO | Re-bind receipt on a duplicate add: the agent answered with the id this adapter already owns. |
| `the agent already publishes this policy; binding the identity to that rule for comparison only, so no withdrawal of this adapter will delete it` | INFO | Re-bind receipt for a rule this adapter cannot prove it installed: the binding is read-only, and no withdrawal of this adapter deletes the rule. |
| `flowspec rule installed` | INFO | A rule was installed; fields name the NLRI hex, the instance, the rule id and the actions. |
| `the rule table is full; publishing the rules staged before it` | WARN | An add hit the rule-table capacity, and the cycle publishes what staged before the refusal. |
| `installing a flowspec rule failed` | WARN | The add was refused; the rule is reported unenforced. |
| `vpn flowspec rule installed in its mapped VRF` | INFO | A SAFI 134 rule was installed in the instance its route distinguisher maps to. |
| `installing a vpn flowspec rule failed` | WARN | The VPN add was refused; the rule is reported unenforced. |
| `flowspec rule replaced` | INFO | A rule was replaced in place; fields name the NLRI hex, the instance, the rule id and the actions. |
| `leaving a rule this adapter did not install published next to its replacement` | INFO | The old rule is not this adapter's, so it is not withdrawn. |
| `withdrawing the replaced flowspec rule failed; the next poll retries` | WARN | Removing the old rule after a replacement failed. |
| `the instance's rule set could not be read, so the withdrawal a refused replacement staged cannot be undone` | WARN | The restore path is blocked, and the staged removals stay staged. |
| `the dump no longer names the rule a refused replacement staged for removal, so its policy cannot be restored` | WARN | The old rule is gone from the dump, so its policy cannot be rebuilt. |
| `restored the working flowspec rule a refused replacement had staged for removal` | INFO | The old rule was re-installed from the dump after a refused replacement. |
| `the rule table is full; the working flowspec rule a refused replacement staged for removal could not be restored` | ERROR | The restore itself hit the rule-table capacity. |
| `restoring the working flowspec rule a refused replacement staged for removal failed` | ERROR | The restore failed for another reason. |
| `the rule table is full; withdrawing the old rule before installing its replacement` | WARN | Replacement under table pressure: the old rule is withdrawn first to free a slot. |
| `the rule table is still full; leaving the replacement unenforced` | WARN | Even after that, the add was refused as table-full and the replacement is reported unenforced. |
| `replacing a flowspec rule failed` | WARN | The replacement was refused; the adapter tries to restore the old rule. |
| `staging the replaced vpn rule's withdrawal failed; the old rule keeps enforcing beside whatever the replacement publishes` | WARN | The old VPN rule could not be staged for removal during a replacement. |
| `leaving a rule this adapter did not install published next to its vpn replacement` | INFO | The old rule is not this adapter's, so it is not withdrawn on the VPN path. |
| `the agent answered the withdrawal but its dump still lists the rule; the next poll retries` | WARN | A withdrawal was accepted but not yet visible in a dump. |
| `the replacement's withdrawals could not be verified against a dump; the next poll retries` | WARN | Verification of the removals failed. |
| `vpn flowspec rule replaced` | INFO | A VPN rule was replaced in its mapped VRF. |
| `the mapped VRF's rule table is full; withdrawing the old rule first` | WARN | VPN replacement under table pressure. |
| `the table-full retry was refused and the old rules it removed could not be restaged; the next commit of this instance publishes their absence until a restore lands` | ERROR | A table-full retry removed old rules whose re-add was refused, so their enforcement is gone until restored. |
| `replacing a vpn flowspec rule failed` | WARN | The VPN replacement was refused. |
| `the replacement was refused and its staged withdrawals could not be undone; a commit of this instance before a successful restore would drop a still-advertised rule` | ERROR | Same exposure on the refused-replacement path. |
| `an adopted rule left the snapshot; this adapter did not install it, so it stays published` | INFO | A rule the adapter merely adopted disappeared from the snapshot and is not withdrawn. |
| `the recorded rule id no longer names this identity's policy; the withdrawal targets the id the dump publishes` | INFO | The recorded id drifted during a withdrawal, so the dump's id is used. |
| `the dump publishes no rule for this identity; the withdrawal is already true` | INFO | There is nothing left to withdraw. |
| `reading the instance to corroborate the recorded rule id failed; holding the withdrawal for the next poll` | WARN | Hold line: the withdrawal needs a dump to confirm the id, so it waits. |
| `the published rule carries no route distinguisher coverage; withdrawing it by id so it cannot keep policing` | WARN | A VPN rule lost its route-distinguisher coverage and is removed by id. |
| `vpn flowspec rule withdrawn from the instance that enforced it` | INFO | The VPN withdrawal completed against the enforcing instance. |
| `flowspec rule withdrawal staged; the ownership proof stays until the commit lands` | INFO | Withdrawal-staged line: the withdrawal is staged, and the adapter keeps the ownership proof so it can verify the landing. |
| `reading the instance before falling back to an id-scoped withdrawal failed; keeping the RD-scoped one` | WARN | The id-scoped fallback needs a dump, so the RD-scoped withdrawal stays. |
| `route distinguisher is no longer mapped: the rule was withdrawn from the instance that enforced it, so it is not enforced anywhere` | ERROR | A route distinguisher was removed from the VRF table and the rule was this adapter's; it is now unenforced. |
| `route distinguisher is no longer mapped: the rule it covered was only adopted, so it stays published for whoever installed it` | INFO | Same remap, but the rule was adopted rather than installed here. |
| `the ownership state is unreadable; no rule is provably ours until it is re-installed` | WARN | The ownership file could not be parsed. |
| `the ownership state cannot be read; no rule is provably ours until it is re-installed` | WARN | The ownership file could not be read at all. |

### Agent Log Lines (journalctl -u flowspec-agent)

| Message | Level | Meaning |
|---|---|---|
| `FLOWSPEC_ELF_MD5:` | INFO | Startup: the full line names the digest of the embedded eBPF object and its size; the QA harness compares it against the host build's ELF. |
| `not running as root: loading eBPF programs needs CAP_BPF and CAP_NET_ADMIN` | WARN | The process is unprivileged, so loading will fail. |
| `pin root locked for this agent` | INFO | The agent took its hold on the pin directory; the field names it. |
| `fresh boot: creating the FS-FIB map pins` | INFO | No pinned maps existed for this instance, so they are created; fields `vrf`, `dir`. |
| `restart: reusing the pinned FS-FIB maps; the published rule set they hold is reconciled before any interface attaches` | INFO | Pins existed and are reused; fields `vrf`, `dir`, `maps`. |
| `VRF instance loaded` | INFO | One instance's programs and maps are verified; fields `vrf`, `pin_dir`, `load_ms`. |
| `rebuilt the containment walk from the pinned rule buffers` | INFO | The pinned buffers were read back and the containment tables rebuilt; fields `vrf`, `rules`. |
| `rehydrated the published rule set into the store` | INFO | The store now lists the set the pins serve; fields `vrf`, `rules`. |
| `reconciled the pinned rule set:` | WARN | Restart report: the tail says ids follow published slot order and how many rules kept route-distinguisher coverage; fields `rules`, `with_rds`, `redirects`. |
| `xdp program attached` | INFO | An XDP program attached; fields `program`, `iface`, `mode`. |
| `tc program attached at egress (ingress is XDP's)` | INFO | A TC program attached at egress; fields `program`, `iface`. |
| `detached a stale egress filter left by a prior agent; it is replaced below` | WARN | A netlink TC filter from a crashed predecessor was found on a kernel without TCX and removed. |
| `a failed attach left this egress filter behind; it is detached` | WARN | Rollback cleanup after a failed attach; field `iface`. |
| `cannot detach the egress filter of the failed attach; clear it before starting the agent again` | ERROR | The rollback failed, so an operator must clear the filter by hand. |
| `cannot start the eBPF log flusher` | WARN | The verifier-log reader did not start; loading continues. |
| `control server listening` | INFO | The control socket is serving; field `socket`. |
| `cannot remove the control socket` | WARN | The stale socket file could not be removed at startup or shutdown. |
| `accepting a control connection failed; retrying` | WARN | Transient accept failure with backoff; field `backoff_ms`. |
| `a control request handler panicked; the connection keeps serving` | ERROR | A handler bug is contained: the reply is `internal_error` and the server keeps running. |
| `a control request handler was cancelled` | WARN | The handler task was cancelled mid-request; the reply is `internal_error`. |
| `add_rule committed` | INFO | A committed add published; fields `vrf`, `rule_id`, `published`. |
| `add_rule staged but not published: its redirect has no table entry` | WARN | The add was only staged because its redirect resolves to nothing; the reply is `rule_redirect_unresolved`. |
| `commit` | INFO | A commit finished; fields `vrf`, `published`, `skipped`. |
| `commit: writing the retired rule buffer` | INFO | The commit writes the inactive generation first; fields `buffer`, `rules`. |
| `commit: published the staged rule set` | INFO | ACTIVE flipped; fields `rules`, `buffer`, `redirects`, `migrated`, `resets`. |
| `skipping a staged rule: its redirect has no explicit ifindex and no route-target table entry` | WARN | The commit could not publish one staged rule; it stays staged and is named in the reply's skipped list. |
| `keeping the previous redirect table; fix the file for the next commit` | WARN | The redirect table failed to parse at commit time. |
| `the redirect table read did not complete; keeping the previous table` | WARN | The redirect table read task failed, with the same outcome. |
| `keeping the previous VRF table; fix the file for the next VPN rule` | WARN | The VRF table failed to parse when a VPN rule needed it. |
| `the VRF table read did not complete; keeping the previous table` | WARN | The VRF table read task failed, with the same outcome. |
| `the containment always suffix alone exceeds the candidate cap: every packet of this family takes the full tier walk until the set shrinks` | WARN | Commit-time plan warning; fields `family`, `candidates`, `cap`. |
| `the containment nesting is deeper than the depth cap: packets inside the deepest prefix chain take the full tier walk until the nesting flattens` | WARN | Commit-time plan warning; fields `family`, `chain`, `cap`. |
| `the containment candidate set can exceed the candidate cap: packets inside the deepest prefix chain take the full tier walk until the set shrinks` | WARN | Commit-time plan warning; fields `family`, `candidates`, `cap`. |
| `a rule enforces more route distinguishers than the pinned table holds; a restart keeps only the first ones` | WARN | The pinned RD table is full for one rule; fields `bound`, `kept`. |
| `cannot rebuild the retired generation's containment tables; the next commit overwrites them` | WARN | Restart reconcile hit a partial failure; field `buffer`. |
| `cannot read the retired rule buffer; the next commit overwrites it` | WARN | Same failure family at restart; field `buffer`. |
| `cannot reset the fresh rule slots; their previous counters and token buckets stay in place` | WARN | Resetting the fresh slots' counters failed at commit; field `slots`. |
| `parked a pin set written by an incompatible build: the parked enforcement set is gone by design, this start is a fresh boot with an empty rule set and the BGP adapter republishes at its next poll` | WARN | The map layout changed across an upgrade, so the old pin set was moved aside; fields `parked`, `reason`. |
| `the hook watchdog is disabled (--hook-watch-secs 0)` | INFO | The watchdog is off by configuration. |
| `the hooks on this interface detached; exiting so the supervisor re-runs the attach` | ERROR | The watchdog proved the interface reindexed or gone; the agent exits so `Restart=always` re-attaches; fields `vrf`, `iface`, `attached_ifindex`, `current_ifindex`. |
| `cannot publish the detached hook verdict` | ERROR | Writing the hook state file on the detach path failed. |
| `cannot re-encode the rule NLRI` | WARN | A dump row lost its NLRI hex for display; the rest of the row still prints. |
| `cannot rebuild the rule flowspec` | WARN | A dump row lost its structured components for display. |
| `nlri_hex family` | WARN | An add named an explicit family whose bytes also decode under the other family; the `note` field spells out the reinterpretation. |
| `nlri_hex is invalid under the declared family but decodes as the other one` | WARN | The bytes do not decode under the declared family at all; the add is refused with the same explanation. |
| `dropping fragment mask bits this family's operand cannot express` | WARN | A fragment component's mask had bits the family's operand cannot carry; fields `mask`, `accepted`, `family`. |
| `shutdown signal received` | INFO | SIGTERM or SIGINT arrived; the agent exits cleanly. |
| `flowspec-agent running` | INFO | Startup finished; fields `ifaces`, `vrfs`, `startup_ms`, `socket`. |

## Metrics

The exporter polls the agent's stats once per configured instance and serves the last snapshot, so a slow or dead agent never blocks a scrape ([`crates/flowspec-metrics/src/main.rs`](../crates/flowspec-metrics/src/main.rs)).
The scrape endpoint is `GET /metrics` on the `--listen` address (HEAD works too; anything else answers 404), and the packaged unit binds `127.0.0.1:9105`, so a remote scraper needs the drop-in shown under Configuration Knobs ([`crates/flowspec-metrics/src/lib.rs`](../crates/flowspec-metrics/src/lib.rs)).
A minimal Prometheus scrape job for the default target follows.

```yaml
scrape_configs:
  - job_name: flowspec
    static_configs:
      - targets: ["127.0.0.1:9105"]
```

| Metric | Labels | Type | Meaning |
|---|---|---|---|
| `flowspec_agent_up` | none | gauge | 1 when the last poll of every instance the agent serves and the inventory lists succeeded. |
| `flowspec_agent_uptime_seconds` | none | gauge | Seconds every configured instance has been continuously reachable from the exporter; the clock starts at the first poll that reached all of them and resets after any failed poll. |
| `flowspec_vrf_up` | `vrf` | gauge | Per-instance poll verdict; an instance the agent answers `unknown_vrf` for gets no series at all. |
| `flowspec_rule_matched_packets` | `vrf`, `rule_id` | counter | Packets that matched the rule (RFC 8955 section 9 counting); `rule_id="global"` is the instance's own aggregate row. |
| `flowspec_rule_passed_packets` | `vrf`, `rule_id` | counter | Packets that were passed by the rule. |
| `flowspec_rule_sampled_packets` | `vrf`, `rule_id` | counter | Packets selected by a traffic-action Sample bit. |
| `flowspec_rule_dropped_packets` | `vrf`, `rule_id` | counter | Packets dropped by the rule. |
| `flowspec_rule_marked_packets` | `vrf`, `rule_id` | counter | Packets whose DSCP was rewritten by the rule. |
| `flowspec_contain_capped_packets` | `vrf` | counter | Packets the containment walk covered within the candidate cap. |
| `flowspec_contain_fallback_packets` | `vrf` | counter | Packets whose candidate set overflowed the cap and were walked by the shipped tier chain. |
| `flowspec_contain_candidate_total` | `vrf` | counter | Sum of the candidate counts the capped containment walks evaluated. |
| `flowspec_hooks_attached` | `vrf`, `iface` | gauge | Whether the agent's XDP and TC hooks on this interface are attached; 0 once the hook watchdog proved the interface reindexed or gone. |
| `flowspec_unsatisfied_rules` | none | gauge | FlowSpec routes the adapter reconciles but has not installed in the data plane. |
| `flowspec_unsatisfied` | `reason` | gauge | The same count split by the reason the adapter recorded. |

Four properties of the served series are worth knowing ([`crates/flowspec-metrics/src/lib.rs`](../crates/flowspec-metrics/src/lib.rs)).

- Every rule series carries the `vrf` label because rule ids are instance-local, so an aggregation has to keep both labels (`sum by (vrf, rule_id)`), and the `rule_id="global"` row is that instance's own aggregate rather than one number for the plane.
- While an instance is down, its last successful per-rule counters stay served next to `flowspec_vrf_up{vrf="..."} 0`, so a scrape series does not churn on an outage.
- A family with no sample is not served at all, so `flowspec_unsatisfied*` and `flowspec_hooks_attached` appear only when the exporter has rows for them, and a scrape of an agent that answered nothing stays small.
- `flowspec_agent_up` is a conjunction and cannot name the broken instance; alert on `flowspec_vrf_up` for that, and on `flowspec_hooks_attached` for an interface whose hooks detached while the agent itself is still up.

## Capacity and limits

The README carries the headline facts; the receipts behind them live here.

- The rule table holds 16,384 slots (`MAX_RULES` in `../crates/flowspec-common/src/fib.rs`); a rule carries at most 4 flattened match slots and 4 actions and fails at install time past that.
- Each commit partitions the published rules by first-component destination prefix into a longest-prefix trie with a 64-candidate cap and a depth cap of 8 containing prefixes; a packet past either cap (or in a family whose always suffix alone exceeds the cap) tail-calls the full 16-tier interpreter walk, and the tail-call budget allows up to 32 tiers.
- The fallback tier's measured floor: 500,000 packets walked and sampled at ~2,495 pps over the send's 200,392 ms window, the offer fully absorbed with zero drops (`.omo/evidence/080-p5-s34-floor.log`).
- The containment fast path absorbs a 100,000-pps offer at candidate counts 1, 16 and 64 (`.omo/evidence/080-p5-s66-window.log`).
- Redirect ids cap at 16,384 with the REDIR map; rule ids are u32 and never reused, and a rule that shifts slots keeps its counters and token bucket.
- DSCP marking defers to the end of the packet's walk, so when several marking rules match one packet the last mark in evaluation order wins and a dropped packet applies no mark (RFC 8955 section 7.3 leaves interfering marks to the implementation).
- RFC 8955 section 6 validation (originator and more-specific checks) is the BGP speaker's job; enable flowspec validation in gobgpd.
