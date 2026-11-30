# Operations

The operator surface lives in three places, each authoritative for its own facts: the unit files under [`systemd/`](../systemd) and their `/etc/conf.d` fragments own the deployment knobs and their defaults, `flowspecctl --help` (and every subcommand's `--help`) owns the command reference, and `GET /metrics` on the exporter owns the live metric catalogue.
This page carries only what those sources cannot say: which unit reads which fragment, how to verify a deployment end to end, and where the measured capacity receipts live.

## The units and their fragments

| Unit | Reads | Writes |
|---|---|---|
| `flowspec-agent.service` | `/etc/conf.d/flowspec-agent` (`FLOWSPEC_IFACE`, `FLOWSPEC_OPTS`, `FLOWSPEC_VRF_TABLE`) | the control socket and the ownership files under `/run/flowspec`, the pinned maps under `/sys/fs/bpf/flowspec/` |
| `flowspec-gobgpd-adapter.service` | `/etc/conf.d/flowspec-gobgpd` (`FLOWSPEC_GOBGP`, `FLOWSPEC_FAMILY`, `FLOWSPEC_POLL_SECS`) | its reconciliation state under `/run/flowspec` |
| `flowspec-metrics.service` | the flags on its `ExecStart` (no fragment) | nothing on disk; it serves TCP |

Each fragment's variables map onto the daemon's flags in the unit's `ExecStart`, so the unit file is the single place where the indirection is spelled out.

## Verify a deployment

Three checks, in order.

```sh
journalctl -u flowspec-agent -g 'FLOWSPEC_ELF_MD5|flowspec-agent running'
```

The digest must match the release you installed.

```sh
flowspecctl add-nlri --nlri 060120c0a86402 --action '[{"kind":"discard"}]' --commit && flowspecctl stats
```

The counters must advance; `flowspecctl del 1` then removes the test rule.

```sh
journalctl -u flowspec-gobgpd-adapter -g 'flowspec rule installed|a FlowSpec rule is NOT enforced'
```

The adapter must reconcile what BGP advertises; `a FlowSpec rule is NOT enforced` marks the gap the reconciliation has not closed yet.

## Capacity receipts

The code and the README carry the semantics; the measured receipts live here.

- The fallback tier's floor: 500,000 packets through all 16,384 slots at ~2,495 pps over the send's 200,392 ms window, the offer fully absorbed with zero drops (`.omo/evidence/080-p5-s34-floor.log`).
- The containment fast path at candidate counts 1, 16 and 64: a 100,000-pps offer fully absorbed (`.omo/evidence/080-p5-s66-window.log`).
- The verifier budgets and the release ELF digest: `.omo/evidence/091-probe-receipt.md`.
