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

## Capacity and limits

The README carries the headline facts; the receipts behind them live here.

- The rule table holds 16,384 slots (`MAX_RULES` in `../crates/flowspec-common/src/fib.rs`); a rule carries at most 4 flattened match slots and 4 actions and fails at install time past that.
- Each commit partitions the published rules by first-component destination prefix into a longest-prefix trie with a 64-candidate cap and a depth cap of 8 containing prefixes; a packet past either cap (or in a family whose always suffix alone exceeds the cap) tail-calls the full 16-tier interpreter walk, and the tail-call budget allows up to 32 tiers.
- The fallback tier's measured floor: 500,000 packets walked and sampled at ~2,495 pps over the send's 200,392 ms window, the offer fully absorbed with zero drops (`.omo/evidence/080-p5-s34-floor.log`).
- The containment fast path absorbs a 100,000-pps offer at candidate counts 1, 16 and 64 (`.omo/evidence/080-p5-s66-window.log`).
- Redirect ids cap at 16,384 with the REDIR map; rule ids are u32 and never reused, and a rule that shifts slots keeps its counters and token bucket.
- DSCP marking defers to the end of the packet's walk, so when several marking rules match one packet the last mark in evaluation order wins and a dropped packet applies no mark (RFC 8955 section 7.3 leaves interfering marks to the implementation).
- RFC 8955 section 6 validation (originator and more-specific checks) is the BGP speaker's job; enable flowspec validation in gobgpd.
