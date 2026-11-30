# Security Policy

## What This Software Is

xdp-flowspec is a BGP FlowSpec data plane for Linux built to RFC 8955 and RFC 8956: an agent installs FlowSpec routes learned from a BGP daemon into a rule table held in BPF maps, and XDP and TC eBPF programs classify packets against that table in the kernel.

## Supported Versions

Security fixes land in the latest 0.9.x release.

| Version | Supported |
|---|---|
| 0.9.x | yes |
| older lines | no |

## Reporting a Vulnerability

Report a vulnerability through GitHub's private vulnerability reporting for mi2428/xdp-flowspec at https://github.com/mi2428/xdp-flowspec/security/advisories/new.
Do not open a public issue for a security report.
Please include the affected version, the kernel you run, and a reproducer when you have one.

## In Scope

- The eBPF programs' verifier safety: the kernel verifier checks the shipped `flowspec_xdp` and `flowspec_tc` programs at load, both fit the kernel's 1M-instruction verifier budget (measured on kernel 7.2.11 and re-measured on every data-plane change, see Capacity and Boundaries in [`README.md`](README.md)).
- The control socket's auth boundary: the agent serves newline-delimited JSON on a Unix domain socket (default `/run/flowspec/agent.sock`), the socket file's mode is set to `0o660` after bind, the agent runs as root by default (or as a user with CAP_BPF and CAP_NET_ADMIN), and requests are bounded (one line up to 1 MiB, at most 64 concurrent connections, idle and partial read timeouts, one handler panic contained per request) ([`crates/flowspec-agent/src/server.rs`](crates/flowspec-agent/src/server.rs)).
- The ownership-file semantics: the gobgpd adapter withdraws only rules it can attribute to itself, a SAFI-134 rule by its SAFI-and-family marker and anything else only when the per-family ownership state file (`/run/flowspec/installed-<family>.json`) records the rule's (instance, family, NLRI) identity, a rule without proof is never swept, and a lost or unreadable file degrades to "nothing is provably ours", which can only stop a withdrawal, never cause one ([`crates/flowspec-gobgp/src/sync.rs`](crates/flowspec-gobgp/src/sync.rs)).
- The NLRI parser's untrusted-input handling: BGP-learned NLRI is decoded with bounds-checked reads that return typed errors for every malformed shape, truncation, unknown types, type-order violations, duplicate types and empty values are rejected, non-finite rates are rejected, and non-canonical wire forms are canonicalized to one identity ([`crates/flowspec-common/src/nlri.rs`](crates/flowspec-common/src/nlri.rs)).

## Known Boundaries

- The control socket assumes a trusted root-local operator: it carries no per-message authentication, so whoever can open the socket can read the rule set and stage and publish rules, and the socket's filesystem permission (owner and group only, `0o660`) is the whole boundary.
- The QA guest topology is not a deployment topology: the QA VM runs the agent as root over veth pairs in test namespaces to exercise the data plane, and a real deployment needs its own interface plan, socket path, and hardening.
- Packets the parser does not model (three or more VLAN tags, MPLS multicast and multi-label stacks, PPPoE discovery, non-IP MPLS and PPP payloads) pass unfiltered rather than being dropped (see the caution in [`README.md`](README.md)).

## Disclosure Expectation

We handle reports privately, acknowledge receipt, and prepare a fix.
Please keep the report confidential until the fixed release is out, and tell us whether you want to be credited in the advisory.
