# Security Policy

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

## Scope

- In: the eBPF programs' verifier safety, the control socket's auth boundary (a root-local Unix socket, `0o660`, no per-message authentication), the ownership-file semantics, and the NLRI parser's untrusted-input handling.
- Out of scope and fail-open: packets the parser does not model pass unfiltered (see the caution in [`README.md`](README.md)), and the QA guest topology is not a deployment topology.

## Disclosure Expectation

We handle reports privately, acknowledge receipt, and prepare a fix.
Please keep the report confidential until the fixed release is out, and tell us whether you want to be credited in the advisory.
