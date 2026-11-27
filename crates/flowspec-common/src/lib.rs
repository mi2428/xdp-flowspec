//! Shared `no_std` types for the FlowSpec data plane.
//!
//! The crate is the single source of truth for what flowspec-agent, flowspec-ebpf,
//! flowspecctl and flowspec-gobgp must agree on:
//!
//! - [`wire`]: operator/component constants and types, per-pair evaluation
//!   (RFC 8955 §4.2.1) and the RFC 8955 §5.1 precedence ordering;
//! - [`nlri`]: the RFC 8955 §4 / RFC 8956 §3 NLRI codec, the RD-framed VPN
//!   form of RFC 8955 §8, and the RFC 8955 §7 extended-community action codec;
//! - [`fib`]: the `#[repr(C)]` FS-FIB contract shared with the eBPF program
//!   (map names, rule entries, capacity constants);
//! - [`eval`]: the packet match evaluator used by both planes;
//! - [`rate`]: the token-bucket rate policy — the fractional refill arithmetic,
//!   the burst floors and the supported rate ceiling — used by both planes;
//! - [`proto`] (behind the default `std` feature): the newline-delimited JSON
//!   control protocol exchanged with the agent;
//! - [`vrf`] (behind the default `std` feature): the operator's VRF inventory —
//!   the iface-to-VRF assignment and the RD-to-VRF mapping.
//!
//! Everything except `proto` and `vrf` is `no_std`: the codec and evaluator
//! paths use fixed-size arrays and never allocate. Disabling the default `std`
//! feature drops the serde-based control protocol, the VRF inventory and the
//! `std::error::Error` impls; that is how the eBPF crate consumes this crate.
#![warn(missing_docs)]
#![cfg_attr(not(feature = "std"), no_std)]

pub mod eval;
pub mod fib;
pub mod nlri;
#[cfg(feature = "std")]
pub mod proto;
pub mod rate;
#[cfg(feature = "std")]
pub mod vrf;
pub mod wire;
