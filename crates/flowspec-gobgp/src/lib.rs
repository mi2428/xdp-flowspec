//! GoBGP gRPC integration for the FlowSpec data plane: the crate polls
//! gobgpd's FlowSpec table (SAFI 133 and the RD-scoped SAFI 134 VPN table)
//! and reconciles it into the flowspec-agent rule set for the
//! `flowspec-gobgpd` adapter binary.
//!
//! Invariant: reconciliation keys on canonical NLRI hex against the agent's
//! dump, and a SAFI-134 rule stays in the instance its route distinguisher maps to.

pub mod agent_client;
pub mod convert;
pub mod sync;

// Generated from the GoBGP v4.11.0 gRPC API (proto/api/*.proto, package `api`).
// Generated code is not ours to keep lint-clean, so lints are allowed only here.
pub mod api {
    #![allow(warnings, clippy::all, clippy::pedantic)]
    tonic::include_proto!("api");
}
