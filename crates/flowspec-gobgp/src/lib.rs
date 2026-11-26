pub mod agent_client;
pub mod convert;
pub mod sync;

// Generated from the GoBGP v4.11.0 gRPC API (proto/api/*.proto, package `api`).
// Generated code is not ours to keep lint-clean, so lints are allowed only here.
pub mod api {
    #![allow(warnings, clippy::all, clippy::pedantic)]
    tonic::include_proto!("api");
}
