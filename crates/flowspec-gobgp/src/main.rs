//! flowspec-gobgpd: polls gobgpd's FlowSpec table over gRPC and keeps the
//! flowspec-agent rule set in sync with it.
//!
//! By default the adapter polls `TableType::Global` — the FlowSpec routes
//! gobgpd holds — because gobgpd v4 cannot list an AdjIn table without a
//! neighbor name. `--neighbor <NAME>` switches the poll to that neighbor's
//! ADJ-RIB-In (`ListPathRequest.name`) for operators who need per-neighbor
//! semantics.
//!
//! Polling `ListPath` (instead of the `WatchEvent` stream) makes the loop
//! restart-safe: every poll is a full snapshot, so a lost gobgpd connection
//! cannot leave stale rules behind, a SAFI-133 rule is compared against the
//! agent's dump every poll, and the first SAFI-134 poll withdraws every VPN
//! rule the snapshot does not advertise (see the module docs of
//! [`flowspec_gobgp::sync`]).
//!
//! # The SAFI 134 (VPN Flow Spec) boundary
//!
//! `--family vpn-v4|vpn-v6` polls the RD-scoped FlowSpec table: gobgpd v4.11.0
//! serves it (`proto/api/common.proto` names `Family.Safi.SAFI_FLOW_SPEC_VPN =
//! 134`, `proto/api/nlri.proto` defines the `VPNFlowSpecNLRI` message carried
//! in `NLRI.vpn_flow_spec`, and the daemon accepts
//! `l3vpn-ipv4-flowspec`/`l3vpn-ipv6-flowspec` as afi-safi names), so listing
//! and injection use the same calls as SAFI 133
//! ([`convert::vpn_rule_from_path`], `flowspec-gobgp-inject --family
//! vpn-v4|vpn-v6`).
//!
//! A VPN rule is enforced in the instance its route distinguisher maps to: the
//! agent resolves the RD through its `--vrf-table` and refuses an unmapped one
//! with `vpn_rd_unmapped`, and the adapter records the `(vrf, rule_id)` pair
//! every add answers with, so install, replace, withdraw and remap all name the
//! instance that enforces the rule instead of `default`.
//! The SAFI-133 families keep the flat table: a SAFI 133 rule is never widened
//! into a named VRF, and a VPN path handed to the SAFI-133 converter is
//! reported as unenforced with [`convert::ConvertError::VpnScoped`] instead of
//! being installed actionless.
//!
//! What remains is a deployment shape rather than a refusal: one adapter per
//! (agent, family, SAFI-134 table), because the startup sweep cannot tell two
//! adapters' VPN rules apart, and a `flowspecctl` VPN rule is only withdrawn by
//! the RD that names it.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use flowspec_common::wire::Family;

use flowspec_gobgp::agent_client::AgentClient;
use flowspec_gobgp::api;
use flowspec_gobgp::convert;
use flowspec_gobgp::sync::Reconciler;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum FamilyArg {
    V4,
    V6,
    /// L3VPN Flow Specs: AFI 1, SAFI 134 (RFC 8955 §8, RD-framed NLRI).
    VpnV4,
    /// L3VPN IPv6 Flow Specs: AFI 2, SAFI 134.
    VpnV6,
}

impl FamilyArg {
    fn family(self) -> Family {
        match self {
            Self::V4 | Self::VpnV4 => Family::Ipv4,
            Self::V6 | Self::VpnV6 => Family::Ipv6,
        }
    }

    fn safi(self) -> convert::Safi {
        match self {
            Self::V4 | Self::V6 => convert::Safi::FlowSpec,
            Self::VpnV4 | Self::VpnV6 => convert::Safi::FlowSpecVpn,
        }
    }
}

/// Install gobgpd FlowSpec routes into the flowspec-agent, from gobgpd's global
/// table by default or from one neighbor's ADJ-RIB-In with --neighbor.
#[derive(Debug, Parser)]
#[command(name = "flowspec-gobgpd", version)]
struct Args {
    /// gobgpd gRPC endpoint as host:port
    #[arg(long, default_value = "127.0.0.1:50051")]
    gobgp: String,
    /// flowspec-agent control socket
    #[arg(long)]
    agent: PathBuf,
    /// FlowSpec family to watch: v4/v6 poll the global table (SAFI 133) and
    /// vpn-v4/vpn-v6 the RD-scoped one (SAFI 134).
    #[arg(long, value_enum)]
    family: FamilyArg,
    /// List this neighbor's ADJ-RIB-In instead of gobgpd's global table.
    /// gobgpd v4 cannot list AdjIn without a neighbor name.
    #[arg(long, value_name = "NAME")]
    neighbor: Option<String>,
    /// Seconds between ListPath polls
    #[arg(long, default_value_t = 5)]
    poll_secs: u64,
    /// Egress interface (ifindex) redirect actions resolve to. Required for
    /// rules that carry a redirect action; rules with a redirect and no
    /// configured ifindex are skipped.
    #[arg(long)]
    redirect_ifindex: Option<u32>,
    /// Where the unenforced-rule set is published for flowspec-metrics
    /// (`flowspec_unsatisfied_rules`). The exporter reads the same default
    /// path, so the two agree without a flag on either.
    #[arg(
        long,
        value_name = "PATH",
        default_value = "/run/flowspec/unsatisfied.json"
    )]
    unsatisfied_state: std::path::PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    run(args).await
}

async fn run(args: Args) -> Result<()> {
    let family = args.family.family();
    let safi = args.family.safi();
    let agent = AgentClient::new(args.agent.clone());
    let mut reconciler = Reconciler::new(args.redirect_ifindex);
    let mut ticker = tokio::time::interval(Duration::from_secs(args.poll_secs.max(1)));
    let table = args
        .neighbor
        .as_deref()
        .map_or("global", |_| "neighbor-adj-rib-in");
    tracing::info!(
        gobgp = %args.gobgp,
        agent = %args.agent.display(),
        family = convert::family_name(family),
        safi = ?safi,
        table,
        neighbor = args.neighbor.as_deref().unwrap_or(""),
        poll_secs = args.poll_secs,
        "flowspec-gobgpd running"
    );
    loop {
        ticker.tick().await;
        match list_flowspec_paths(&args.gobgp, family, safi, args.neighbor.as_deref()).await {
            Ok(paths) => {
                tracing::debug!(paths = paths.len(), "polled the FlowSpec table");
                reconciler.apply_safi(&agent, &paths, family, safi).await;
                if let Err(err) = publish_unsatisfied(&args.unsatisfied_state, &reconciler) {
                    tracing::warn!(
                        path = %args.unsatisfied_state.display(),
                        %err,
                        "cannot publish the unenforced-rule state; flowspec-metrics keeps the previous set"
                    );
                }
            }
            Err(err) => tracing::warn!(
                %err,
                "listing gobgpd FlowSpec paths failed; keeping the installed rules"
            ),
        }
    }
}

/// Publish the reconciler's unenforced set as the JSON array
/// flowspec-metrics reads: `[{"nlri": ..., "reason": ...}]`.
///
/// Written through a temporary file and renamed, so a scrape can never read a
/// half-written array; an empty set is written as `[]` so "nothing is
/// unenforced" and "the adapter is not running" stay distinguishable.
fn publish_unsatisfied(path: &std::path::Path, reconciler: &Reconciler) -> Result<()> {
    let entries: Vec<_> = reconciler
        .unsatisfied_summary()
        .into_iter()
        .map(|(nlri, reason)| serde_json::json!({"nlri": nlri, "reason": reason}))
        .collect();
    let body = serde_json::to_vec(&entries)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, body).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("renaming {}", tmp.display()))?;
    Ok(())
}

async fn list_flowspec_paths(
    endpoint: &str,
    family: Family,
    safi: convert::Safi,
    neighbor: Option<&str>,
) -> Result<Vec<api::Path>> {
    let url = format!("http://{endpoint}");
    let mut client = api::go_bgp_service_client::GoBgpServiceClient::connect(url.clone())
        .await
        .with_context(|| format!("connecting to gobgpd at {url}"))?;
    let request = list_path_request(family, safi, neighbor);
    let source = match neighbor {
        Some(name) => format!("the FlowSpec ADJ-RIB-In of neighbor {name}"),
        None => "the global FlowSpec table".to_owned(),
    };
    let mut responses = client
        .list_path(request)
        .await
        .with_context(|| format!("requesting {source} from gobgpd"))?
        .into_inner();
    let mut paths = Vec::new();
    while let Some(response) = responses
        .message()
        .await
        .context("reading the ListPath response stream")?
    {
        if let Some(destination) = response.destination {
            paths.extend(destination.paths);
        }
    }
    Ok(paths)
}

fn list_path_request(
    family: Family,
    safi: convert::Safi,
    neighbor: Option<&str>,
) -> api::ListPathRequest {
    let (table_type, name) = match neighbor {
        Some(name) => (api::TableType::AdjIn, name.to_owned()),
        None => (api::TableType::Global, String::new()),
    };
    let family = match safi {
        convert::Safi::FlowSpec => convert::api_family(family),
        convert::Safi::FlowSpecVpn => convert::api_vpn_family(family),
    };
    api::ListPathRequest {
        table_type: i32::from(table_type),
        family: Some(family),
        name,
        ..api::ListPathRequest::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_poll_reads_the_global_table_by_default() {
        let request = list_path_request(Family::Ipv4, convert::Safi::FlowSpec, None);
        assert_eq!(request.table_type, i32::from(api::TableType::Global));
        assert!(
            request.name.is_empty(),
            "no neighbor name for the global table"
        );
        assert_eq!(request.family, Some(convert::api_family(Family::Ipv4)));
    }

    #[test]
    fn a_neighbor_switches_the_poll_to_its_adj_rib_in() {
        let request = list_path_request(Family::Ipv6, convert::Safi::FlowSpec, Some("edge-1"));
        assert_eq!(request.table_type, i32::from(api::TableType::AdjIn));
        assert_eq!(request.name, "edge-1");
        assert_eq!(request.family, Some(convert::api_family(Family::Ipv6)));
    }

    #[test]
    fn the_vpn_families_poll_the_rd_scoped_table() {
        for (arg, family, afi) in [
            (FamilyArg::VpnV4, Family::Ipv4, 1),
            (FamilyArg::VpnV6, Family::Ipv6, 2),
        ] {
            assert_eq!(arg.family(), family);
            assert_eq!(arg.safi(), convert::Safi::FlowSpecVpn);
            let request = list_path_request(family, arg.safi(), None);
            assert_eq!(request.family, Some(api::Family { afi, safi: 134 }));
        }
        for (arg, family, afi) in [
            (FamilyArg::V4, Family::Ipv4, 1),
            (FamilyArg::V6, Family::Ipv6, 2),
        ] {
            assert_eq!(arg.family(), family);
            assert_eq!(arg.safi(), convert::Safi::FlowSpec);
            let request = list_path_request(family, arg.safi(), None);
            assert_eq!(request.family, Some(api::Family { afi, safi: 133 }));
        }
    }
}
