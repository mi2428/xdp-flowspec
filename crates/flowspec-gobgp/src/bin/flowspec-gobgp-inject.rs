//! flowspec-gobgp-inject: push a FlowSpec route into a running gobgpd over its
//! gRPC AddPath API and, optionally, install the route in the flowspec-agent.
//!
//! gobgpd v4 cannot list an AdjIn table without a neighbor name, so the QA
//! harness reads the route back from gobgpd's global FlowSpec table and
//! reconciles that snapshot into the agent instead of polling AdjIn.

#[path = "flowspec-gobgp-inject/support.rs"]
mod support;

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use flowspec_common::nlri::{parse_nlri_frame, parse_vpn_nlri_frame};
use flowspec_common::proto::ActionJson;
use flowspec_common::wire::Family;
use flowspec_gobgp::agent_client::AgentClient;
use flowspec_gobgp::api;
use flowspec_gobgp::convert;
use tonic::transport::Channel;

use support::{attributes, communities_from_actions, decode_hex, to_hex};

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
    /// The address family of the NLRI's components.
    fn family(self) -> Family {
        match self {
            Self::V4 | Self::VpnV4 => Family::Ipv4,
            Self::V6 | Self::VpnV6 => Family::Ipv6,
        }
    }

    /// SAFI 134 frames the components behind a route distinguisher.
    fn is_vpn(self) -> bool {
        matches!(self, Self::VpnV4 | Self::VpnV6)
    }

    /// The gRPC family of the table this NLRI lives in.
    fn api_family(self) -> api::Family {
        if self.is_vpn() {
            convert::api_vpn_family(self.family())
        } else {
            convert::api_family(self.family())
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "flowspec-gobgp-inject",
    version,
    about = "Inject FlowSpec routes into gobgpd and the flowspec-agent"
)]
struct Args {
    /// gobgpd gRPC endpoint as host:port.
    #[arg(long, global = true, default_value = "127.0.0.1:50051")]
    gobgp: String,
    /// FlowSpec address family.
    #[arg(long, global = true, value_enum, default_value_t = FamilyArg::V4)]
    family: FamilyArg,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Add one FlowSpec route to gobgpd's global table.
    Add {
        /// Framed NLRI hex (outer length included), e.g. 060120c0a86402.
        #[arg(long, value_name = "HEX")]
        nlri: String,
        /// JSON array of flowspec actions (same shape as flowspecctl --action).
        #[arg(long, default_value = "[]", value_name = "JSON")]
        action: String,
        /// Install the route read back from gobgpd into this agent socket.
        #[arg(long, value_name = "PATH")]
        agent: Option<PathBuf>,
    },
    /// Print the global FlowSpec table as NLRI hex and actions JSON.
    List,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let family = args.family;
    match &args.command {
        Command::Add {
            nlri,
            action,
            agent,
        } => add(&args.gobgp, family, nlri, action, agent.as_deref()).await,
        Command::List => list(&args.gobgp, family).await,
    }
}

async fn add(
    gobgp: &str,
    family: FamilyArg,
    nlri: &str,
    action: &str,
    agent: Option<&Path>,
) -> Result<()> {
    let frame = decode_hex(nlri)?;
    let consumed = if family.is_vpn() {
        let (_, consumed) = parse_vpn_nlri_frame(&frame, family.family())
            .context("the NLRI hex is not a framed VPN FlowSpec NLRI (RFC 8955 §8)")?;
        if agent.is_some() {
            bail!(
                "this lab tool does not install VPN Flow Specs; run flowspec-gobgpd with --family vpn-v4 or --family vpn-v6 so the agent resolves the route distinguisher to a VRF"
            );
        }
        consumed
    } else {
        parse_nlri_frame(&frame, family.family())
            .context("the NLRI hex is not a framed FlowSpec NLRI")?
            .1
    };
    if consumed != frame.len() {
        bail!(
            "{} octets follow the framed NLRI; the hex must hold exactly one rule",
            frame.len() - consumed
        );
    }
    let actions: Vec<ActionJson> =
        serde_json::from_str(action).context("--action must be a JSON array of actions")?;
    let communities = communities_from_actions(&actions)?;
    let path = api::Path {
        family: Some(family.api_family()),
        nlri_binary: frame.clone(),
        pattrs: attributes(family.family(), communities),
        ..api::Path::default()
    };
    let mut client = connect(gobgp).await?;
    client
        .add_path(api::AddPathRequest {
            table_type: i32::from(api::TableType::Global),
            vrf_id: String::new(),
            path: Some(path),
        })
        .await
        .with_context(|| format!("adding the route to gobgpd at {gobgp}"))?;
    let installed = read_back(gobgp, family, &to_hex(&frame)).await?;
    match agent {
        Some(socket) => {
            let installed = installed
                .context("a SAFI-133 rule reads back as the converted rule the agent installs")?;
            let rule_id = AgentClient::new(socket)
                .add_rule(installed.rule.clone())
                .await?;
            println!(
                "INJECTED nlri_hex={} rule_id={rule_id} agent={} gobgp={gobgp}",
                installed.nlri_hex,
                socket.display()
            );
        }
        None => println!(
            "INJECTED nlri_hex={} family={family:?} gobgp={gobgp}",
            to_hex(&frame)
        ),
    }
    Ok(())
}

async fn list(gobgp: &str, family: FamilyArg) -> Result<()> {
    let paths = list_paths(gobgp, family).await?;
    let mut shown = 0usize;
    for path in &paths {
        if family.is_vpn() {
            match convert::vpn_rule_from_path(path, family.family()) {
                Ok(vpn) => {
                    let actions =
                        serde_json::to_string(&vpn.actions).context("rendering the actions")?;
                    println!("rd={} {} {actions}", vpn.rd, vpn.nlri_hex);
                    shown += 1;
                }
                Err(err) => eprintln!("skipping a non-VPN-FlowSpec path: {err}"),
            }
            continue;
        }
        match convert::rule_from_path(path, family.family()) {
            Ok(converted) => {
                let actions = serde_json::to_string(&converted.rule.actions)
                    .context("rendering the actions")?;
                println!("{} {actions}", converted.nlri_hex);
                shown += 1;
            }
            Err(err) => eprintln!("skipping a non-FlowSpec path: {err}"),
        }
    }
    eprintln!("{shown} FlowSpec path(s) in the gobgpd global table");
    Ok(())
}

/// Find `wanted` in the polled table.
/// A SAFI-133 path comes back as the converted rule the agent installs; a
/// SAFI-134 path only proves gobgpd holds it, because the data plane has no
/// VRF-scoped table to install it in.
async fn read_back(
    gobgp: &str,
    family: FamilyArg,
    wanted: &str,
) -> Result<Option<convert::ConvertedRule>> {
    for path in list_paths(gobgp, family).await? {
        if family.is_vpn() {
            match convert::vpn_rule_from_path(&path, family.family()) {
                Ok(vpn) if vpn.nlri_hex == wanted => return Ok(None),
                Ok(_) => {}
                Err(err) => eprintln!("skipping a non-VPN-FlowSpec path: {err}"),
            }
            continue;
        }
        match convert::rule_from_path(&path, family.family()) {
            Ok(converted) if converted.nlri_hex == wanted => return Ok(Some(converted)),
            Ok(_) => {}
            Err(err) => eprintln!("skipping a non-FlowSpec path: {err}"),
        }
    }
    bail!("gobgpd did not hold the injected NLRI {wanted} after AddPath");
}

async fn connect(gobgp: &str) -> Result<api::go_bgp_service_client::GoBgpServiceClient<Channel>> {
    let url = format!("http://{gobgp}");
    api::go_bgp_service_client::GoBgpServiceClient::connect(url.clone())
        .await
        .with_context(|| format!("connecting to gobgpd at {url}"))
}

async fn list_paths(gobgp: &str, family: FamilyArg) -> Result<Vec<api::Path>> {
    let mut client = connect(gobgp).await?;
    let request = api::ListPathRequest {
        table_type: i32::from(api::TableType::Global),
        family: Some(family.api_family()),
        ..api::ListPathRequest::default()
    };
    let mut responses = client
        .list_path(request)
        .await
        .context("requesting the global FlowSpec table")?
        .into_inner();
    let mut paths = Vec::new();
    while let Some(response) = responses
        .message()
        .await
        .context("reading the ListPath stream")?
    {
        if let Some(destination) = response.destination {
            paths.extend(destination.paths);
        }
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_vpn_families_poll_safi_134() {
        assert_eq!(
            FamilyArg::VpnV4.api_family(),
            api::Family { afi: 1, safi: 134 }
        );
        assert_eq!(FamilyArg::VpnV4.family(), Family::Ipv4);
        assert_eq!(
            FamilyArg::VpnV6.api_family(),
            api::Family { afi: 2, safi: 134 }
        );
        assert_eq!(FamilyArg::VpnV6.family(), Family::Ipv6);
        assert!(FamilyArg::VpnV4.is_vpn());
        assert!(FamilyArg::VpnV6.is_vpn());
    }

    #[test]
    fn the_plain_families_stay_safi_133() {
        assert_eq!(
            FamilyArg::V4.api_family(),
            api::Family { afi: 1, safi: 133 }
        );
        assert_eq!(
            FamilyArg::V6.api_family(),
            api::Family { afi: 2, safi: 133 }
        );
        assert!(!FamilyArg::V4.is_vpn());
        assert!(!FamilyArg::V6.is_vpn());
    }
}
