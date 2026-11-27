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

    /// The family name as the operator spells it on the command line.
    fn label(self) -> &'static str {
        match self {
            Self::V4 => "v4",
            Self::V6 => "v6",
            Self::VpnV4 => "vpn-v4",
            Self::VpnV6 => "vpn-v6",
        }
    }

    /// The other SAFI of the same address family: the table an operator most
    /// likely meant when the requested one is empty.
    fn sibling(self) -> Self {
        match self {
            Self::V4 => Self::VpnV4,
            Self::VpnV4 => Self::V4,
            Self::V6 => Self::VpnV6,
            Self::VpnV6 => Self::V6,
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
    /// Withdraw one FlowSpec route from gobgpd's table.
    Del {
        /// Framed NLRI hex (outer length included), as `add --nlri` took it.
        #[arg(long, value_name = "HEX")]
        nlri: String,
        /// JSON array of flowspec actions the path was added with: gobgpd
        /// resolves the withdrawal through the stored path's attributes, so a
        /// path deleted without them is refused as an unknown nexthop.
        #[arg(long, default_value = "[]", value_name = "JSON")]
        action: String,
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
        Command::Del { nlri, action } => delete(&args.gobgp, family, nlri, action).await,
        Command::List => list(&args.gobgp, family).await,
    }
}

/// The path one framed NLRI hex describes in `family`'s table: the shape both
/// `AddPath` and `DeletePath` take.
fn path_of(family: FamilyArg, frame: &[u8]) -> Result<api::Path> {
    let consumed = if family.is_vpn() {
        parse_vpn_nlri_frame(frame, family.family())
            .context("the NLRI hex is not a framed VPN FlowSpec NLRI (RFC 8955 §8)")?
            .1
    } else {
        parse_nlri_frame(frame, family.family())
            .context("the NLRI hex is not a framed FlowSpec NLRI")?
            .1
    };
    if consumed != frame.len() {
        bail!(
            "{} octets follow the framed NLRI; the hex must hold exactly one rule",
            frame.len() - consumed
        );
    }
    Ok(api::Path {
        family: Some(family.api_family()),
        nlri_binary: frame.to_vec(),
        ..api::Path::default()
    })
}

/// The path a withdrawal sends: gobgpd looks the path up through its
/// attributes, not by the NLRI alone, so it carries exactly what the add
/// installed (ORIGIN, empty AS_PATH, NEXT_HOP and the action communities).
fn withdrawal_path(family: FamilyArg, frame: &[u8], actions: &[ActionJson]) -> Result<api::Path> {
    let mut path = path_of(family, frame)?;
    let communities = communities_from_actions(actions)?;
    path.pattrs = attributes(family.family(), communities);
    Ok(path)
}

async fn delete(gobgp: &str, family: FamilyArg, nlri: &str, action: &str) -> Result<()> {
    let frame = decode_hex(nlri)?;
    let actions: Vec<ActionJson> =
        serde_json::from_str(action).context("--action must be a JSON array of actions")?;
    let path = withdrawal_path(family, &frame, &actions)?;
    let mut client = connect(gobgp).await?;
    client
        .delete_path(api::DeletePathRequest {
            table_type: i32::from(api::TableType::Global),
            vrf_id: String::new(),
            family: Some(family.api_family()),
            path: Some(path),
            uuid: Vec::new(),
        })
        .await
        .with_context(|| format!("withdrawing the route from gobgpd at {gobgp}"))?;
    let hex = to_hex(&frame);
    // gobgpd updates its table asynchronously enough that a read right after
    // the call can still list the path, so the post-condition is polled for a
    // short budget instead of read once.
    for attempt in 0..5 {
        if !holds_nlri(gobgp, family, &hex).await? {
            println!(
                "WITHDRAWN nlri_hex={} family={} gobgp={gobgp}",
                hex,
                family.label()
            );
            return Ok(());
        }
        if attempt < 4 {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }
    bail!(
        "gobgpd still holds {hex} after DeletePath: the withdrawal must carry the attributes the path was added with (--action)"
    )
}

/// Whether gobgpd's table still holds `wanted` as a live path. A path gobgpd
/// marked withdrawn is not held.
async fn holds_nlri(gobgp: &str, family: FamilyArg, wanted: &str) -> Result<bool> {
    for path in list_paths(gobgp, family).await? {
        if path.is_withdraw {
            continue;
        }
        let hex = if family.is_vpn() {
            convert::vpn_rule_from_path(&path, family.family()).map(|vpn| vpn.nlri_hex)
        } else {
            convert::rule_from_path(&path, family.family()).map(|converted| converted.nlri_hex)
        };
        match hex {
            Ok(hex) if hex == wanted => return Ok(true),
            Ok(_) => {}
            Err(err) => eprintln!("skipping a non-FlowSpec path: {err}"),
        }
    }
    Ok(false)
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
    if shown == 0 {
        // An empty table for the requested family is not the same as an empty
        // feed: a VPN-only gobgpd answers `list --family v4` with nothing, and
        // a pre-flight check that reads that as "no routes" is wrong.
        let sibling = family.sibling();
        if let Ok(other) = list_paths(gobgp, sibling).await {
            if !other.is_empty() {
                eprintln!(
                    "warning: the {} table is empty but the {} table holds {} path(s); pass --family {} to read it",
                    family.label(),
                    sibling.label(),
                    other.len(),
                    sibling.label()
                );
            }
        }
    }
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

    // An empty table for the requested family is not an empty feed: the other
    // SAFI of the same family is what `list` warns about.
    #[test]
    fn each_family_names_its_other_safi() {
        for (family, sibling, label) in [
            (FamilyArg::V4, FamilyArg::VpnV4, "v4"),
            (FamilyArg::VpnV4, FamilyArg::V4, "vpn-v4"),
            (FamilyArg::V6, FamilyArg::VpnV6, "v6"),
            (FamilyArg::VpnV6, FamilyArg::V6, "vpn-v6"),
        ] {
            assert_eq!(family.sibling(), sibling);
            assert_eq!(family.label(), label);
            assert_eq!(family.family(), sibling.family());
        }
    }

    #[test]
    fn a_withdraw_path_carries_the_family_and_the_nlri_bytes() {
        let frame = decode_hex("060120c0a86402").expect("a framed NLRI");
        let path = path_of(FamilyArg::V4, &frame).expect("the frame parses");
        assert_eq!(path.family, Some(api::Family { afi: 1, safi: 133 }));
        assert_eq!(path.nlri_binary, frame);

        let vpn = decode_hex("110000fde8000000010120c0a86402038111").expect("a framed VPN NLRI");
        assert!(
            path_of(FamilyArg::V4, &vpn).is_err(),
            "a VPN frame is not a SAFI-133 one"
        );
        let path = path_of(FamilyArg::VpnV4, &vpn).expect("the VPN frame parses");
        assert_eq!(path.family, Some(api::Family { afi: 1, safi: 134 }));
    }

    // gobgpd refuses a withdrawal whose path carries no attributes ("nexthop
    // not found"), so the delete path has to be the add path: same NLRI, same
    // NEXT_HOP, same action communities.
    #[test]
    fn a_withdraw_path_carries_the_attributes_the_add_installed() {
        let frame = decode_hex("110000fde8000000010120c0a86402038111").expect("a framed VPN NLRI");
        let actions: Vec<ActionJson> =
            serde_json::from_str(r#"[{"kind":"discard"}]"#).expect("a JSON action list");
        let withdrawal =
            withdrawal_path(FamilyArg::VpnV4, &frame, &actions).expect("the path builds");
        let communities = communities_from_actions(&actions).expect("the actions encode");
        assert_eq!(
            withdrawal.pattrs,
            attributes(Family::Ipv4, communities),
            "a withdrawal must repeat the add's attribute set"
        );
        assert!(
            withdrawal
                .pattrs
                .iter()
                .any(|attribute| matches!(attribute.attr, Some(api::attribute::Attr::NextHop(_)))),
            "gobgpd resolves the withdrawal through the next hop"
        );
        assert_eq!(withdrawal.nlri_binary, frame);
        assert_eq!(withdrawal.family, Some(api::Family { afi: 1, safi: 134 }));
    }
}
