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
use flowspec_common::nlri::parse_nlri_frame;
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
}

impl FamilyArg {
    fn family(self) -> Family {
        match self {
            Self::V4 => Family::Ipv4,
            Self::V6 => Family::Ipv6,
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
    let family = args.family.family();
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
    family: Family,
    nlri: &str,
    action: &str,
    agent: Option<&Path>,
) -> Result<()> {
    let frame = decode_hex(nlri)?;
    let (_, consumed) =
        parse_nlri_frame(&frame, family).context("the NLRI hex is not a framed FlowSpec NLRI")?;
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
        family: Some(convert::api_family(family)),
        nlri_binary: frame.clone(),
        pattrs: attributes(family, communities),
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
            let rule_id = AgentClient::new(socket)
                .add_rule(installed.rule.clone())
                .await?;
            println!(
                "INJECTED nlri_hex={} rule_id={rule_id} agent={} gobgp={gobgp}",
                installed.nlri_hex,
                socket.display()
            );
        }
        None => println!("INJECTED nlri_hex={} gobgp={gobgp}", installed.nlri_hex),
    }
    Ok(())
}

async fn list(gobgp: &str, family: Family) -> Result<()> {
    let paths = list_paths(gobgp, family).await?;
    let mut shown = 0usize;
    for path in &paths {
        match convert::rule_from_path(path, family) {
            Ok(converted) => {
                let actions = serde_json::to_string(&converted.rule.actions)
                    .context("rendering the actions")?;
                println!("{} {}", converted.nlri_hex, actions);
                shown += 1;
            }
            Err(err) => eprintln!("skipping a non-FlowSpec path: {err}"),
        }
    }
    eprintln!("{shown} FlowSpec path(s) in the gobgpd global table");
    Ok(())
}

async fn read_back(gobgp: &str, family: Family, wanted: &str) -> Result<convert::ConvertedRule> {
    for path in list_paths(gobgp, family).await? {
        let converted = match convert::rule_from_path(&path, family) {
            Ok(converted) => converted,
            Err(err) => {
                eprintln!("skipping a non-FlowSpec path: {err}");
                continue;
            }
        };
        if converted.nlri_hex == wanted {
            return Ok(converted);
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

async fn list_paths(gobgp: &str, family: Family) -> Result<Vec<api::Path>> {
    let mut client = connect(gobgp).await?;
    let request = api::ListPathRequest {
        table_type: i32::from(api::TableType::Global),
        family: Some(convert::api_family(family)),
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
