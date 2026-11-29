//! flowspec-metrics: polls the flowspec-agent control socket on an interval
//! and serves the data plane's counters as Prometheus text over HTTP.
//!
//! The poll reuses the NDJSON client of flowspecctl (a blocking unix-socket
//! exchange, run on a blocking thread so the tokio runtime keeps serving
//! scrapes while a poll hangs), once per VRF instance the `--vrf-table`
//! inventory names. Scrapes serve the latest snapshot, so a slow or dead agent
//! never blocks a scrape — the body just goes stale next to
//! `flowspec_agent_up 0`.
//!
//! The inventory is re-read every poll, like the agent re-reads it: a staged
//! migration that adds a VRF to the table reaches the exporter without a
//! restart, and an instance the agent answers `unknown_vrf` for is reported as
//! not provided rather than as an outage (the agent has not attached it yet).
//! The other direction is a warn per poll: an instance the agent serves but the
//! inventory does not list exports nothing, so the gap is visible in the
//! journal instead of only in a dashboard that never saw the series.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::Parser;
use flowspec_common::proto::{Request, Response};
use flowspec_common::vrf::{VrfTable, DEFAULT_VRF};
use flowspec_ctl::client;
use flowspec_metrics::{
    http_response, render, render_hooks, render_unsatisfied, request_line, VrfState, VrfStats,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// One VRF instance the exporter polls.
struct VrfView {
    vrf: String,
    stats: Option<Response>,
    state: VrfState,
}

/// What the poll loop knows about the agent across polls.
#[derive(Default)]
struct AgentView {
    vrfs: Vec<VrfView>,
    /// When the current period of every served instance being reachable began.
    up_since: Option<Instant>,
    /// The gobgpd adapter's unenforced set as of the last read of its state
    /// file: one entry per advertised rule the adapter could not install.
    unsatisfied: Vec<flowspec_metrics::UnsatisfiedRule>,
    /// The agent's hook verdicts as of the last read of its state file: one
    /// row per watched interface.
    hooks: Vec<flowspec_metrics::HookRow>,
}

#[derive(Debug, Parser)]
#[command(
    name = "flowspec-metrics",
    version,
    about = "Serve flowspec-agent counters as Prometheus metrics"
)]
struct Args {
    /// Listen address of the HTTP metrics endpoint.
    #[arg(long, default_value = "127.0.0.1:9105")]
    listen: String,
    /// Path of the agent's control socket.
    #[arg(long, default_value = "/run/flowspec/agent.sock")]
    socket: PathBuf,
    /// JSON VRF inventory (`--vrf-table` of the agent); its `ifaces` section
    /// names the instances to poll. Absent means the single `default` VRF.
    #[arg(long, value_name = "PATH")]
    vrf_table: Option<PathBuf>,
    /// The gobgpd adapter's unenforced-rule state file, served as
    /// `flowspec_unsatisfied_rules` and `flowspec_unsatisfied{reason=...}`.
    #[arg(
        long,
        value_name = "PATH",
        default_value = "/run/flowspec/unsatisfied.json"
    )]
    unsatisfied_state: PathBuf,
    /// The agent's hook-liveness state file, served as
    /// `flowspec_hooks_attached{vrf,iface}`.
    #[arg(long, value_name = "PATH", default_value = "/run/flowspec/hooks.json")]
    hook_state: PathBuf,
    /// Seconds between polls of the agent's stats.
    #[arg(long, default_value_t = 10)]
    poll_secs: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();
    let mut args = Args::parse();
    // The packaged unit passes the inventory path through the environment, so
    // an out-of-band FLOWSPEC_OPTS that names a second flag cannot swallow it.
    if args.vrf_table.is_none() {
        args.vrf_table = env_path("FLOWSPEC_VRF_TABLE");
    }
    let vrfs = vrf_inventory(args.vrf_table.as_deref())?;

    let listener = TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("binding {}", args.listen))?;
    tracing::info!(
        listen = %args.listen,
        socket = %args.socket.display(),
        vrfs = %vrfs.join(","),
        "flowspec-metrics running"
    );

    let state = Arc::new(RwLock::new(AgentView {
        vrfs: vrfs
            .iter()
            .map(|vrf| VrfView {
                vrf: vrf.clone(),
                stats: None,
                state: VrfState::Down,
            })
            .collect(),
        up_since: None,
        unsatisfied: Vec::new(),
        hooks: Vec::new(),
    }));
    let poll = poll_loop(
        Arc::clone(&state),
        args.socket,
        args.vrf_table,
        args.unsatisfied_state,
        args.hook_state,
        vrfs,
        Duration::from_secs(args.poll_secs),
    );
    let serve = serve_loop(listener, state);
    tokio::select! {
        outcome = poll => outcome?,
        outcome = serve => outcome?,
    }
    Ok(())
}

/// A path an operator configures through the environment (an empty value,
/// which `Environment=NAME=` sets, is unset).
fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// The instances to poll: the table's `ifaces` section, or the single
/// `default` VRF when no table is configured.
fn vrf_inventory(table: Option<&Path>) -> Result<Vec<String>> {
    let Some(path) = table else {
        return Ok(vec![DEFAULT_VRF.to_owned()]);
    };
    let table =
        VrfTable::load(path).with_context(|| format!("loading --vrf-table {}", path.display()))?;
    let vrfs: Vec<String> = table.vrfs().into_iter().map(str::to_owned).collect();
    if vrfs.is_empty() {
        bail!(
            "the VRF table {} names no interface, so there is no VRF instance to poll",
            path.display()
        );
    }
    Ok(vrfs)
}

/// The agent's instances that the inventory does not name, read out of an
/// all-instances dump. An instance with no rule at all leaves no row, which is
/// the one gap this check cannot see.
fn unlisted_instances(dump: &Response, inventory: &[String]) -> Vec<String> {
    let mut served: BTreeSet<&str> = BTreeSet::new();
    for rows in [dump.rules.as_deref(), dump.staged.as_deref()] {
        for row in rows.unwrap_or_default() {
            served.insert(row.vrf.as_str());
        }
    }
    served
        .into_iter()
        .filter(|vrf| !inventory.iter().any(|name| name == vrf))
        .map(str::to_owned)
        .collect()
}

/// Poll every instance every `interval` and publish a fresh rendered snapshot.
async fn poll_loop(
    state: Arc<RwLock<AgentView>>,
    socket: PathBuf,
    table: Option<PathBuf>,
    unsatisfied_state: PathBuf,
    hook_state: PathBuf,
    mut inventory: Vec<String>,
    interval: Duration,
) -> Result<()> {
    let mut tick = tokio::time::interval(interval);
    loop {
        tick.tick().await;
        match vrf_inventory(table.as_deref()) {
            Ok(names) => inventory = names,
            Err(err) => {
                tracing::warn!(%err, "keeping the previous VRF inventory after a failed re-read");
            }
        }
        {
            let names = inventory.clone();
            let socket = socket.clone();
            let outcomes = tokio::task::spawn_blocking(move || poll_once(&socket, &names))
                .await
                .context("the poll task failed")?;
            apply_poll(&state, &inventory, outcomes);
        }
        let unsatisfied = std::fs::read(&unsatisfied_state)
            .ok()
            .and_then(|bytes| flowspec_metrics::parse_unsatisfied(&bytes))
            .unwrap_or_default();
        let hooks = std::fs::read(&hook_state)
            .ok()
            .and_then(|bytes| flowspec_metrics::parse_hook_state(&bytes))
            .unwrap_or_default();
        let mut view = state.write().expect("the agent view lock");
        view.unsatisfied = unsatisfied;
        view.hooks = hooks;
        let all_up = !view.vrfs.is_empty()
            && view
                .vrfs
                .iter()
                .filter(|vrf| vrf.state != VrfState::NotProvided)
                .all(|vrf| vrf.state == VrfState::Up);
        if all_up {
            view.up_since.get_or_insert_with(Instant::now);
        } else {
            view.up_since = None;
        }
    }
}

/// One poll's worth of answers: the per-instance stats replies and the
/// all-instances dump used to find instances the inventory does not list.
fn poll_once(socket: &Path, names: &[String]) -> PollOutcome {
    let mut instances = Vec::with_capacity(names.len());
    for vrf in names {
        let request = Request::Stats {
            vrf: Some(vrf.clone()),
            all: false,
        };
        instances.push((vrf.clone(), client::send(socket, &request)));
    }
    let dump = client::send(
        socket,
        &Request::Dump {
            vrf: None,
            rd: None,
            all: true,
        },
    );
    PollOutcome { instances, dump }
}

struct PollOutcome {
    instances: Vec<(String, Result<Response>)>,
    dump: Result<Response>,
}

fn apply_poll(state: &RwLock<AgentView>, inventory: &[String], outcome: PollOutcome) {
    let mut view = state.write().expect("the agent view lock");
    view.vrfs
        .retain(|instance| inventory.contains(&instance.vrf));
    for name in inventory {
        if !view.vrfs.iter().any(|instance| &instance.vrf == name) {
            view.vrfs.push(VrfView {
                vrf: name.clone(),
                stats: None,
                state: VrfState::Down,
            });
        }
    }
    if let Ok(dump) = &outcome.dump {
        for vrf in unlisted_instances(dump, inventory) {
            tracing::warn!(
                %vrf,
                "the agent serves a VRF instance the inventory does not list: its rules are not exported"
            );
        }
    }
    for (vrf, result) in outcome.instances {
        let Some(instance) = view.vrfs.iter_mut().find(|instance| instance.vrf == vrf) else {
            continue;
        };
        match result {
            Ok(response) if response.ok => {
                instance.state = VrfState::Up;
                instance.stats = Some(response);
            }
            Ok(response) if response.error.as_deref() == Some("unknown_vrf") => {
                tracing::warn!(
                    %vrf,
                    "the agent does not serve this instance: the inventory lists a VRF it has not attached, so it is reported as not provided"
                );
                instance.state = VrfState::NotProvided;
                instance.stats = None;
            }
            Ok(response) => {
                tracing::warn!(
                    %vrf,
                    error = ?response.error.as_deref().unwrap_or("unknown"),
                    message = ?response.message.as_deref().unwrap_or(""),
                    "the agent refused the stats request"
                );
                instance.state = VrfState::Down;
            }
            Err(err) => {
                tracing::warn!(%vrf, error = %err, "polling the agent failed");
                instance.state = VrfState::Down;
            }
        }
    }
}

/// Serve HTTP scrapes with the latest rendered snapshot.
async fn serve_loop(listener: TcpListener, state: Arc<RwLock<AgentView>>) -> Result<()> {
    loop {
        let (stream, _peer) = listener.accept().await?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(err) = answer(stream, &state).await {
                tracing::debug!(error = %err, "scrape failed");
            }
        });
    }
}

async fn answer(mut stream: TcpStream, state: &RwLock<AgentView>) -> Result<()> {
    let head = read_head(&mut stream).await?;
    let (method, path) = request_line(&head);
    // Render the body under the read lock and release it before the awaits
    // below: the guard is not Send and the scrape task must stay Send.
    let body = {
        let view = state.read().expect("the agent view lock");
        view_body(&view)
    };
    let response = http_response(&method, &path, &body);
    stream.write_all(&response).await?;
    stream.flush().await?;
    Ok(())
}

/// Snapshot body for the response: rendered from the view under the lock.
fn view_body(view: &AgentView) -> String {
    let uptime = view
        .up_since
        .map_or(Duration::ZERO, |since| since.elapsed());
    let vrfs: Vec<VrfStats<'_>> = view
        .vrfs
        .iter()
        .map(|instance| VrfStats {
            vrf: &instance.vrf,
            stats: instance.stats.as_ref(),
            state: instance.state,
        })
        .collect();
    let mut body = render(&vrfs, uptime);
    body.push_str(&render_unsatisfied(&view.unsatisfied));
    body.push_str(&render_hooks(&view.hooks));
    body
}

/// Read one request head (through its blank line) with a bounded budget.
async fn read_head(stream: &mut TcpStream) -> Result<Vec<u8>> {
    const MAX_HEAD: usize = 8 * 1024;
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            anyhow::bail!("the scraper closed the connection mid-request");
        }
        head.extend_from_slice(&chunk[..read]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            return Ok(head);
        }
        anyhow::ensure!(
            head.len() <= MAX_HEAD,
            "the request head exceeds {MAX_HEAD} bytes"
        );
    }
}
