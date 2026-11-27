//! flowspec-metrics: polls the flowspec-agent control socket on an interval
//! and serves the data plane's counters as Prometheus text over HTTP.
//!
//! The poll reuses the NDJSON client of flowspecctl (a blocking unix-socket
//! exchange, run on a blocking thread so the tokio runtime keeps serving
//! scrapes while a poll hangs), once per VRF instance the `--vrf-table`
//! inventory names. Scrapes serve the latest snapshot, so a slow or dead agent
//! never blocks a scrape — the body just goes stale next to
//! `flowspec_agent_up 0`.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::Parser;
use flowspec_common::proto::{Request, Response};
use flowspec_common::vrf::{VrfTable, DEFAULT_VRF};
use flowspec_ctl::client;
use flowspec_metrics::{http_response, render, request_line, VrfStats};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// One VRF instance the exporter polls.
struct VrfView {
    vrf: String,
    stats: Option<Response>,
    up: bool,
}

/// What the poll loop knows about the agent across polls.
#[derive(Default)]
struct AgentView {
    vrfs: Vec<VrfView>,
    /// When the current period of every instance being reachable began.
    up_since: Option<Instant>,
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
    let args = Args::parse();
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
                up: false,
            })
            .collect(),
        up_since: None,
    }));
    let poll = poll_loop(
        Arc::clone(&state),
        args.socket,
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

/// The instances to poll: the table's `ifaces` section, or the single
/// `default` VRF when no table is configured.
fn vrf_inventory(table: Option<&std::path::Path>) -> Result<Vec<String>> {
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

/// Poll every instance every `interval` and publish a fresh rendered snapshot.
async fn poll_loop(
    state: Arc<RwLock<AgentView>>,
    socket: PathBuf,
    vrfs: Vec<String>,
    interval: Duration,
) -> Result<()> {
    let mut tick = tokio::time::interval(interval);
    loop {
        tick.tick().await;
        let socket = socket.clone();
        let names = vrfs.clone();
        // The NDJSON client is a blocking unix-socket exchange.
        let outcomes = tokio::task::spawn_blocking(move || {
            names
                .into_iter()
                .map(|vrf| {
                    let request = Request::Stats {
                        vrf: Some(vrf.clone()),
                        all: false,
                    };
                    (vrf, client::send(&socket, &request))
                })
                .collect::<Vec<_>>()
        })
        .await
        .context("the poll task failed")?;
        let mut view = state.write().expect("the agent view lock");
        for (vrf, outcome) in outcomes {
            let Some(instance) = view.vrfs.iter_mut().find(|view| view.vrf == vrf) else {
                continue;
            };
            match outcome {
                Ok(response) if response.ok => {
                    instance.up = true;
                    instance.stats = Some(response);
                }
                Ok(response) => {
                    tracing::warn!(
                        %vrf,
                        error = ?response.error.as_deref().unwrap_or("unknown"),
                        message = ?response.message.as_deref().unwrap_or(""),
                        "the agent refused the stats request"
                    );
                    instance.up = false;
                }
                Err(err) => {
                    tracing::warn!(%vrf, error = %err, "polling the agent failed");
                    instance.up = false;
                }
            }
        }
        let all_up = !view.vrfs.is_empty() && view.vrfs.iter().all(|vrf| vrf.up);
        if all_up {
            view.up_since.get_or_insert_with(Instant::now);
        } else {
            view.up_since = None;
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
            up: instance.up,
        })
        .collect();
    render(&vrfs, uptime)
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
