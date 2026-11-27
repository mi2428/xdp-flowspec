//! flowspec-metrics: polls the flowspec-agent control socket on an interval
//! and serves the data plane's counters as Prometheus text over HTTP.
//!
//! The poll reuses the NDJSON client of flowspecctl (a blocking unix-socket
//! exchange, run on a blocking thread so the tokio runtime keeps serving
//! scrapes while a poll hangs). Scrapes serve the latest snapshot, so a slow
//! or dead agent never blocks a scrape — the body just goes stale next to
//! `flowspec_agent_up 0`.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::Parser;
use flowspec_common::proto::{Request, Response};
use flowspec_ctl::client;
use flowspec_metrics::{http_response, render, request_line};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What the poll loop knows about the agent across polls.
#[derive(Default)]
struct AgentView {
    stats: Option<Response>,
    up: bool,
    /// When the current continuously-reachable period began.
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

    let listener = TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("binding {}", args.listen))?;
    tracing::info!(listen = %args.listen, socket = %args.socket.display(), "flowspec-metrics running");

    let state = Arc::new(RwLock::new(AgentView::default()));
    let poll = poll_loop(
        Arc::clone(&state),
        args.socket,
        Duration::from_secs(args.poll_secs),
    );
    let serve = serve_loop(listener, state);
    tokio::select! {
        outcome = poll => outcome?,
        outcome = serve => outcome?,
    }
    Ok(())
}

/// Poll the agent every `interval` and publish a fresh rendered snapshot.
async fn poll_loop(
    state: Arc<RwLock<AgentView>>,
    socket: PathBuf,
    interval: Duration,
) -> Result<()> {
    let mut tick = tokio::time::interval(interval);
    loop {
        tick.tick().await;
        let socket = socket.clone();
        // The NDJSON client is a blocking unix-socket exchange.
        let outcome = tokio::task::spawn_blocking(move || {
            client::send(&socket, &Request::Stats { vrf: None })
        })
        .await
        .context("the poll task failed")?;
        let mut view = state.write().expect("the agent view lock");
        match outcome {
            Ok(response) if response.ok => {
                if view.up_since.is_none() {
                    view.up_since = Some(Instant::now());
                }
                view.up = true;
                view.stats = Some(response);
            }
            Ok(response) => {
                tracing::warn!(
                    error = ?response.error.as_deref().unwrap_or("unknown"),
                    message = ?response.message.as_deref().unwrap_or(""),
                    "the agent refused the stats request"
                );
                mark_down(&mut view);
            }
            Err(err) => {
                tracing::warn!(error = %err, "polling the agent failed");
                mark_down(&mut view);
            }
        }
    }
}

fn mark_down(view: &mut AgentView) {
    view.up = false;
    view.up_since = None;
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
    render(view.stats.as_ref(), view.up, uptime)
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
