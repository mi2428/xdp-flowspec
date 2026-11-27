mod action;
mod args;
mod backend;
mod contain;
mod convert;
mod dump;
mod loader;
mod pins;
mod probe;
mod redirect_table;
mod server;
mod store;

#[cfg(test)]
mod test_support;

use std::ffi::CString;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Mutex;
use tracing_subscriber::EnvFilter;

use crate::args::{Args, USAGE};
use crate::backend::AyaFib;
use crate::redirect_table::RedirectTable;
use crate::store::{RuleStore, SystemClock};

#[tokio::main]
async fn main() -> Result<()> {
    if let Some(name) = std::env::var("FLOWSPEC_PROBE")
        .ok()
        .filter(|name| !name.is_empty())
    {
        std::process::exit(probe::run(&name));
    }
    let raw: Vec<_> = std::env::args_os().skip(1).collect();
    if raw
        .iter()
        .any(|arg| matches!(arg.to_str(), Some("--help" | "-h")))
    {
        print!("{USAGE}");
        return Ok(());
    }
    let args = Args::parse(raw)?;
    init_tracing(&args.log_level)?;
    warn_if_unprivileged();
    args::check_interface(&args.iface)?;

    let interface = CString::new(args.iface.clone()).context("--iface contains a NUL byte")?;
    let bpf = loader::load_and_attach(&interface, args.xdp_mode)?;
    let mut rule_store = RuleStore::new(AyaFib::new(bpf), SystemClock);
    // Fail fast on a mistyped --redirect-table: an operator who starts the
    // daemon with a broken table must learn it here, not at the first commit
    // that needs a lookup.
    if let Some(path) = args.redirect_table.clone() {
        let table = RedirectTable::load(&path)
            .with_context(|| format!("loading --redirect-table {}", path.display()))?;
        rule_store.use_redirect_table(path, table);
    }
    let store = Arc::new(Mutex::new(rule_store));

    let socket = args.socket.clone();
    let mut control = tokio::spawn(server::serve(Arc::clone(&store), socket.clone()));
    tracing::info!(
        iface = %args.iface,
        socket = %socket.display(),
        "flowspec-agent running"
    );

    tokio::select! {
        outcome = &mut control => {
            outcome.context("the control server task failed")??;
        }
        shutdown = shutdown_signal() => {
            shutdown?;
            tracing::info!("shutdown signal received");
        }
    }

    control.abort();
    remove_socket(&socket).await;
    Ok(())
}

fn init_tracing(level: &str) -> Result<()> {
    let filter = match EnvFilter::try_from_default_env() {
        Ok(filter) => filter,
        Err(_) => {
            EnvFilter::try_new(level).with_context(|| format!("invalid --log-level {level:?}"))?
        }
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
    Ok(())
}

fn warn_if_unprivileged() {
    // SAFETY: geteuid has no preconditions, cannot fail and touches no memory.
    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        tracing::warn!(
            euid,
            "not running as root: loading eBPF programs needs CAP_BPF and CAP_NET_ADMIN"
        );
    }
}

async fn shutdown_signal() -> Result<()> {
    let mut terminate =
        signal(SignalKind::terminate()).context("installing the SIGTERM handler")?;
    tokio::select! {
        interrupted = tokio::signal::ctrl_c() => interrupted.context("waiting for SIGINT")?,
        _ = terminate.recv() => {}
    }
    Ok(())
}

async fn remove_socket(socket: &std::path::Path) {
    match tokio::fs::remove_file(socket).await {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            tracing::warn!(%err, socket = %socket.display(), "cannot remove the control socket");
        }
    }
}
