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
mod vrf;

#[cfg(test)]
mod test_support;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use flowspec_common::vrf::VrfTable;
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
    for iface in &args.ifaces {
        args::check_interface(iface)?;
    }
    let started = Instant::now();
    // Both operator tables fail fast: an operator who starts the daemon with a
    // broken table must learn it here, not at the first commit (the redirect
    // table) or the first VPN rule (the VRF table) that needs a lookup.
    let vrf_table = match &args.vrf_table {
        Some(path) => Some((
            path.clone(),
            VrfTable::load(path)
                .with_context(|| format!("loading --vrf-table {}", path.display()))?,
        )),
        None => None,
    };
    let plan = vrf::build_attach_plan(
        &args.ifaces,
        vrf_table
            .as_ref()
            .map(|(path, table)| (path.as_path(), table)),
    )?;
    let redirect = match &args.redirect_table {
        Some(path) => Some((
            path.clone(),
            RedirectTable::load(path)
                .with_context(|| format!("loading --redirect-table {}", path.display()))?,
        )),
        None => None,
    };

    // Every instance is loaded (maps, tiers and entry programs verified)
    // before the first interface is attached: a load failure must not leave
    // some interfaces policed by a process that is about to exit.
    let mut instances = Vec::with_capacity(plan.len());
    for (name, _) in plan.instances() {
        let dir = vrf::pin_dir(Path::new(pins::DEFAULT_PIN_DIR), name);
        let loading = Instant::now();
        let bpf =
            loader::load(&dir, name).with_context(|| format!("loading the VRF instance {name}"))?;
        tracing::info!(
            vrf = name,
            pin_dir = %dir.display(),
            load_ms = loading.elapsed().as_millis(),
            "VRF instance loaded"
        );
        instances.push((name.to_owned(), bpf));
    }
    if let Err(err) = loader::attach_all(&mut instances, &plan, args.xdp_mode) {
        // dropping the objects removes the XDP and TCX links this process made
        drop(instances);
        return Err(err);
    }

    let mut stores = BTreeMap::new();
    for (name, bpf) in instances {
        let mut store = RuleStore::new(AyaFib::new(bpf), SystemClock);
        // Every instance resolves redirects through the same operator table;
        // each store re-reads it at its own commits.
        if let Some((path, table)) = &redirect {
            store.use_redirect_table(path.clone(), table.clone());
        }
        stores.insert(name, Arc::new(Mutex::new(store)));
    }
    let router = Arc::new(server::Router::new(stores, vrf_table));

    let socket = args.socket.clone();
    let mut control = tokio::spawn(server::serve(Arc::clone(&router), socket.clone()));
    tracing::info!(
        ifaces = ?args.ifaces,
        vrfs = %router.names().join(","),
        startup_ms = started.elapsed().as_millis(),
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
