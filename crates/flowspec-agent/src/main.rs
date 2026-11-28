mod action;
mod args;
mod backend;
mod contain;
mod convert;
mod dump;
mod loader;
mod md5;
mod pins;
mod probe;
mod redirect_table;
mod server;
mod store;
mod vrf;

#[cfg(test)]
mod test_support;

use std::collections::BTreeMap;
use std::path::PathBuf;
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
    let mut args = Args::parse(raw)?;
    // The packaged unit passes the inventory path through the environment: an
    // extra "--vrf-table <path>" in FLOWSPEC_OPTS used to reach argv as one
    // argument, so the flag and its value have a first-class env var each.
    if args.vrf_table.is_none() {
        args.vrf_table = args::env_path("FLOWSPEC_VRF_TABLE");
    }
    init_tracing(&args.log_level)?;
    // The identity of the object this process loads, on the startup log: the
    // QA harness compares it against the host build's ELF instead of hashing a
    // file that is never executed.
    tracing::info!(
        "FLOWSPEC_ELF_MD5: {} (the embedded eBPF object this process loads, {} bytes)",
        loader::elf_md5(),
        loader::EBPF_ELF.len()
    );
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

    // One owner per pin root (T080-09 / F080-35): the pin paths derive from
    // the VRF names alone, so a second agent with its own socket used to
    // open these same maps and reconcile the live rule set from its own
    // divergent store, and the kernel only catches the same-interface attach
    // (-EBUSY), never the shared pins. The lock is taken here, before the
    // first map load, and lives on the guard until the process exits. A
    // second agent needs its own pin root, which --pin-dir names.
    let pin_root = args
        .pin_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(pins::DEFAULT_PIN_DIR));
    let _pin_root_lock = pins::acquire_pin_root_lock(&pin_root)?;
    tracing::info!(pin_root = %pin_root.display(), "pin root locked for this agent");

    // Every instance is loaded (maps, tiers and entry programs verified)
    // before the first interface is attached: a load failure must not leave
    // some interfaces policed by a process that is about to exit.
    let mut instances = Vec::with_capacity(plan.len());
    // A reused pin set still serves the rule set a previous process published,
    // and an upgrade from a release that pinned fewer maps hands this one an
    // empty containment plan. The read-back and the walk's rebuild run here,
    // before the first attach, so no packet meets a walk that cannot see the
    // rules; the store adopts the same read-back once the interfaces are up.
    let mut pinned: BTreeMap<String, backend::PinnedImage> = BTreeMap::new();
    for (name, _) in plan.instances() {
        let dir = vrf::pin_dir(&pin_root, name);
        let loading = Instant::now();
        let mut loaded =
            loader::load(&dir, name).with_context(|| format!("loading the VRF instance {name}"))?;
        tracing::info!(
            vrf = name,
            pin_dir = %dir.display(),
            load_ms = loading.elapsed().as_millis(),
            "VRF instance loaded"
        );
        if !loaded.reused.is_empty() {
            let image = backend::reconcile_pinned(&mut loaded.bpf)
                .with_context(|| format!("reconciling the pinned rule set of VRF {name}"))?;
            tracing::info!(
                vrf = name,
                rules = image.entries.len(),
                "rebuilt the containment walk from the pinned rule buffers"
            );
            pinned.insert(name.to_owned(), image);
        }
        instances.push((name.to_owned(), loaded.bpf));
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
        if let Some(image) = pinned.remove(&name) {
            // The reconcile validated this exact read-back before the attach,
            // so a refusal here is a startup-ordering bug rather than map
            // content: it still surfaces as a named error instead of an agent
            // that serves an empty store while the maps enforce.
            let rules = store
                .adopt_pinned(&image.entries, &image.redirects)
                .with_context(|| format!("rehydrating the store of VRF {name}"))?;
            if rules > 0 {
                tracing::info!(
                    vrf = %name,
                    rules,
                    "rehydrated the published rule set into the store"
                );
            }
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
