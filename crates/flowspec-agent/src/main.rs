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
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use flowspec_common::vrf::{VrfTable, DEFAULT_VRF};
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
    // What this process loads: the plan's instances plus an unconditional
    // `default` (F080-12). Every SAFI-133 adapter path addresses `default` by
    // name — the dump that opens each reconcile cycle, the cycle's commit and
    // its post-commit read-back — so the store must exist whatever the
    // operator's table says about interfaces. An instance with no interfaces
    // attaches nothing; the rules it holds are enforced as soon as a later
    // start maps an interface to it, because the pins carry them.
    let instance_names = load_order(&plan);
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
    let mut instances = Vec::with_capacity(instance_names.len());
    // A reused pin set still serves the rule set a previous process published,
    // and an upgrade from a release that pinned fewer maps hands this one an
    // empty containment plan. The read-back and the walk's rebuild run here,
    // before the first attach, so no packet meets a walk that cannot see the
    // rules; the store adopts the same read-back once the interfaces are up.
    let mut pinned: BTreeMap<String, backend::PinnedImage> = BTreeMap::new();
    for name in &instance_names {
        let name = name.as_str();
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

    // Hook liveness (T080-08 / F080-32): every interface is now policed by
    // hooks bound to the ifindex it had at attach time. From here the
    // watchdog owns the answer to "does up mean enforced".
    let watchdog = spawn_hook_watch(&args, &plan)?;

    tokio::select! {
        outcome = &mut control => {
            outcome.context("the control server task failed")??;
        }
        shutdown = shutdown_signal() => {
            shutdown?;
            tracing::info!("shutdown signal received");
        }
        outcome = hook_watch_outcome(watchdog) => {
            outcome.context("the hook watchdog task failed")?;
            bail!("the hook watchdog stopped without a detach verdict");
        }
    }

    control.abort();
    remove_socket(&socket).await;
    Ok(())
}

/// The instances one start loads: the attach plan's, plus `default` when the
/// operator's table mapped no interface to it.
///
/// `default` is unconditional because the SAFI-133 adapter addresses that
/// name every reconcile cycle (F080-12). The plan itself stays
/// interface-derived — it is what the attach step walks — so the extra
/// instance is added only to the load list, and any interfaces `default`
/// polices still come from the plan.
fn load_order(plan: &vrf::AttachPlan) -> Vec<String> {
    // The plan's instances, plus `default` when it is not among them.
    let mut names = Vec::with_capacity(plan.len() + 1);
    for (name, _) in plan.instances() {
        names.push(name.to_owned());
    }
    if !names.iter().any(|name| name == DEFAULT_VRF) {
        // The plan is byte-ordered, so the added instance joins that one
        // sequence instead of always trailing it.
        names.push(DEFAULT_VRF.to_owned());
        names.sort_unstable();
    }
    names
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

/// What one watchdog tick established for one configured interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HookDecision {
    /// The ifindex is still the one the hooks were attached to: up means
    /// enforced.
    Enforced,
    /// The interface answers under a new ifindex: the kernel detached the
    /// hooks with the old link (upstream dev.c drops a device's BPF links on
    /// unregister), and the attach path must run again.
    Reattach,
    /// The interface is gone: nothing can attach, and the verdict is the
    /// exit signal.
    Gone,
}

fn decide_hook(attached: u32, current: Option<u32>) -> HookDecision {
    match current {
        Some(index) if index == attached => HookDecision::Enforced,
        Some(_) => HookDecision::Reattach,
        None => HookDecision::Gone,
    }
}

/// One interface the watchdog watches, with the ifindex the startup attach
/// bound its hooks to.
struct HookTarget {
    vrf: String,
    iface: String,
    attached: u32,
}

/// One row of the hook-state file flowspec-metrics serves as
/// `flowspec_hooks_attached{vrf,iface}`.
#[derive(serde::Serialize)]
struct HookStateRow<'a> {
    vrf: &'a str,
    iface: &'a str,
    attached: bool,
}

fn hook_state_rows<'a>(targets: &'a [HookTarget], attached: bool) -> Vec<HookStateRow<'a>> {
    targets
        .iter()
        .map(|target| HookStateRow {
            vrf: &target.vrf,
            iface: &target.iface,
            attached,
        })
        .collect()
}

fn hook_state_bytes(rows: &[HookStateRow<'_>]) -> Vec<u8> {
    serde_json::to_vec(rows).expect("the hook state rows serialize")
}

/// Publish the verdicts whole: the exporter polls this file every few
/// seconds, and the rename keeps a reader from ever seeing a half-written
/// verdict (the same discipline the adapter's unsatisfied-state file needs).
fn publish_hook_state(path: &Path, targets: &[HookTarget], attached: bool) -> Result<()> {
    let bytes = hook_state_bytes(&hook_state_rows(targets, attached));
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &bytes).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("publishing {}", path.display()))?;
    Ok(())
}

/// The watched interfaces of the attach plan, with the ifindex each one had
/// the moment its hooks went live.
fn hook_targets(plan: &crate::vrf::AttachPlan) -> Result<Vec<HookTarget>> {
    let mut targets = Vec::new();
    for (vrf, ifaces) in plan.instances() {
        for iface in ifaces {
            let name = iface.to_string_lossy().into_owned();
            let attached = args::ifindex_of(&name).ok_or_else(|| {
                anyhow!("resolving the ifindex of {name} failed right after its attach")
            })?;
            targets.push(HookTarget {
                vrf: vrf.to_owned(),
                iface: name,
                attached,
            });
        }
    }
    Ok(targets)
}

/// Spawn the per-instance hook watchdog, or leave it unspawned when the
/// operator disabled it (`--hook-watch-secs 0`).
fn spawn_hook_watch(
    args: &Args,
    plan: &crate::vrf::AttachPlan,
) -> Result<Option<tokio::task::JoinHandle<Result<()>>>> {
    if args.hook_watch_secs == 0 {
        tracing::info!("the hook watchdog is disabled (--hook-watch-secs 0)");
        return Ok(None);
    }
    let targets = hook_targets(plan)?;
    let path = args.hook_state.clone();
    let interval = Duration::from_secs(args.hook_watch_secs);
    Ok(Some(tokio::spawn(run_hook_watch(targets, path, interval))))
}

/// The per-instance hook watchdog: on every tick, re-resolve each configured
/// interface's ifindex and compare it with the one the startup attach bound.
///
/// The tree's recovery is the startup path itself: the `Ebpf` object lives
/// inside the store behind the `FibBackend` trait, so an in-process
/// re-attach would need new trait surface and a second attach discipline
/// next to the startup one. Instead the watchdog publishes the detached
/// verdict (every row 0: the links die with this process) and exits
/// non-zero, so the supervisor's `Restart=always` re-runs the existing
/// all-or-nothing attach; the pinned maps and the published rule set survive
/// the restart (pin reconciliation plus `adopt_pinned`).
async fn run_hook_watch(
    targets: Vec<HookTarget>,
    state_path: PathBuf,
    interval: Duration,
) -> Result<()> {
    // First publication at startup, so the exporter serves the gauge from
    // its first scrape instead of waiting one interval; a failure here is a
    // startup failure, the same fail-fast as the operator tables.
    publish_hook_state(&state_path, &targets, true)?;
    loop {
        tokio::time::sleep(interval).await;
        for target in &targets {
            let current = args::ifindex_of(&target.iface);
            match decide_hook(target.attached, current) {
                HookDecision::Enforced => {}
                HookDecision::Reattach | HookDecision::Gone => {
                    tracing::error!(
                        vrf = %target.vrf,
                        iface = %target.iface,
                        attached_ifindex = target.attached,
                        current_ifindex = ?current,
                        "the hooks on this interface detached; exiting so the supervisor re-runs the attach"
                    );
                    if let Err(err) = publish_hook_state(&state_path, &targets, false) {
                        tracing::error!(%err, "cannot publish the detached hook verdict");
                    }
                    return Err(anyhow!(
                        "the hooks on {} (VRF {}) detached: attached at ifindex {}, now {current:?}; exiting so Restart=always re-attaches",
                        target.iface,
                        target.vrf,
                        target.attached
                    ));
                }
            }
        }
        publish_hook_state(&state_path, &targets, true)?;
    }
}

/// The select branch for the watchdog; with the watchdog disabled this pends
/// forever, so a disabled watchdog never wins the select.
async fn hook_watch_outcome(handle: Option<tokio::task::JoinHandle<Result<()>>>) -> Result<()> {
    match handle {
        Some(handle) => handle.await.context("the hook watchdog task panicked")?,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan_for(raw: &str, ifaces: &[&str]) -> crate::vrf::AttachPlan {
        let table = VrfTable::parse(raw).expect("the table parses");
        let path = Path::new("/etc/flowspec/vrf-table.json");
        let list: Vec<String> = ifaces.iter().map(|iface| (*iface).to_owned()).collect();
        vrf::build_attach_plan(&list, Some((path, &table))).expect("the plan builds")
    }

    // F080-12: every SAFI-133 adapter path addresses `default` by name, so the
    // load list carries it even when the table maps no interface to it.
    #[test]
    fn the_default_instance_is_loaded_without_an_interface_mapping() {
        let plan = plan_for(
            r#"{"ifaces": [{"iface": "fs-e", "vrf": "blue"}]}"#,
            &["fs-e"],
        );
        assert_eq!(
            load_order(&plan),
            vec!["blue".to_owned(), DEFAULT_VRF.to_owned()],
            "byte order, with `default` present and no interface behind it"
        );
    }

    #[test]
    fn a_table_that_maps_default_loads_it_once() {
        let plan = plan_for(
            r#"{"ifaces": [
                {"iface": "fs-a", "vrf": "default"},
                {"iface": "fs-e", "vrf": "blue"}
            ]}"#,
            &["fs-a", "fs-e"],
        );
        assert_eq!(
            load_order(&plan),
            vec!["blue".to_owned(), DEFAULT_VRF.to_owned()]
        );
    }

    // The watchdog's decision function: the whole liveness feature hangs on
    // these three classifications (F080-32).
    #[test]
    fn the_ifindex_the_hooks_were_attached_to_reads_as_enforced() {
        assert_eq!(decide_hook(5, Some(5)), HookDecision::Enforced);
    }

    #[test]
    fn a_new_ifindex_decides_the_attach_path_must_run_again() {
        assert_eq!(decide_hook(5, Some(9)), HookDecision::Reattach);
    }

    #[test]
    fn a_gone_interface_decides_the_exit_signal() {
        assert_eq!(decide_hook(5, None), HookDecision::Gone);
    }

    #[test]
    fn the_published_state_carries_one_row_per_watched_interface() {
        let targets = vec![
            HookTarget {
                vrf: "default".to_owned(),
                iface: "fs-a".to_owned(),
                attached: 3,
            },
            HookTarget {
                vrf: "blue".to_owned(),
                iface: "fs-e".to_owned(),
                attached: 7,
            },
        ];
        let rows = hook_state_rows(&targets, false);
        assert_eq!(rows.len(), 2);
        let parsed: serde_json::Value =
            serde_json::from_slice(&hook_state_bytes(&rows)).expect("the state serializes");
        let hooks = parsed.as_array().expect("the state is an array");
        assert_eq!(hooks.len(), 2);
        assert_eq!(hooks[0]["vrf"], "default");
        assert_eq!(hooks[0]["iface"], "fs-a");
        assert_eq!(hooks[0]["attached"], false);
        assert_eq!(hooks[1]["vrf"], "blue");
        assert_eq!(hooks[1]["iface"], "fs-e");
        assert_eq!(hooks[1]["attached"], false);
    }

    #[test]
    fn the_state_file_is_published_whole_for_the_polling_reader() {
        let dir = std::env::temp_dir().join(format!(
            "flowspec-hook-watch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("the clock runs")
                .as_nanos(),
        ));
        std::fs::create_dir_all(&dir).expect("the temp directory is created");
        let path = dir.join("hooks.json");
        let targets = vec![HookTarget {
            vrf: "default".to_owned(),
            iface: "fs-a".to_owned(),
            attached: 3,
        }];
        publish_hook_state(&path, &targets, true).expect("the state publishes");
        let bytes = std::fs::read(&path).expect("the state file exists after the publish");
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("a whole file");
        assert_eq!(parsed[0]["attached"], true);
        assert!(
            !dir.join("hooks.tmp").exists(),
            "the temp file is gone after the rename"
        );
        std::fs::remove_dir_all(&dir).expect("the temp directory is removed");
    }
}
