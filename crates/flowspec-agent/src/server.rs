use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use bytes::BytesMut;
use flowspec_common::proto::{Request, Response, SAFI_FLOW_SPEC_VPN};
use flowspec_common::vrf::{VrfTable, DEFAULT_VRF};
use flowspec_common::wire::Rd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

use crate::convert::{prepare_rule, PreparedRule};
use crate::store::{Clock, FibBackend, RuleStore, StagedSnapshot, StoreError};

const MAX_REQUEST_LINE: usize = 1 << 20;
const MAX_CONNECTIONS: usize = 64;
/// How often a publication request gives the lock back because another
/// commit flipped the ACTIVE buffer while it was waiting. Each retry only
/// waits for the grace that the other commit restarted.
const MAX_PUBLISH_LOCK_RETRIES: usize = 64;

pub(crate) type SharedStore<B, C> = Arc<Mutex<RuleStore<B, C>>>;

/// A refusal on its way out of the router. `Response` carries several optional
/// payloads, so it travels boxed rather than by value in every `Result` here.
type Refused = Box<Response>;

/// Every VRF instance the agent serves, keyed by name, plus the RD-to-VRF
/// mapping a SAFI-134 rule resolves its instance through.
///
/// One control socket serves all of them and a request locks only its target
/// instance: a publication holds its lock across the retired-buffer grace, so
/// a shared lock would serialize a commit in one VRF with a dump in another.
pub(crate) struct Router<B: FibBackend, C: Clock> {
    stores: BTreeMap<String, SharedStore<B, C>>,
    /// The mapping file the table is re-read from when a VPN rule is staged
    /// (None: the agent was started without `--vrf-table`).
    table_path: Option<PathBuf>,
    /// The mapping in effect; a file that no longer parses keeps the previous
    /// one instead of refusing every RD the deployment already maps.
    table: std::sync::Mutex<VrfTable>,
}

impl<B: FibBackend, C: Clock> Router<B, C> {
    pub(crate) fn new(
        stores: BTreeMap<String, SharedStore<B, C>>,
        table: Option<(PathBuf, VrfTable)>,
    ) -> Self {
        let (table_path, table) = match table {
            Some((path, table)) => (Some(path), table),
            None => (None, VrfTable::default()),
        };
        Self {
            stores,
            table_path,
            table: std::sync::Mutex::new(table),
        }
    }

    /// The instance names this agent serves, in byte order.
    pub(crate) fn names(&self) -> Vec<String> {
        self.stores.keys().cloned().collect()
    }

    fn store(&self, vrf: &str) -> Result<SharedStore<B, C>, Refused> {
        self.stores
            .get(vrf)
            .cloned()
            .ok_or_else(|| Box::new(unknown_vrf(vrf, &self.names())))
    }

    /// The VRF a request names; absent means `default`.
    fn named(&self, name: Option<&str>) -> Result<String, Refused> {
        let name = name.unwrap_or(DEFAULT_VRF);
        if self.stores.contains_key(name) {
            Ok(name.to_owned())
        } else {
            Err(Box::new(unknown_vrf(name, &self.names())))
        }
    }

    /// The VRF the mapping assigns `rd` to, after re-reading the file.
    fn mapped(&self, rd: Rd) -> Result<String, Refused> {
        let table = self.refresh_table();
        match table.vrf_for_rd(rd) {
            Some(name) => Ok(name.to_owned()),
            None => Err(Box::new(Response::err(
                "vpn_rd_unmapped",
                match &self.table_path {
                    Some(path) => format!(
                        "the VPN Flow Spec's route distinguisher {rd} is not mapped to a VRF in {}",
                        path.display()
                    ),
                    None => format!(
                        "the VPN Flow Spec's route distinguisher {rd} is not mapped to a VRF; the agent runs without --vrf-table"
                    ),
                },
            ))),
        }
    }

    /// Re-read the operator's mapping. Only a VPN rule staging reaches this,
    /// so an out-of-band edit takes effect at the next such rule (the redirect
    /// table's cadence at its commits).
    fn refresh_table(&self) -> VrfTable {
        let mut table = self.table.lock().expect("the VRF table lock");
        let Some(path) = self.table_path.as_ref() else {
            return table.clone();
        };
        match VrfTable::load(path) {
            Ok(fresh) => *table = fresh,
            Err(err) => tracing::warn!(
                %err,
                path = %path.display(),
                "keeping the previous VRF table; fix the file for the next VPN rule"
            ),
        }
        table.clone()
    }

    /// Resolve a request to its instance and its work. Every refusal happens
    /// here, before any store is touched.
    fn route(&self, request: Request) -> Result<Route<B, C>, Refused> {
        match request {
            Request::AddRule { rule, vrf, commit } => {
                if vrf.is_some() && rule.safi() == SAFI_FLOW_SPEC_VPN {
                    return Err(Box::new(Response::err(
                        "invalid_rule",
                        "a SAFI-134 rule names its VRF through its route distinguisher, so it must not carry vrf as well",
                    )));
                }
                let prepared = prepare_rule(&rule)
                    .map_err(|err| Box::new(Response::err("invalid_rule", err.to_string())))?;
                let name = match prepared.rd {
                    Some(rd) => self.mapped(rd)?,
                    None => self.named(vrf.as_deref())?,
                };
                Ok(Route {
                    store: self.store(&name)?,
                    name,
                    op: Op::Add { prepared, commit },
                })
            }
            other => {
                let name = self.named(other.vrf())?;
                Ok(Route {
                    store: self.store(&name)?,
                    name,
                    op: Op::Admin(other),
                })
            }
        }
    }
}

/// One request resolved to the instance that serves it.
struct Route<B: FibBackend, C: Clock> {
    store: SharedStore<B, C>,
    /// The resolved instance name, which every reply scoped to it carries.
    name: String,
    op: Op,
}

/// What a resolved request asks the target instance to do.
enum Op {
    /// A validated rule to stage, and whether to publish it right away.
    Add {
        prepared: PreparedRule,
        commit: bool,
    },
    /// An administrative request scoped to the instance.
    Admin(Request),
}

impl Op {
    /// Whether the operation can flip the instance's ACTIVE buffer.
    fn publishes(&self) -> bool {
        match self {
            Self::Add { commit, .. } => *commit,
            Self::Admin(request) => publishes(request),
        }
    }
}

fn unknown_vrf(name: &str, served: &[String]) -> Response {
    Response::err(
        "unknown_vrf",
        format!(
            "no VRF instance named {name:?}; this agent serves: {}",
            served.join(", ")
        ),
    )
}

/// Read budgets of one control connection. Without them 64 silent clients
/// hold every connection permit and the accept loop parks forever.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timeouts {
    /// Longest wait for the first byte of a new request.
    pub(crate) idle: Duration,
    /// Longest wait to complete a line that has already started arriving.
    pub(crate) partial: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(30),
            partial: Duration::from_secs(5),
        }
    }
}

pub(crate) async fn serve<B, C>(router: Arc<Router<B, C>>, socket: PathBuf) -> Result<()>
where
    B: FibBackend + 'static,
    C: Clock + 'static,
{
    let listener = bind(&socket).await?;
    let guard = SocketFileGuard::new(socket);
    let outcome = serve_on(listener, router).await;
    drop(guard);
    outcome
}

async fn bind(socket: &Path) -> Result<UnixListener> {
    if let Some(parent) = socket.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("creating {}", parent.display()))?;
        }
    }
    match UnixStream::connect(socket).await {
        Ok(_stream) => {
            return Err(anyhow!(
                "another agent is already listening on {}",
                socket.display()
            ))
        }
        // a stale socket file from a crashed agent refuses connections; a
        // missing one is just the first boot. Any other failure (busy
        // listener, permissions) means the path must be left alone —
        // unlinking it would cut a live agent off its clients
        Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("checking {}", socket.display()));
        }
    }
    match tokio::fs::remove_file(socket).await {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("removing {}", socket.display()));
        }
    }

    let listener =
        UnixListener::bind(socket).with_context(|| format!("binding {}", socket.display()))?;
    restrict_permissions(socket)?;
    tracing::info!(socket = %socket.display(), "control server listening");
    Ok(listener)
}

fn restrict_permissions(socket: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o660))
        .with_context(|| format!("setting mode 0660 on {}", socket.display()))
}

/// Removes the control socket file however the server stops: an accept-loop
/// failure, a task abort, or daemon shutdown. It is armed only after `bind`
/// succeeded, so the "another agent is listening" path never unlinks a live
/// agent's socket.
struct SocketFileGuard {
    socket: PathBuf,
}

impl SocketFileGuard {
    fn new(socket: PathBuf) -> Self {
        Self { socket }
    }
}

impl Drop for SocketFileGuard {
    fn drop(&mut self) {
        match std::fs::remove_file(&self.socket) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(%err, socket = %self.socket.display(), "cannot remove the control socket");
            }
        }
    }
}

async fn serve_on<B, C>(listener: UnixListener, router: Arc<Router<B, C>>) -> Result<()>
where
    B: FibBackend + 'static,
    C: Clock + 'static,
{
    serve_on_with(listener, router, Timeouts::default()).await
}

async fn serve_on_with<B, C>(
    listener: UnixListener,
    router: Arc<Router<B, C>>,
    timeouts: Timeouts,
) -> Result<()>
where
    B: FibBackend + 'static,
    C: Clock + 'static,
{
    // a bound on concurrent control connections: each connection parks a
    // task and a read buffer, and the socket is local-root-only anyway
    let permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, _address) = match listener.accept().await {
            Ok(pair) => pair,
            // an accept error on the control socket is transient (descriptor
            // or memory exhaustion, a client that vanished before accept, an
            // interrupted syscall). Closing the daemon over it would take the
            // only control path of every installed rule down.
            Err(err) => {
                let backoff = accept_retry_delay(&err);
                tracing::warn!(
                    %err,
                    backoff_ms = backoff.as_millis(),
                    "accepting a control connection failed; retrying"
                );
                tokio::time::sleep(backoff).await;
                continue;
            }
        };
        let Ok(permit) = permits.clone().acquire_owned().await else {
            continue;
        };
        let router = Arc::clone(&router);
        tokio::spawn(async move {
            if let Err(err) = serve_connection(stream, router, timeouts).await {
                tracing::debug!(%err, "control connection closed");
            }
            drop(permit);
        });
    }
}

/// Descriptor or memory exhaustion needs room for the load to drain before
/// the next accept; anything else just must not spin.
fn accept_retry_delay(err: &io::Error) -> Duration {
    match err.raw_os_error() {
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM) => {
            Duration::from_millis(50)
        }
        _ => Duration::from_millis(1),
    }
}

async fn serve_connection<B, C>(
    mut stream: UnixStream,
    router: Arc<Router<B, C>>,
    timeouts: Timeouts,
) -> Result<()>
where
    B: FibBackend + 'static,
    C: Clock + 'static,
{
    let mut buffer = BytesMut::with_capacity(4096);
    loop {
        let budget = if buffer.is_empty() {
            timeouts.idle
        } else {
            timeouts.partial
        };
        let read = match tokio::time::timeout(budget, stream.read_buf(&mut buffer)).await {
            Ok(read) => read.context("reading a control request")?,
            Err(_elapsed) => {
                tracing::debug!(
                    budget_ms = budget.as_millis(),
                    "closing a control connection that stopped sending"
                );
                return Ok(());
            }
        };
        if read == 0 {
            return Ok(());
        }
        while let Some(newline) = buffer.iter().position(|byte| *byte == b'\n') {
            let mut line = buffer.split_to(newline + 1);
            line.truncate(newline);
            if line.last() == Some(&b'\r') {
                line.truncate(line.len() - 1);
            }
            if line.len() > MAX_REQUEST_LINE {
                let response = Response::err(
                    "bad_request",
                    format!("request line exceeds {MAX_REQUEST_LINE} bytes"),
                );
                write_response(&mut stream, &response).await?;
                return Ok(());
            }
            let response = handle_line(&router, &line).await;
            write_response(&mut stream, &response).await?;
        }
        if buffer.len() > MAX_REQUEST_LINE {
            let response = Response::err(
                "bad_request",
                format!("request line exceeds {MAX_REQUEST_LINE} bytes"),
            );
            write_response(&mut stream, &response).await?;
            return Ok(());
        }
    }
}

async fn write_response(stream: &mut UnixStream, response: &Response) -> Result<()> {
    let mut line = serde_json::to_vec(response).context("encoding the response")?;
    line.push(b'\n');
    stream
        .write_all(&line)
        .await
        .context("writing the response")
}

async fn handle_line<B, C>(router: &Router<B, C>, line: &[u8]) -> Response
where
    B: FibBackend,
    C: Clock,
{
    let request: Request = match serde_json::from_slice(line) {
        Ok(request) => request,
        Err(err) => return Response::err("bad_request", format!("not a control request: {err}")),
    };
    let Route { store, name, op } = match router.route(request) {
        Ok(route) => route,
        Err(response) => return *response,
    };
    if op.publishes() {
        return handle_publication(&store, op, &name).await;
    }
    let mut store = store.lock().await;
    handle(&mut store, op, &name).await
}

/// Whether the request can flip the ACTIVE buffer, i.e. whether it has to
/// wait out the retired-buffer grace before it takes the store lock.
fn publishes(request: &Request) -> bool {
    match request {
        Request::AddRule { commit, .. }
        | Request::DelRule { commit, .. }
        | Request::Flush { commit, .. } => *commit,
        Request::Commit { .. } => true,
        Request::Dump { .. } | Request::Stats { .. } => false,
    }
}

/// A publication waits for the grace BEFORE it takes the store lock and
/// re-checks under the lock, so the sleep never blocks dump/stats/add/del.
/// If another commit flipped while it waited, the lock is handed back and the
/// wait resumed; the staging mutation happens once, in the iteration whose
/// lock is taken with the grace already elapsed.
async fn handle_publication<B, C>(store: &SharedStore<B, C>, op: Op, vrf: &str) -> Response
where
    B: FibBackend,
    C: Clock,
{
    for _ in 0..MAX_PUBLISH_LOCK_RETRIES {
        let gate = store.lock().await.grace_gate();
        if let Some(wait) = gate.remaining() {
            tracing::debug!(
                vrf,
                wait_ms = wait.as_millis(),
                "waiting out the retired-buffer grace"
            );
            gate.wait(wait).await;
        }
        let mut store = store.lock().await;
        if store.grace_remaining().is_some() {
            continue;
        }
        return handle(&mut store, op, vrf).await;
    }
    // pathological commit churn: publish anyway; `commit` then waits the
    // residual under the lock (never more than one grace period)
    let mut store = store.lock().await;
    handle(&mut store, op, vrf).await
}

async fn commit_response<B, C>(store: &mut RuleStore<B, C>, vrf: &str) -> Response
where
    B: FibBackend,
    C: Clock,
{
    match store.commit().await {
        Ok(rules) => {
            tracing::info!(vrf, rules, "commit");
            ok()
        }
        Err(err) => Response::err(err.code(), err.to_string()),
    }
}

/// Publish the staged set; on failure restore `before`. A commit that returns
/// an error published nothing, so the staged set must go back to where it was
/// (a retried `del_rule` would otherwise answer `unknown_rule`).
async fn commit_or_rollback<B, C>(
    store: &mut RuleStore<B, C>,
    before: StagedSnapshot,
    vrf: &str,
) -> Response
where
    B: FibBackend,
    C: Clock,
{
    match store.commit().await {
        Ok(rules) => {
            tracing::info!(vrf, rules, "commit");
            ok()
        }
        Err(err) => {
            store.restore(before);
            Response::err(err.code(), err.to_string())
        }
    }
}

fn ok() -> Response {
    Response {
        ok: true,
        ..Default::default()
    }
}

async fn handle<B, C>(store: &mut RuleStore<B, C>, op: Op, vrf: &str) -> Response
where
    B: FibBackend,
    C: Clock,
{
    match op {
        Op::Add { prepared, commit } => {
            let before = store.snapshot();
            match store.stage(prepared) {
                Ok(rule_id) => {
                    if !commit {
                        return Response::ok_with_rule_id(rule_id);
                    }
                    match store.commit().await {
                        Ok(rules) => {
                            tracing::info!(vrf, rule_id, rules, "add_rule committed");
                            Response::ok_with_rule_id(rule_id)
                        }
                        Err(err) => {
                            // the failed commit must not leave the rule in the
                            // staging set: a client retry would add it a second
                            // time and jam the capacity-limited table
                            store.restore(before);
                            let mut response = Response::err(err.code(), err.to_string());
                            response.rule_id = Some(rule_id);
                            response
                        }
                    }
                }
                Err(err) => {
                    let mut response = Response::err(err.code(), err.to_string());
                    // a duplicate names the rule that already holds the
                    // policy, so a second RD mapped to the same VRF can bind
                    // to it instead of retrying forever
                    if let StoreError::Duplicate(rule_id) = err {
                        response.rule_id = Some(rule_id);
                    }
                    response
                }
            }
        }
        Op::Admin(request) => match request {
            Request::DelRule {
                rule_id, commit, ..
            } => {
                let before = store.snapshot();
                match store.del_rule(rule_id) {
                    Ok(()) => {
                        if !commit {
                            return ok();
                        }
                        commit_or_rollback(store, before, vrf).await
                    }
                    Err(err) => Response::err(err.code(), err.to_string()),
                }
            }
            Request::Flush { commit, .. } => {
                let before = store.snapshot();
                store.flush();
                if !commit {
                    return ok();
                }
                commit_or_rollback(store, before, vrf).await
            }
            Request::Commit { .. } => commit_response(store, vrf).await,
            Request::Dump { .. } => {
                let (mut rules, active) = store.dump();
                for rule in &mut rules {
                    rule.vrf = vrf.to_owned();
                }
                Response {
                    ok: true,
                    rules: Some(rules),
                    active: Some(active),
                    ..Default::default()
                }
            }
            Request::Stats { .. } => match store.stats() {
                Ok(snapshot) => Response {
                    ok: true,
                    stats: Some(snapshot.per_rule),
                    global: Some(snapshot.global),
                    contain: Some(snapshot.contain),
                    ..Default::default()
                },
                Err(err) => Response::err(err.code(), err.to_string()),
            },
            // routed to Op::Add by `Router::route`
            Request::AddRule { .. } => Response::err(
                "bad_request",
                "an add_rule request reached the administrative path",
            ),
        },
    }
}

#[cfg(test)]
mod tests;
