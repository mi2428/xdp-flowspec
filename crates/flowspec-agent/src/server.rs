use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use bytes::{Bytes, BytesMut};
use flowspec_common::proto::{
    ContainStatsJson, Request, Response, RuleStatsJson, SAFI_FLOW_SPEC_VPN,
};
use flowspec_common::vrf::{VrfTable, DEFAULT_VRF};
use flowspec_common::wire::Rd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

use crate::convert::{invalid, prepare_rule, PreparedRule};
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
    /// Test seam: one request panics at routing time, so the per-request
    /// containment boundary is proved with a real handler panic.
    #[cfg(test)]
    panic_next: std::sync::atomic::AtomicBool,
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
            #[cfg(test)]
            panic_next: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The instance names this agent serves, in byte order.
    pub(crate) fn names(&self) -> Vec<String> {
        self.stores.keys().cloned().collect()
    }

    /// The mapping in effect, without re-reading the file: an administrative
    /// request is checked against the table the staged rules were resolved
    /// through, and only a VPN staging re-reads it.
    fn table_snapshot(&self) -> VrfTable {
        self.table_lock().clone()
    }

    /// The table guard, recovered from a poisoned lock instead of re-panicking.
    ///
    /// The table is two vectors that are only ever replaced as a whole (a
    /// refresh assigns a fully parsed table under the lock), so the value
    /// behind a poisoned lock is still a whole table. Re-panicking here is
    /// what let one panic wedge every later control request while the
    /// process kept enforcing the last published set.
    fn table_lock(&self) -> std::sync::MutexGuard<'_, VrfTable> {
        self.table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The instance that holds `rule_id`: one instance, none, or several (rule
    /// ids are instance-local, so a bare id can name different rules).
    async fn holder(&self, rule_id: u32) -> Holder {
        let mut holders = Vec::new();
        for (name, store) in &self.stores {
            if store.lock().await.holds(rule_id) {
                holders.push(name.clone());
            }
        }
        match holders.len() {
            0 => Holder::None,
            1 => Holder::One(
                holders
                    .pop()
                    .expect("one holder was collected a line above"),
            ),
            _ => Holder::Many(holders),
        }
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
    async fn mapped(&self, rd: Rd) -> Result<String, Refused> {
        let table = self.refresh_table().await;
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

    /// Re-read the operator's mapping on the blocking pool. Only a VPN rule
    /// staging reaches this, so an out-of-band edit takes effect at the next
    /// such rule (the redirect table's cadence at its commits).
    ///
    /// The read is a `std::fs` read of a path an operator points at an
    /// arbitrary mount, and it used to run inline on a tokio worker under the
    /// table lock (0.7.0 control F8). A stalled mount therefore parked the
    /// runtime and held the lock across the wait. It now runs on the blocking
    /// pool, and the table lock is taken only to install the parsed result, so
    /// a stalled mount costs one blocking thread while the other instances and
    /// requests keep being served (the redirect table's fix, same shape).
    async fn refresh_table(&self) -> VrfTable {
        let Some(path) = self.table_path.clone() else {
            return self.table_snapshot();
        };
        let loaded = tokio::task::spawn_blocking({
            let path = path.clone();
            move || VrfTable::load(&path)
        })
        .await;
        // The lock is taken only after the read returns, never across it: a
        // request that snapshots the table must not wait behind a stalled read.
        let mut table = self.table_lock();
        match loaded {
            Ok(Ok(fresh)) => *table = fresh,
            Ok(Err(err)) => tracing::warn!(
                %err,
                path = %path.display(),
                "keeping the previous VRF table; fix the file for the next VPN rule"
            ),
            // The blocking task panicked; the table file is still the previous
            // one, which is the same outcome as a failed parse.
            Err(err) => tracing::warn!(
                %err,
                path = %path.display(),
                "the VRF table read did not complete; keeping the previous table"
            ),
        }
        table.clone()
    }

    /// Resolve a request to its instance and its work. Every refusal happens
    /// here, before any store is touched.
    async fn route(&self, request: Request) -> Result<Route<B, C>, Refused> {
        #[cfg(test)]
        {
            // Test seam: a handler panic the containment boundary must survive.
            if self
                .panic_next
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                panic!("injected control-request panic");
            }
        }
        // The `rd` selector names an instance through the operator's mapping,
        // so a client that holds the route distinguisher (the BGP adapter) can
        // address the instance its VPN rule landed in without re-deriving it.
        let rd = match request.rd() {
            Some(text) => {
                Some(parse_rd(text).map_err(|err| Box::new(Response::err("invalid_rule", err)))?)
            }
            None => None,
        };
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
                    Some(rd) => self.mapped(rd).await?,
                    None => self.named(vrf.as_deref())?,
                };
                Ok(Route {
                    store: self.store(&name)?,
                    name,
                    table: self.table_snapshot(),
                    op: Op::Add { prepared, commit },
                })
            }
            other => {
                // An explicit instance wins, and `rd` then only narrows the
                // operation (the coverage a del addresses). A withdrawal after
                // an RD remap must reach the instance the rule was installed
                // in, which the current mapping no longer names.
                let name = match (other.vrf().map(str::to_owned), rd) {
                    (Some(vrf), _) => self.named(Some(&vrf))?,
                    (None, Some(rd)) => self.mapped(rd).await?,
                    (None, None) => self.named(None)?,
                };
                Ok(Route {
                    store: self.store(&name)?,
                    name,
                    table: self.table_snapshot(),
                    op: Op::Admin(other),
                })
            }
        }
    }
}

/// Who holds a rule id, when the request names no instance.
enum Holder {
    One(String),
    None,
    Many(Vec<String>),
}

/// Parse the protocol's route-distinguisher text. The bare forms are
/// `asn:assigned` (a 2-octet AS when it fits one, else a 4-octet AS) and
/// `a.b.c.d:assigned`; the typed forms `as2:`, `as4:` and `ipv4:` state the
/// RFC 4364 §4.2 type explicitly, which is the only way to write a 4-octet AS
/// below 65536 unambiguously.
fn parse_rd(text: &str) -> Result<Rd, String> {
    let unparsable = || {
        format!(
            "route distinguisher {text:?} is not asn:assigned, a.b.c.d:assigned, or a typed as2:/as4:/ipv4: form"
        )
    };
    let (kind, body) = match text.split_once(':') {
        Some((kind @ ("as2" | "as4" | "ipv4"), rest)) => (Some(kind), rest),
        _ => (None, text),
    };
    let (left, assigned) = body.rsplit_once(':').ok_or_else(unparsable)?;
    let assigned: u32 = assigned.parse().map_err(|_| unparsable())?;
    let two_octet_as = |asn: u32| {
        u16::try_from(asn)
            .map(|asn| Rd::As2 { asn, assigned })
            .map_err(|_| unparsable())
    };
    match kind {
        Some("ipv4") => {
            let addr: std::net::Ipv4Addr = left.parse().map_err(|_| unparsable())?;
            Ok(Rd::Ipv4 {
                addr: addr.octets(),
                assigned: u16::try_from(assigned).map_err(|_| unparsable())?,
            })
        }
        Some("as4") => Ok(Rd::As4 {
            asn: left.parse().map_err(|_| unparsable())?,
            assigned: u16::try_from(assigned).map_err(|_| unparsable())?,
        }),
        Some(_) => two_octet_as(left.parse().map_err(|_| unparsable())?),
        None => match left.parse::<std::net::Ipv4Addr>() {
            Ok(addr) => Ok(Rd::Ipv4 {
                addr: addr.octets(),
                assigned: u16::try_from(assigned).map_err(|_| unparsable())?,
            }),
            Err(_) => {
                let asn: u32 = left.parse().map_err(|_| unparsable())?;
                if asn <= u32::from(u16::MAX) {
                    two_octet_as(asn)
                } else {
                    Ok(Rd::As4 {
                        asn,
                        assigned: u16::try_from(assigned).map_err(|_| unparsable())?,
                    })
                }
            }
        },
    }
}

/// One request resolved to the instance that serves it.
struct Route<B: FibBackend, C: Clock> {
    store: SharedStore<B, C>,
    /// The resolved instance name, which every reply scoped to it carries.
    name: String,
    /// The VRF table in effect, so a del can refuse to drop an RD it still
    /// maps without re-reading the file.
    table: VrfTable,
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
    // Each accepted connection is numbered, so the rules it stages carry the
    // client that staged them: a staged discard then reaches only its own
    // connection's rules by default, and a dump prints whose pending work a
    // rule is. A u64 counter cannot be exhausted in a process's lifetime.
    let mut clients: u64 = 0;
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
        clients += 1;
        let client = clients;
        let router = Arc::clone(&router);
        tokio::spawn(async move {
            if let Err(err) = serve_connection(stream, router, timeouts, client).await {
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
    client: u64,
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
            let response = handle_line_contained(Arc::clone(&router), line.freeze(), client).await;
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

/// Serve one request line behind a panic boundary.
///
/// The request body runs in its own task, where the runtime's own
/// `catch_unwind` turns a handler panic into a `JoinError`: the connection
/// answers a generic error and reads the next request instead of dying with
/// the handler. The panic is logged with the operation that carried it.
async fn handle_line_contained<B, C>(
    router: Arc<Router<B, C>>,
    line: Bytes,
    client: u64,
) -> Response
where
    B: FibBackend + 'static,
    C: Clock + 'static,
{
    let request: Request = match serde_json::from_slice(&line) {
        Ok(request) => request,
        Err(err) => return Response::err("bad_request", format!("not a control request: {err}")),
    };
    let op = op_name(&request);
    match tokio::spawn(async move { handle_request(&router, request, client).await }).await {
        Ok(response) => response,
        Err(err) if err.is_panic() => {
            let payload = err.into_panic();
            tracing::error!(
                op,
                panic = panic_message(payload.as_ref()),
                "a control request handler panicked; the connection keeps serving"
            );
            Response::err(
                "internal_error",
                format!("the {op} handler panicked; the server is still serving"),
            )
        }
        Err(err) => {
            tracing::warn!(op, %err, "a control request handler was cancelled");
            Response::err(
                "internal_error",
                format!("the {op} handler did not finish; the server is still serving"),
            )
        }
    }
}

/// The protocol's own name for a request, so a containment log names the
/// operation rather than only the panic payload.
fn op_name(request: &Request) -> &'static str {
    match request {
        Request::AddRule { .. } => "add_rule",
        Request::DelRule { .. } => "del_rule",
        Request::Flush { .. } => "flush",
        Request::Commit { .. } => "commit",
        Request::Dump { .. } => "dump",
        Request::Stats { .. } => "stats",
    }
}

/// The text a panic carried, for the containment log.
fn panic_message(payload: &(dyn std::any::Any + Send)) -> &str {
    if let Some(message) = payload.downcast_ref::<&str>() {
        message
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.as_str()
    } else {
        "a non-string panic payload"
    }
}

async fn handle_request<B, C>(router: &Router<B, C>, request: Request, client: u64) -> Response
where
    B: FibBackend,
    C: Clock,
{
    if request.all() {
        return handle_all(router, request).await;
    }
    // A del that names neither an instance nor an RD cannot prove whose rule it
    // means: rule ids are instance-local, so deleting `default`'s id 3 while the
    // rule the operator meant is `blue`'s id 3 is exactly how the wrong policy
    // used to disappear. Resolve the sole holder, and refuse an id two
    // instances answer to instead of guessing.
    let request = match request {
        Request::DelRule {
            rule_id,
            vrf: None,
            rd: None,
            force,
            commit,
        } => match router.holder(rule_id).await {
            Holder::One(name) => Request::DelRule {
                rule_id,
                vrf: Some(name),
                rd: None,
                force,
                commit,
            },
            Holder::None => {
                return Response::err(
                    "unknown_rule",
                    format!(
                        "no instance this agent serves holds rule {rule_id}: {}",
                        router.names().join(", ")
                    ),
                )
            }
            Holder::Many(names) => {
                return Response::err(
                    "ambiguous_rule",
                    format!(
                        "rule {rule_id} exists in {}; name the instance with --vrf, or the rule's route distinguisher with --rd",
                        names.join(" and ")
                    ),
                )
            }
        },
        other => other,
    };
    let Route {
        store,
        name,
        table,
        op,
    } = match router.route(request).await {
        Ok(route) => route,
        Err(response) => return *response,
    };
    if op.publishes() {
        return handle_publication(&store, op, &name, &table, client).await;
    }
    let mut store = store.lock().await;
    handle(&mut store, op, &name, &table, client).await
}

/// The all-instances form: one answer covering every instance the agent
/// serves, so an operator (or the adapter's startup sweep) sees the whole plan
/// instead of reconstructing it from eight replies. Every row names its
/// instance, and no single `active` flag is reported because the instances may
/// disagree.
async fn handle_all<B, C>(router: &Router<B, C>, request: Request) -> Response
where
    B: FibBackend,
    C: Clock,
{
    let names = router.names();
    match request {
        Request::Dump { .. } => {
            let mut rules = Vec::new();
            let mut staged = Vec::new();
            for name in names {
                let Ok(store) = router.store(&name) else {
                    continue;
                };
                let store = store.lock().await;
                let (mut published, _) = store.dump();
                for row in &mut published {
                    row.vrf = name.clone();
                }
                rules.extend(published);
                for mut row in store.pending() {
                    row.vrf = name.clone();
                    staged.push(row);
                }
            }
            Response {
                ok: true,
                rules: Some(rules),
                staged: Some(staged),
                ..Default::default()
            }
        }
        Request::Stats { .. } => {
            let mut stats = Vec::new();
            let mut global = RuleStatsJson::default();
            let mut contain = ContainStatsJson::default();
            for name in names {
                let Ok(store) = router.store(&name) else {
                    continue;
                };
                let mut store = store.lock().await;
                let snapshot = match store.stats() {
                    Ok(snapshot) => snapshot,
                    Err(err) => return Response::err(err.code(), err.to_string()),
                };
                for mut row in snapshot.per_rule {
                    row.vrf = name.clone();
                    stats.push(row);
                }
                accumulate(&mut global, &snapshot.global);
                contain.capped += snapshot.contain.capped;
                contain.fallbacks += snapshot.contain.fallbacks;
                contain.candidates += snapshot.contain.candidates;
            }
            Response {
                ok: true,
                stats: Some(stats),
                global: Some(global),
                contain: Some(contain),
                ..Default::default()
            }
        }
        _ => Response::err(
            "bad_request",
            "the all-instances form is defined for dump and stats only",
        ),
    }
}

fn accumulate(total: &mut RuleStatsJson, row: &RuleStatsJson) {
    total.matched += row.matched;
    total.passed += row.passed;
    total.sampled += row.sampled;
    total.dropped += row.dropped;
    total.marked += row.marked;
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
async fn handle_publication<B, C>(
    store: &SharedStore<B, C>,
    op: Op,
    vrf: &str,
    table: &VrfTable,
    client: u64,
) -> Response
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
        return handle(&mut store, op, vrf, table, client).await;
    }
    // pathological commit churn: publish anyway; `commit` then waits the
    // residual under the lock (never more than one grace period)
    let mut store = store.lock().await;
    handle(&mut store, op, vrf, table, client).await
}

async fn commit_response<B, C>(store: &mut RuleStore<B, C>, vrf: &str) -> Response
where
    B: FibBackend,
    C: Clock,
{
    match store.commit().await {
        Ok(outcome) => {
            tracing::info!(
                vrf,
                published = outcome.published,
                skipped = outcome.skipped.len(),
                "commit"
            );
            ok_with_skipped(outcome.skipped)
        }
        Err(err) => Response::err(err.code(), err.to_string()),
    }
}

/// A commit that reached the data plane: `ok`, plus the ids it had to leave
/// staged (a pending redirect without a table entry) so a client can tell a
/// full publication from a partial one.
fn ok_with_skipped(skipped: Vec<u32>) -> Response {
    Response {
        ok: true,
        skipped: (!skipped.is_empty()).then_some(skipped),
        ..Default::default()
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
        Ok(outcome) => {
            tracing::info!(
                vrf,
                published = outcome.published,
                skipped = outcome.skipped.len(),
                "commit"
            );
            ok_with_skipped(outcome.skipped)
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

/// Delete a rule the request named by id alone. A rule that enforces several
/// route distinguishers is one policy for several VPNs, and deleting it takes
/// enforcement away from every one of them; when the VRF table still maps such
/// RDs, the delete has to say which one it means (`--rd`) or carry `force`.
fn del_with_coverage<B, C>(
    store: &mut RuleStore<B, C>,
    rule_id: u32,
    force: bool,
    vrf: &str,
    table: &VrfTable,
) -> Result<(), StoreError>
where
    B: FibBackend,
    C: Clock,
{
    let mapped: Vec<Rd> = store
        .rule_rds(rule_id)
        .unwrap_or_default()
        .into_iter()
        .filter(|rd| table.vrf_for_rd(*rd) == Some(vrf))
        .collect();
    if mapped.len() > 1 && !force {
        return Err(StoreError::RdInUse(mapped));
    }
    store.del_rule(rule_id)
}

async fn handle<B, C>(
    store: &mut RuleStore<B, C>,
    op: Op,
    vrf: &str,
    table: &VrfTable,
    client: u64,
) -> Response
where
    B: FibBackend,
    C: Clock,
{
    let response = match op {
        Op::Add { prepared, commit } => {
            let before = store.snapshot();
            match store.stage(prepared, Some(client)) {
                Ok(rule_id) if !commit => Response::ok_with_rule_id(rule_id),
                Ok(rule_id) => match store.commit().await {
                    Ok(outcome) if outcome.skipped.contains(&rule_id) => {
                        // The rule is staged and the commit published the rest;
                        // saying ok here is what made an unresolved redirect
                        // read as installed. It stays staged, so the operator's
                        // table entry publishes it without a re-submit.
                        tracing::warn!(
                            vrf,
                            rule_id,
                            "add_rule staged but not published: its redirect has no table entry"
                        );
                        let mut response = Response::err(
                            "rule_redirect_unresolved",
                            "the rule is staged, not published: its redirect has no ifindex and the route-target table does not resolve it yet",
                        );
                        response.rule_id = Some(rule_id);
                        response
                    }
                    Ok(outcome) => {
                        tracing::info!(
                            vrf,
                            rule_id,
                            published = outcome.published,
                            "add_rule committed"
                        );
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
                },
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
                rule_id,
                rd,
                force,
                commit,
                ..
            } => {
                let before = store.snapshot();
                let removal = match rd.as_deref() {
                    // the router already parsed the selector; this repeats it so
                    // the drop names the same RD the request was routed by
                    Some(text) => parse_rd(text)
                        .map_err(|err| StoreError::InvalidRule(invalid(err)))
                        .and_then(|rd| store.drop_rd(rule_id, rd)),
                    None => del_with_coverage(store, rule_id, force, vrf, table),
                };
                match removal {
                    Ok(()) if !commit => ok(),
                    Ok(()) => commit_or_rollback(store, before, vrf).await,
                    Err(err) => Response::err(err.code(), err.to_string()),
                }
            }
            Request::Flush {
                commit, all_staged, ..
            } => {
                let before = store.snapshot();
                // A discard is the destructive half of the staging protocol, so
                // it reaches only the rules this connection staged unless the
                // request says it spans every client (`--all-staged`). A
                // committing flush publishes the whole staged set either way,
                // so it is the spanning form by its own meaning.
                store.flush(if commit || all_staged {
                    None
                } else {
                    Some(client)
                });
                if !commit {
                    ok()
                } else {
                    commit_or_rollback(store, before, vrf).await
                }
            }
            Request::Commit { .. } => commit_response(store, vrf).await,
            Request::Dump { .. } => {
                let (mut rules, active) = store.dump();
                for rule in &mut rules {
                    rule.vrf = vrf.to_owned();
                }
                let mut staged = store.pending();
                for rule in &mut staged {
                    rule.vrf = vrf.to_owned();
                }
                Response {
                    ok: true,
                    rules: Some(rules),
                    staged: Some(staged),
                    active: Some(active),
                    ..Default::default()
                }
            }
            Request::Stats { .. } => match store.stats() {
                Ok(mut snapshot) => {
                    for row in &mut snapshot.per_rule {
                        row.vrf = vrf.to_owned();
                    }
                    snapshot.global.vrf = vrf.to_owned();
                    Response {
                        ok: true,
                        stats: Some(snapshot.per_rule),
                        global: Some(snapshot.global),
                        contain: Some(snapshot.contain),
                        ..Default::default()
                    }
                }
                Err(err) => Response::err(err.code(), err.to_string()),
            },
            // routed to Op::Add by `Router::route`
            Request::AddRule { .. } => Response::err(
                "bad_request",
                "an add_rule request reached the administrative path",
            ),
        },
    };
    response.with_vrf(vrf)
}

#[cfg(test)]
mod tests;
