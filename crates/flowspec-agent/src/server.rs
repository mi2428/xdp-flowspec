use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use bytes::BytesMut;
use flowspec_common::proto::{Request, Response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

use crate::store::{Clock, FibBackend, RuleStore, StagedSnapshot};

const MAX_REQUEST_LINE: usize = 1 << 20;
const MAX_CONNECTIONS: usize = 64;
/// How often a publication request gives the lock back because another
/// commit flipped the ACTIVE buffer while it was waiting. Each retry only
/// waits for the grace that the other commit restarted.
const MAX_PUBLISH_LOCK_RETRIES: usize = 64;

pub(crate) type SharedStore<B, C> = Arc<Mutex<RuleStore<B, C>>>;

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

pub(crate) async fn serve<B, C>(store: SharedStore<B, C>, socket: PathBuf) -> Result<()>
where
    B: FibBackend + 'static,
    C: Clock + 'static,
{
    let listener = bind(&socket).await?;
    let guard = SocketFileGuard::new(socket);
    let outcome = serve_on(listener, store).await;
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

async fn serve_on<B, C>(listener: UnixListener, store: SharedStore<B, C>) -> Result<()>
where
    B: FibBackend + 'static,
    C: Clock + 'static,
{
    serve_on_with(listener, store, Timeouts::default()).await
}

async fn serve_on_with<B, C>(
    listener: UnixListener,
    store: SharedStore<B, C>,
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
        let store = Arc::clone(&store);
        tokio::spawn(async move {
            if let Err(err) = serve_connection(stream, store, timeouts).await {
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
    store: SharedStore<B, C>,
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
            let response = handle_line(&store, &line).await;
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

async fn handle_line<B, C>(store: &SharedStore<B, C>, line: &[u8]) -> Response
where
    B: FibBackend,
    C: Clock,
{
    let request: Request = match serde_json::from_slice(line) {
        Ok(request) => request,
        Err(err) => return Response::err("bad_request", format!("not a control request: {err}")),
    };
    if publishes(&request) {
        return handle_publication(store, request).await;
    }
    let mut store = store.lock().await;
    handle(&mut store, request).await
}

/// Whether the request can flip the ACTIVE buffer, i.e. whether it has to
/// wait out the retired-buffer grace before it takes the store lock.
fn publishes(request: &Request) -> bool {
    match request {
        Request::AddRule { commit, .. }
        | Request::DelRule { commit, .. }
        | Request::Flush { commit } => *commit,
        Request::Commit => true,
        Request::Dump | Request::Stats => false,
    }
}

/// A publication waits for the grace BEFORE it takes the store lock and
/// re-checks under the lock, so the sleep never blocks dump/stats/add/del.
/// If another commit flipped while it waited, the lock is handed back and the
/// wait resumed; the staging mutation happens once, in the iteration whose
/// lock is taken with the grace already elapsed.
async fn handle_publication<B, C>(store: &SharedStore<B, C>, request: Request) -> Response
where
    B: FibBackend,
    C: Clock,
{
    for _ in 0..MAX_PUBLISH_LOCK_RETRIES {
        let gate = store.lock().await.grace_gate();
        if let Some(wait) = gate.remaining() {
            tracing::debug!(
                wait_ms = wait.as_millis(),
                "waiting out the retired-buffer grace"
            );
            gate.wait(wait).await;
        }
        let mut store = store.lock().await;
        if store.grace_remaining().is_some() {
            continue;
        }
        return handle(&mut store, request).await;
    }
    // pathological commit churn: publish anyway; `commit` then waits the
    // residual under the lock (never more than one grace period)
    let mut store = store.lock().await;
    handle(&mut store, request).await
}

async fn commit_response<B, C>(store: &mut RuleStore<B, C>) -> Response
where
    B: FibBackend,
    C: Clock,
{
    match store.commit().await {
        Ok(rules) => {
            tracing::info!(rules, "commit");
            ok()
        }
        Err(err) => Response::err(err.code(), err.to_string()),
    }
}

/// Publish the staged set; on failure restore `before`. A commit that returns
/// an error published nothing, so the staged set must go back to where it was
/// (a retried `del_rule` would otherwise answer `unknown_rule`).
async fn commit_or_rollback<B, C>(store: &mut RuleStore<B, C>, before: StagedSnapshot) -> Response
where
    B: FibBackend,
    C: Clock,
{
    match store.commit().await {
        Ok(rules) => {
            tracing::info!(rules, "commit");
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

async fn handle<B, C>(store: &mut RuleStore<B, C>, request: Request) -> Response
where
    B: FibBackend,
    C: Clock,
{
    match request {
        Request::AddRule { rule, commit } => {
            let before = store.snapshot();
            match store.add_rule(&rule) {
                Ok(rule_id) => {
                    if !commit {
                        return Response::ok_with_rule_id(rule_id);
                    }
                    match store.commit().await {
                        Ok(rules) => {
                            tracing::info!(rule_id, rules, "add_rule committed");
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
                Err(err) => Response::err(err.code(), err.to_string()),
            }
        }
        Request::DelRule { rule_id, commit } => {
            let before = store.snapshot();
            match store.del_rule(rule_id) {
                Ok(()) => {
                    if !commit {
                        return ok();
                    }
                    commit_or_rollback(store, before).await
                }
                Err(err) => Response::err(err.code(), err.to_string()),
            }
        }
        Request::Flush { commit } => {
            let before = store.snapshot();
            store.flush();
            if !commit {
                return ok();
            }
            commit_or_rollback(store, before).await
        }
        Request::Commit => commit_response(store).await,
        Request::Dump => {
            let (rules, active) = store.dump();
            Response {
                ok: true,
                rules: Some(rules),
                active: Some(active),
                ..Default::default()
            }
        }
        Request::Stats => match store.stats() {
            Ok(snapshot) => Response {
                ok: true,
                stats: Some(snapshot.per_rule),
                global: Some(snapshot.global),
                contain: Some(snapshot.contain),
                ..Default::default()
            },
            Err(err) => Response::err(err.code(), err.to_string()),
        },
    }
}

#[cfg(test)]
mod tests;
