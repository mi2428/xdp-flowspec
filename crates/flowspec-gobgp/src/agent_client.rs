//! Newline-delimited JSON client for the flowspec-agent control socket
//! (`flowspec_common::proto::{Request, Response}`). One connection carries one
//! request and one response; the agent handles a connection per client.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use flowspec_common::proto::{DumpedRule, Request, Response, RuleJson};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

const UNKNOWN_RULE: &str = "unknown_rule";
const RULE_TABLE_FULL: &str = "rule_table_full";
const INVALID_RULE: &str = "invalid_rule";
/// The agent answers a rule it already holds with `invalid_rule`, the code a
/// malformed rule also gets; this message fragment is the only discriminator.
const DUPLICATE_MESSAGE: &str = "duplicates rule";

/// Result of an add whose caller can recover: a replacement frees a slot a
/// full table refused, and a rule the agent already holds as staged only needs
/// to be published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddOutcome {
    Installed(u32),
    TableFull,
    /// The agent already holds the policy this rule states. The carried id is
    /// the rule that holds it, or 0 when the agent named none (a 0.5.0 agent).
    Duplicate(u32),
}

pub struct AgentClient {
    socket: PathBuf,
}

impl AgentClient {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    pub async fn request(&self, request: &Request) -> Result<Response> {
        let mut stream = UnixStream::connect(&self.socket)
            .await
            .with_context(|| format!("connecting to the agent socket {}", self.socket.display()))?;
        let mut line = serde_json::to_vec(request).context("encoding the control request")?;
        line.push(b'\n');
        stream
            .write_all(&line)
            .await
            .context("writing the control request")?;

        let mut reader = BufReader::new(stream);
        let mut response_line = String::new();
        let read = reader
            .read_line(&mut response_line)
            .await
            .context("reading the control response")?;
        if read == 0 {
            bail!("the agent closed the connection without a response");
        }
        serde_json::from_str(response_line.trim_end()).context("decoding the control response")
    }

    pub async fn add_rule(&self, rule: RuleJson) -> Result<u32> {
        match self.add(rule, true).await? {
            AddOutcome::Installed(rule_id) => Ok(rule_id),
            AddOutcome::TableFull => {
                bail!("the agent rejected the rule: {RULE_TABLE_FULL} (the rule table is full)")
            }
            AddOutcome::Duplicate(_) => {
                bail!("the agent already holds the rule as staged or published")
            }
        }
    }

    /// Stage a rule without publishing it, so a batch of changes lands with
    /// one [`Self::commit`]. A full rule table and a rule the agent already
    /// holds are distinct outcomes: the first needs a slot freed, the second
    /// only needs the staging set published.
    pub async fn stage_add_rule(&self, rule: RuleJson) -> Result<AddOutcome> {
        self.add(rule, false).await
    }

    /// A committed add: the agent stages and publishes in one request, into
    /// the instance its routing resolves. A SAFI-134 rule resolves to the VRF
    /// its route distinguisher maps to, and this client runs without the VRF
    /// table, so the batched cycle commit — scoped to the adapter's own
    /// `default` instance — can never publish a rule that landed elsewhere.
    pub async fn committed_add_rule(&self, rule: RuleJson) -> Result<AddOutcome> {
        self.add(rule, true).await
    }

    /// Publish every staged change — this client's and any other control
    /// client's, because the agent holds one staging set per VRF.
    pub async fn commit(&self) -> Result<()> {
        let response = self.request(&Request::Commit { vrf: None }).await?;
        if response.ok {
            return Ok(());
        }
        bail!("the agent refused to commit: {}", describe(&response))
    }

    async fn add(&self, rule: RuleJson, commit: bool) -> Result<AddOutcome> {
        let response = self
            .request(&Request::AddRule {
                rule,
                vrf: None,
                commit,
            })
            .await?;
        if response.ok {
            let rule_id = response
                .rule_id
                .context("the agent accepted the rule without returning a rule id")?;
            return Ok(AddOutcome::Installed(rule_id));
        }
        if response.error.as_deref() == Some(RULE_TABLE_FULL) {
            return Ok(AddOutcome::TableFull);
        }
        if response.error.as_deref() == Some(INVALID_RULE)
            && response
                .message
                .as_deref()
                .is_some_and(|message| message.contains(DUPLICATE_MESSAGE))
        {
            return Ok(AddOutcome::Duplicate(response.rule_id.unwrap_or(0)));
        }
        bail!("the agent rejected the rule: {}", describe(&response))
    }

    /// Deleting a rule the agent no longer holds is a withdrawal all the same,
    /// so an `unknown_rule` rejection is reported as success. With `commit`
    /// the removal is published to the data plane right away.
    pub async fn del_rule(&self, rule_id: u32, commit: bool) -> Result<()> {
        let response = self
            .request(&Request::DelRule {
                rule_id,
                vrf: None,
                commit,
            })
            .await?;
        if response.ok || response.error.as_deref() == Some(UNKNOWN_RULE) {
            return Ok(());
        }
        bail!(
            "the agent refused to delete rule {rule_id}: {}",
            describe(&response)
        )
    }

    /// The rules the agent currently serves, for reconciliation against the
    /// agent's real state instead of the adapter's send history.
    pub async fn dump(&self) -> Result<Vec<DumpedRule>> {
        let response = self.request(&Request::Dump { vrf: None }).await?;
        if !response.ok {
            bail!("the agent refused to dump: {}", describe(&response));
        }
        response
            .rules
            .ok_or_else(|| anyhow::anyhow!("the dump response carries no rules"))
    }
}

fn describe(response: &Response) -> String {
    match (&response.error, &response.message) {
        (Some(error), Some(message)) => format!("{error}: {message}"),
        (Some(error), None) => error.clone(),
        (None, Some(message)) => message.clone(),
        (None, None) => "no error detail in the response".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    use tokio::net::UnixListener;

    fn socket_path() -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after the epoch")
            .as_nanos();
        // parallel tests can read the same clock tick: the counter keeps the
        // socket names of one process distinct
        std::env::temp_dir().join(format!(
            "flowspec-gobgp-test-{}-{nanos}-{}.sock",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn serve_once(path: &Path, response: &'static str) -> tokio::task::JoinHandle<String> {
        let listener = UnixListener::bind(path).expect("bind the test socket");
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept a connection");
            let mut reader = BufReader::new(stream);
            let mut request = String::new();
            reader
                .read_line(&mut request)
                .await
                .expect("read the request line");
            reader
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .expect("write the canned response");
            request
        })
    }

    fn rule() -> RuleJson {
        RuleJson {
            components: Vec::new(),
            actions: Vec::new(),
            nlri_hex: Some("0b0118c00002038106048119".to_owned()),
            family: Some("ipv4".to_owned()),
            safi: None,
        }
    }

    #[tokio::test]
    async fn stage_add_rule_sends_an_uncommitted_add_and_returns_the_rule_id() {
        let path = socket_path();
        let server = serve_once(&path, "{\"ok\":true,\"rule_id\":4}\n");

        let outcome = AgentClient::new(&path)
            .stage_add_rule(rule())
            .await
            .expect("the agent stages the rule");

        let request = server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        assert_eq!(outcome, AddOutcome::Installed(4));
        let request: Request = serde_json::from_str(request.trim_end()).expect("a JSON request");
        assert_eq!(
            request,
            Request::AddRule {
                rule: rule(),
                vrf: None,
                commit: false,
            }
        );
    }

    #[tokio::test]
    async fn commit_publishes_once_with_a_standalone_request() {
        let path = socket_path();
        let server = serve_once(&path, "{\"ok\":true}\n");

        AgentClient::new(&path)
            .commit()
            .await
            .expect("the agent publishes the staged set");

        let request = server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        let request: Request = serde_json::from_str(request.trim_end()).expect("a JSON request");
        assert_eq!(request, Request::Commit { vrf: None });
    }

    #[tokio::test]
    async fn a_rejected_commit_surfaces_the_agent_error() {
        let path = socket_path();
        let server = serve_once(
            &path,
            "{\"ok\":false,\"error\":\"commit_failed\",\"message\":\"the rule buffer write failed\"}\n",
        );

        let err = AgentClient::new(&path)
            .commit()
            .await
            .expect_err("a refused commit is an error");

        server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        assert!(
            err.to_string()
                .contains("commit_failed: the rule buffer write failed"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn add_rule_sends_a_committed_add_and_returns_the_rule_id() {
        let path = socket_path();
        let server = serve_once(&path, "{\"ok\":true,\"rule_id\":3}\n");

        let rule_id = AgentClient::new(&path)
            .add_rule(rule())
            .await
            .expect("the agent accepts the rule");

        let request = server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        assert_eq!(rule_id, 3);
        let request: Request = serde_json::from_str(request.trim_end()).expect("a JSON request");
        assert_eq!(
            request,
            Request::AddRule {
                rule: rule(),
                vrf: None,
                commit: true,
            }
        );
    }

    #[tokio::test]
    async fn del_rule_treats_an_unknown_rule_as_withdrawn() {
        let path = socket_path();
        let server = serve_once(
            &path,
            "{\"ok\":false,\"error\":\"unknown_rule\",\"message\":\"no staged rule with id 9\"}\n",
        );

        AgentClient::new(&path)
            .del_rule(9, true)
            .await
            .expect("an absent rule counts as withdrawn");

        let request = server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        let request: Request = serde_json::from_str(request.trim_end()).expect("a JSON request");
        assert_eq!(
            request,
            Request::DelRule {
                rule_id: 9,
                vrf: None,
                commit: true,
            }
        );
    }

    #[tokio::test]
    async fn an_already_staged_rule_is_reported_as_a_duplicate_of_its_holder() {
        let path = socket_path();
        let server = serve_once(
            &path,
            "{\"ok\":false,\"rule_id\":1,\"error\":\"invalid_rule\",\"message\":\"the rule duplicates rule 1 (same family, components and actions)\"}\n",
        );

        let outcome = AgentClient::new(&path)
            .stage_add_rule(rule())
            .await
            .expect("a rule the agent already holds is a recoverable outcome");

        server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        assert_eq!(outcome, AddOutcome::Duplicate(1));
    }

    #[tokio::test]
    async fn a_duplicate_without_a_named_holder_reports_zero() {
        let path = socket_path();
        let server = serve_once(
            &path,
            "{\"ok\":false,\"error\":\"invalid_rule\",\"message\":\"the rule duplicates rule 3\"}\n",
        );

        let outcome = AgentClient::new(&path)
            .stage_add_rule(rule())
            .await
            .expect("a 0.5.0 agent names no holding rule");

        server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        assert_eq!(outcome, AddOutcome::Duplicate(0));
    }

    #[tokio::test]
    async fn a_rejected_rule_surfaces_the_agent_error() {
        let path = socket_path();
        let server = serve_once(
            &path,
            "{\"ok\":false,\"error\":\"invalid_rule\",\"message\":\"unknown component type 99\"}\n",
        );

        let err = AgentClient::new(&path)
            .add_rule(rule())
            .await
            .expect_err("a rejected rule is an error");

        server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        assert!(
            err.to_string()
                .contains("invalid_rule: unknown component type 99"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn a_full_table_is_reported_as_a_table_full_outcome() {
        let full = "{\"ok\":false,\"error\":\"rule_table_full\",\"message\":\"the rule table already holds 1024 rules\"}\n";

        let path = socket_path();
        let server = serve_once(&path, full);
        let outcome = AgentClient::new(&path)
            .stage_add_rule(rule())
            .await
            .expect("a full table is a recoverable outcome");
        assert_eq!(outcome, AddOutcome::TableFull);
        server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();

        let path = socket_path();
        let server = serve_once(&path, full);
        let refused = AgentClient::new(&path)
            .add_rule(rule())
            .await
            .expect_err("the plain add reports the full table as an error");
        assert!(
            refused.to_string().contains(RULE_TABLE_FULL),
            "unexpected error: {refused}"
        );
        server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn a_closed_connection_is_an_error() {
        let path = socket_path();
        let server = serve_once(&path, "");

        let err = AgentClient::new(&path)
            .add_rule(rule())
            .await
            .expect_err("an empty response is an error");

        server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        assert!(
            err.to_string().contains("without a response"),
            "unexpected error: {err}"
        );
    }
}
