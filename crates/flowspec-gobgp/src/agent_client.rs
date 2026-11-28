//! Newline-delimited JSON client for the flowspec-agent control socket
//! (`flowspec_common::proto::{Request, Response}`). One connection carries one
//! request and one response; the agent handles a connection per client.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use flowspec_common::proto::{DumpedRule, Request, Response, RuleJson};
use flowspec_common::vrf::DEFAULT_VRF;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

const UNKNOWN_RULE: &str = "unknown_rule";
const RULE_TABLE_FULL: &str = "rule_table_full";
const INVALID_RULE: &str = "invalid_rule";
const VPN_RD_UNMAPPED: &str = "vpn_rd_unmapped";
/// The rule exists but does not enforce the requested route distinguisher: a
/// withdrawal that gets this answer removed nothing, so it is never a success.
const RD_NOT_BOUND: &str = "rd_not_bound";
/// The agent answers a rule it already holds with `invalid_rule`, the code a
/// malformed rule also gets; this message fragment is the only discriminator.
const DUPLICATE_MESSAGE: &str = "duplicates rule";

/// Result of an add whose caller can recover: a replacement frees a slot a
/// full table refused, and a rule the agent already holds as staged only needs
/// to be published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddOutcome {
    /// The agent staged (and, for a committed add, published) the rule in the
    /// named instance. `vrf` is the instance the agent resolved — the reply's
    /// own field, absent only on a 0.6.0 agent that never named one.
    Installed {
        rule_id: u32,
        vrf: Option<String>,
    },
    TableFull,
    /// The agent already holds the policy this rule states. The carried id is
    /// the rule that holds it, or 0 when the agent named none (a 0.5.0 agent).
    Duplicate(u32),
}

/// What a per-RD dump resolved to.
#[derive(Clone, Debug, PartialEq)]
pub enum RdState {
    /// The RD maps to this instance, which publishes these rules.
    Mapped { vrf: String, rules: Vec<DumpedRule> },
    /// The RD is not mapped to a VRF: the agent refuses every rule carrying
    /// it, so a rule this client installed earlier must be withdrawn.
    Unmapped,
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
            AddOutcome::Installed { rule_id, .. } => Ok(rule_id),
            AddOutcome::TableFull => {
                bail!("the agent rejected the rule: {RULE_TABLE_FULL} (the rule table is full)")
            }
            AddOutcome::Duplicate(_) => {
                bail!("the agent already holds the rule as staged or published")
            }
        }
    }

    /// Stage a rule without publishing it, so a batch of changes lands with
    /// one [`Self::commit_in`]. A full rule table and a rule the agent already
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

    /// Publish the staged set of `vrf`. The instance is named explicitly: the
    /// agent holds one staging set per instance, so a commit that names none
    /// publishes `default`'s and nothing else (which is one way a VPN rule used
    /// to be installed without its own commit ever landing).
    pub async fn commit_in(&self, vrf: &str) -> Result<()> {
        let response = self
            .request(&Request::Commit {
                vrf: Some(vrf.to_owned()),
                rd: None,
            })
            .await?;
        if response.ok {
            return Ok(());
        }
        bail!("the agent refused to commit {vrf}: {}", describe(&response))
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
            return Ok(AddOutcome::Installed {
                rule_id,
                vrf: response.vrf,
            });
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

    /// Delete a rule from the instance it lives in. `rd` addresses the
    /// coverage when the rule enforces several RDs (one rule, several VPNs):
    /// naming it drops that RD's enforcement and leaves the rest. Deleting a
    /// rule the agent no longer holds is a withdrawal all the same, so an
    /// `unknown_rule` rejection is reported as success. An `rd_not_bound`
    /// rejection is the opposite: the rule still exists but does not enforce
    /// the named route distinguisher, so nothing was withdrawn and the
    /// answer stays a retryable failure. With `commit` the removal is
    /// published to the data plane right away.
    pub async fn del_rule_in(
        &self,
        vrf: &str,
        rule_id: u32,
        rd: Option<&str>,
        commit: bool,
    ) -> Result<()> {
        let response = self
            .request(&Request::DelRule {
                rule_id,
                vrf: Some(vrf.to_owned()),
                rd: rd.map(str::to_owned),
                force: false,
                commit,
            })
            .await?;
        if response.ok || response.error.as_deref() == Some(UNKNOWN_RULE) {
            return Ok(());
        }
        if response.error.as_deref() == Some(RD_NOT_BOUND) {
            // reporting this as a withdrawal is how a restart-era VPN rule
            // kept policing after its del was logged as landed: the rule is
            // still there, so the caller has to retry, never succeed
            bail!(
                "rule {rule_id} in {vrf} does not enforce the requested route distinguisher: {}",
                describe(&response)
            );
        }
        bail!(
            "the agent refused to delete rule {rule_id} in {vrf}: {}",
            describe(&response)
        )
    }

    /// The rules the `default` instance currently serves, for reconciling a
    /// SAFI-133 snapshot against the agent's real state instead of the
    /// adapter's send history.
    pub async fn dump(&self) -> Result<Vec<DumpedRule>> {
        let response = self
            .request(&Request::Dump {
                vrf: Some(DEFAULT_VRF.to_owned()),
                rd: None,
                all: false,
            })
            .await?;
        if !response.ok {
            bail!("the agent refused to dump: {}", describe(&response));
        }
        response
            .rules
            .ok_or_else(|| anyhow::anyhow!("the dump response carries no rules"))
    }

    /// The rules of one named instance, for verifying that a replacement's
    /// old ids are really gone before the replacement is reported as landed:
    /// a del that answers ok is not proof the removal took effect.
    pub async fn dump_vrf(&self, vrf: &str) -> Result<Vec<DumpedRule>> {
        let response = self
            .request(&Request::Dump {
                vrf: Some(vrf.to_owned()),
                rd: None,
                all: false,
            })
            .await?;
        if !response.ok {
            bail!(
                "the agent refused to dump instance {vrf}: {}",
                describe(&response)
            );
        }
        response
            .rules
            .ok_or_else(|| anyhow::anyhow!("the dump response carries no rules"))
    }

    /// The rules the instance an RD maps to currently serves, plus the instance
    /// name, which is what a VPN rule's later del and commit have to be scoped
    /// to. An unmapped RD is a state, not a failure: the adapter has to
    /// withdraw whatever it installed through the old mapping.
    pub async fn dump_rd(&self, rd: &str) -> Result<RdState> {
        let response = self
            .request(&Request::Dump {
                vrf: None,
                rd: Some(rd.to_owned()),
                all: false,
            })
            .await?;
        if response.error.as_deref() == Some(VPN_RD_UNMAPPED) {
            return Ok(RdState::Unmapped);
        }
        if !response.ok {
            bail!(
                "the agent refused to dump route distinguisher {rd}: {}",
                describe(&response)
            );
        }
        let vrf = response.vrf.context(
            "the agent answered an rd-scoped dump without naming the instance it resolved",
        )?;
        let rules = response
            .rules
            .ok_or_else(|| anyhow::anyhow!("the dump response carries no rules"))?;
        Ok(RdState::Mapped { vrf, rules })
    }

    /// Every rule of every instance, for the startup sweep that has to find
    /// VPN rules a previous process installed.
    pub async fn dump_all(&self) -> Result<Vec<DumpedRule>> {
        let response = self
            .request(&Request::Dump {
                vrf: None,
                rd: None,
                all: true,
            })
            .await?;
        if !response.ok {
            bail!(
                "the agent refused the all-instances dump: {}",
                describe(&response)
            );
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
        assert_eq!(
            outcome,
            AddOutcome::Installed {
                rule_id: 4,
                vrf: None
            }
        );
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
            .commit_in("blue")
            .await
            .expect("the agent publishes the staged set");

        let request = server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        let request: Request = serde_json::from_str(request.trim_end()).expect("a JSON request");
        assert_eq!(
            request,
            Request::Commit {
                vrf: Some("blue".to_owned()),
                rd: None,
            },
            "a commit names the instance whose staging set it publishes"
        );
    }

    #[tokio::test]
    async fn a_rejected_commit_surfaces_the_agent_error() {
        let path = socket_path();
        let server = serve_once(
            &path,
            "{\"ok\":false,\"error\":\"commit_failed\",\"message\":\"the rule buffer write failed\"}\n",
        );

        let err = AgentClient::new(&path)
            .commit_in("default")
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
    async fn an_installed_add_carries_the_instance_the_agent_resolved() {
        let path = socket_path();
        let server = serve_once(&path, "{\"ok\":true,\"rule_id\":3,\"vrf\":\"blue\"}\n");

        let outcome = AgentClient::new(&path)
            .committed_add_rule(rule())
            .await
            .expect("the agent accepts the rule");

        server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        assert_eq!(
            outcome,
            AddOutcome::Installed {
                rule_id: 3,
                vrf: Some("blue".to_owned())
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
            .del_rule_in("blue", 9, Some("65000:1"), true)
            .await
            .expect("an absent rule counts as withdrawn");

        let request = server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        let request: Request = serde_json::from_str(request.trim_end()).expect("a JSON request");
        assert_eq!(
            request,
            Request::DelRule {
                rule_id: 9,
                vrf: Some("blue".to_owned()),
                rd: Some("65000:1".to_owned()),
                force: false,
                commit: true,
            },
            "the removal is scoped to the recorded instance and RD coverage"
        );
    }

    #[tokio::test]
    async fn a_refused_del_is_an_error_unless_the_rule_is_already_gone() {
        let path = socket_path();
        let server = serve_once(
            &path,
            "{\"ok\":false,\"error\":\"rd_in_use\",\"message\":\"the rule still enforces route distinguisher(s) 65000:2\"}\n",
        );
        let err = AgentClient::new(&path)
            .del_rule_in("blue", 9, None, true)
            .await
            .expect_err("an rd_in_use refusal must not read as a withdrawal");
        server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        assert!(err.to_string().contains("rd_in_use"), "{err}");
    }

    // An `rd_not_bound` answer means the rule still exists but does not enforce
    // the named route distinguisher: reading it as a withdrawal is exactly how
    // a restart-era VPN rule kept policing after its withdrawal was logged as
    // landed, so the answer has to stay a retryable failure.
    #[tokio::test]
    async fn an_rd_not_bound_answer_is_a_failure_not_a_withdrawal() {
        let path = socket_path();
        let server = serve_once(
            &path,
            "{\"ok\":false,\"error\":\"rd_not_bound\",\"message\":\"rule 9 does not enforce route distinguisher 65000:1\"}\n",
        );
        let err = AgentClient::new(&path)
            .del_rule_in("blue", 9, Some("65000:1"), true)
            .await
            .expect_err("an rd_not_bound answer must be retried, never read as withdrawn");
        server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        assert!(err.to_string().contains("rd_not_bound"), "{err}");
    }

    #[tokio::test]
    async fn an_rd_scoped_dump_names_the_instance_and_reports_an_unmapped_rd() {
        let path = socket_path();
        let server = serve_once(
            &path,
            "{\"ok\":true,\"vrf\":\"blue\",\"rules\":[],\"active\":true}\n",
        );
        let state = AgentClient::new(&path)
            .dump_rd("65000:1")
            .await
            .expect("the RD maps");
        let request = server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        let request: Request = serde_json::from_str(request.trim_end()).expect("a JSON request");
        assert_eq!(
            request,
            Request::Dump {
                vrf: None,
                rd: Some("65000:1".to_owned()),
                all: false,
            }
        );
        assert_eq!(
            state,
            RdState::Mapped {
                vrf: "blue".to_owned(),
                rules: Vec::new()
            }
        );

        let path = socket_path();
        let server = serve_once(
            &path,
            "{\"ok\":false,\"error\":\"vpn_rd_unmapped\",\"message\":\"the VPN Flow Spec's route distinguisher 65000:3 is not mapped to a VRF\"}\n",
        );
        let state = AgentClient::new(&path)
            .dump_rd("65000:3")
            .await
            .expect("an unmapped RD is a state, not a failure");
        server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        assert_eq!(state, RdState::Unmapped);
    }

    #[tokio::test]
    async fn an_all_instances_dump_asks_every_instance() {
        let path = socket_path();
        let server = serve_once(&path, "{\"ok\":true,\"rules\":[]}\n");

        let rules = AgentClient::new(&path)
            .dump_all()
            .await
            .expect("the agent answers the all-instances dump");

        let request = server.await.expect("the server task completes");
        std::fs::remove_file(&path).ok();
        assert!(rules.is_empty());
        let request: Request = serde_json::from_str(request.trim_end()).expect("a JSON request");
        assert_eq!(
            request,
            Request::Dump {
                vrf: None,
                rd: None,
                all: true,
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
