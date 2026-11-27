use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use flowspec_common::fib::MAX_RULES;
use flowspec_common::nlri::{parse_vpn_nlri_frame, write_nlri_frame};
use flowspec_common::proto::{DumpedRule, Request, Response, RuleJson, SAFI_FLOW_SPEC_VPN};
use flowspec_common::wire::{Family, T_IP_PROTOCOL};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::Mutex;

use super::*;
use crate::api;
use crate::convert::fixtures::{
    component_rule, extcom, extcom_attrs, hex_bytes, path, prefix_rule, rd_as2, vpn_path,
};

type RequestLog = Arc<Mutex<Vec<Request>>>;
type Rules = Arc<Mutex<HashMap<u32, RuleJson>>>;

/// The policy a rule states, as the store compares it. A SAFI-134 rule's route
/// distinguisher only selects the instance, so the RD-framed body is re-framed
/// flat before comparing: two RDs over one VRF state one policy.
fn policy(rule: &RuleJson) -> Option<String> {
    let hex = rule.nlri_hex.as_deref()?;
    if rule.safi() != SAFI_FLOW_SPEC_VPN {
        return Some(hex.to_owned());
    }
    let family = if rule.family.as_deref() == Some("ipv6") {
        Family::Ipv6
    } else {
        Family::Ipv4
    };
    let (vpn, _) = parse_vpn_nlri_frame(&hex_bytes(hex), family).ok()?;
    let mut buffer = [0u8; 132];
    let len = write_nlri_frame(&vpn.flowspec, &mut buffer).ok()?;
    Some(
        buffer[..len]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

fn same_policy(left: &RuleJson, right: &RuleJson) -> bool {
    left.family == right.family
        && left.components == right.components
        && left.actions == right.actions
        && policy(left) == policy(right)
}

/// A stateful fake agent that models the real store's staging/commit contract:
/// adds and deletes touch `staged`, a commit publishes it to `active`, and a
/// dump reports `active` only. `unstaged_publishes` counts request boundaries
/// where a published rule is no longer staged — exactly the state another
/// client's commit would publish as a deletion.
struct FakeAgent {
    socket: PathBuf,
    requests: RequestLog,
    staged: Rules,
    active: Rules,
    /// Commits to refuse before accepting one (an unwritable data plane).
    fail_commits: Arc<AtomicUsize>,
    /// The staged set after every non-dump request: a commit by another
    /// client publishes exactly that set, which is what the ordering
    /// assertions read.
    staged_log: Arc<Mutex<Vec<Vec<RuleJson>>>>,
    server: tokio::task::JoinHandle<()>,
}

impl FakeAgent {
    fn start(reject_adds: usize) -> Self {
        Self::start_with(reject_adds, MAX_RULES)
    }

    /// `capacity` is the size of the capacity-limited table the fake enforces.
    /// The real agent holds `MAX_RULES`; the tests that need a full table set
    /// it small so the recovery path runs without filling the table first.
    fn start_with(reject_adds: usize, capacity: usize) -> Self {
        let socket = socket_path();
        let listener = UnixListener::bind(&socket).expect("bind the fake agent");
        let requests: RequestLog = Arc::new(Mutex::new(Vec::new()));
        let staged: Rules = Arc::new(Mutex::new(HashMap::new()));
        let active: Rules = Arc::new(Mutex::new(HashMap::new()));
        let fail_commits = Arc::new(AtomicUsize::new(0));
        let staged_log: Arc<Mutex<Vec<Vec<RuleJson>>>> = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        let shared_staged = Arc::clone(&staged);
        let shared_active = Arc::clone(&active);
        let shared_fail_commits = Arc::clone(&fail_commits);
        let shared_staged_log = Arc::clone(&staged_log);
        let server = tokio::spawn(async move {
            let mut next_rule_id = 1u32;
            let mut adds = 0usize;
            while let Ok((stream, _)) = listener.accept().await {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let request: Request =
                    serde_json::from_str(line.trim_end()).expect("a JSON request");
                let response = match &request {
                    Request::AddRule { rule, commit, .. } => {
                        adds += 1;
                        let held = shared_staged
                            .lock()
                            .await
                            .iter()
                            .find(|(_, staged)| same_policy(staged, rule))
                            .map(|(rule_id, _)| *rule_id);
                        if adds <= reject_adds {
                            Response::err("invalid_rule", "injected failure")
                        } else if let Some(held) = held {
                            // the real store refuses a rule it already holds
                            // (staged, or published and not staged for removal)
                            // and names the rule that holds it
                            let mut response = Response::err(
                                "invalid_rule",
                                format!(
                                    "the rule duplicates rule {held} (same family, components and actions)"
                                ),
                            );
                            response.rule_id = Some(held);
                            response
                        } else if shared_staged.lock().await.len() >= capacity {
                            Response::err("rule_table_full", "the rule table is full")
                        } else {
                            let rule_id = next_rule_id;
                            next_rule_id += 1;
                            shared_staged.lock().await.insert(rule_id, rule.clone());
                            if *commit {
                                publish(&shared_staged, &shared_active).await;
                            }
                            Response::ok_with_rule_id(rule_id)
                        }
                    }
                    Request::DelRule {
                        rule_id, commit, ..
                    } => {
                        if shared_staged.lock().await.remove(rule_id).is_none() {
                            Response::err(
                                "unknown_rule",
                                format!("no staged rule with id {rule_id}"),
                            )
                        } else {
                            if *commit {
                                publish(&shared_staged, &shared_active).await;
                            }
                            Response {
                                ok: true,
                                ..Response::default()
                            }
                        }
                    }
                    Request::Commit { .. } => {
                        // the real store publishes or leaves the staging set
                        // untouched; a refused commit must do the same
                        if shared_fail_commits.load(Ordering::SeqCst) > 0 {
                            shared_fail_commits.fetch_sub(1, Ordering::SeqCst);
                            Response::err("commit_failed", "injected commit failure")
                        } else {
                            publish(&shared_staged, &shared_active).await;
                            Response {
                                ok: true,
                                ..Response::default()
                            }
                        }
                    }
                    Request::Dump { .. } => {
                        let stored = shared_active.lock().await.clone();
                        Response {
                            ok: true,
                            rules: Some(
                                stored
                                    .into_iter()
                                    .map(|(rule_id, rule)| DumpedRule {
                                        rule_id,
                                        rule,
                                        vrf: "default".to_owned(),
                                    })
                                    .collect(),
                            ),
                            active: Some(true),
                            ..Response::default()
                        }
                    }
                    _ => Response::err("bad_request", "unexpected request"),
                };
                if !matches!(request, Request::Dump { .. }) {
                    let snapshot = shared_staged.lock().await.values().cloned().collect();
                    shared_staged_log.lock().await.push(snapshot);
                    log.lock().await.push(request);
                }
                let mut bytes = serde_json::to_vec(&response).expect("encode the response");
                bytes.push(b'\n');
                reader
                    .get_mut()
                    .write_all(&bytes)
                    .await
                    .expect("write the response");
            }
        });
        Self {
            socket,
            requests,
            staged,
            active,
            fail_commits,
            staged_log,
            server,
        }
    }

    fn client(&self) -> AgentClient {
        AgentClient::new(&self.socket)
    }

    async fn clear_rules(&self) {
        self.staged.lock().await.clear();
        self.active.lock().await.clear();
    }

    async fn requests(&self) -> Vec<Request> {
        std::mem::take(&mut *self.requests.lock().await)
    }

    async fn published(&self) -> Vec<RuleJson> {
        self.active.lock().await.values().cloned().collect()
    }

    async fn staged_snapshots(&self) -> Vec<Vec<RuleJson>> {
        std::mem::take(&mut *self.staged_log.lock().await)
    }

    fn fail_next_commit(&self) {
        self.fail_commits.fetch_add(1, Ordering::SeqCst);
    }
}

async fn publish(staged: &Rules, active: &Rules) {
    let published = staged.lock().await.clone();
    *active.lock().await = published;
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        self.server.abort();
        std::fs::remove_file(&self.socket).ok();
    }
}

fn socket_path() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after the epoch")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "flowspec-gobgp-sync-{}-{nanos}-{}.sock",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

fn route(rate: f32) -> api::Path {
    path(
        vec![component_rule(T_IP_PROTOCOL.into(), &[(0x81, 6)])],
        extcom_attrs(vec![extcom(api::extended_community::Extcom::TrafficRate(
            api::TrafficRateExtended { asn: 0, rate },
        ))]),
    )
}

fn other_route() -> api::Path {
    path(vec![prefix_rule(1, "192.0.2.0", 24, 0)], Vec::new())
}

fn third_route() -> api::Path {
    path(vec![prefix_rule(1, "198.51.100.0", 24, 0)], Vec::new())
}

fn redirect_route(local_admin: u32) -> api::Path {
    path(
        vec![component_rule(T_IP_PROTOCOL.into(), &[(0x81, 6)])],
        extcom_attrs(vec![extcom(
            api::extended_community::Extcom::RedirectTwoOctetAsSpecific(
                api::RedirectTwoOctetAsSpecificExtended {
                    asn: 65001,
                    local_admin,
                },
            ),
        )]),
    )
}

fn malformed_component_route() -> api::Path {
    path(vec![component_rule(14, &[(0x81, 6)])], Vec::new())
}

fn malformed_prefix_route() -> api::Path {
    path(vec![prefix_rule(1, "192.0.2.0", 24, 4)], Vec::new())
}

fn rule_of(path: &api::Path) -> RuleJson {
    convert::rule_from_path(path, Family::Ipv4)
        .expect("the fixture converts")
        .rule
}

fn nlri_of(path: &api::Path) -> String {
    convert::rule_from_path(path, Family::Ipv4)
        .expect("the fixture converts")
        .nlri_hex
}

/// The staged add a batched reconcile sends: no rule reaches the data plane
/// before the cycle's `Commit`.
fn add_rule(rule: RuleJson) -> Request {
    Request::AddRule {
        rule,
        vrf: None,
        commit: false,
    }
}

/// The committed add a SAFI-134 install sends: the mapped instance is one the
/// cycle's `Commit` — scoped to the adapter's own `default` — cannot publish.
fn committed_add_rule(rule: RuleJson) -> Request {
    Request::AddRule {
        rule,
        vrf: None,
        commit: true,
    }
}

/// The staged removal a batched reconcile sends; the cycle's `Commit`
/// publishes it together with every staged add.
fn del_rule(rule_id: u32) -> Request {
    Request::DelRule {
        rule_id,
        vrf: None,
        commit: false,
    }
}

fn commit() -> Request {
    Request::Commit { vrf: None }
}

#[tokio::test]
async fn a_poll_installs_keeps_an_unchanged_rule_and_withdraws_a_gone_route() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);
    let route = route(1_000.0);

    reconciler
        .apply(&client, std::slice::from_ref(&route), Family::Ipv4)
        .await;
    assert_eq!(
        agent.requests().await,
        vec![add_rule(rule_of(&route)), commit()],
        "the install is staged and the cycle commits it"
    );
    assert_eq!(agent.published().await.len(), 1);

    reconciler
        .apply(&client, std::slice::from_ref(&route), Family::Ipv4)
        .await;
    assert!(
        agent.requests().await.is_empty(),
        "a repeat poll must not change the agent's rule set"
    );

    reconciler.apply(&client, &[], Family::Ipv4).await;
    assert_eq!(
        agent.requests().await,
        vec![del_rule(1), commit()],
        "the removal is staged and the cycle commits it"
    );
    assert!(agent.published().await.is_empty());
}

#[tokio::test]
async fn changed_actions_replace_the_rule() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    assert_eq!(agent.requests().await.len(), 2);

    reconciler
        .apply(&client, &[route(2_000.0)], Family::Ipv4)
        .await;
    assert_eq!(
        agent.requests().await,
        vec![add_rule(rule_of(&route(2_000.0))), del_rule(1), commit(),],
        "the new rule is staged before the old rule's removal, and one commit publishes both"
    );
    let published = agent.published().await;
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].actions, rule_of(&route(2_000.0)).actions);
}

// given: a rule advertised with one action set and installed by the adapter
// when: gobgpd advertises different actions for the same NLRI
// then: the staged set covers the advertised NLRI after every request, so a
//       commit by another client at any step publishes a set that still
//       enforces a rule gobgpd advertises
#[tokio::test]
async fn a_replacement_never_stages_a_deletion_of_the_advertised_rule() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);
    let hex = nlri_of(&route(1_000.0));

    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    agent.requests().await;
    agent.staged_snapshots().await;

    for rate in [2_000.0, 3_000.0, 1_000.0] {
        reconciler
            .apply(&client, &[route(rate)], Family::Ipv4)
            .await;
        agent.requests().await;
        for snapshot in agent.staged_snapshots().await {
            assert!(
                snapshot
                    .iter()
                    .any(|rule| rule.nlri_hex.as_deref() == Some(hex.as_str())),
                "a commit landing now would publish a deletion of an advertised rule (rate {rate}): {snapshot:?}"
            );
        }
        let published = agent.published().await;
        assert_eq!(published.len(), 1, "rate {rate}: {published:?}");
        assert_eq!(published[0].actions, rule_of(&route(rate)).actions);
    }
}

// given: the replacement's first committed flip added the new rule, then the
//        adapter died before withdrawing the old one
// when: the next poll runs
// then: the duplicate is withdrawn, the surviving rule stays installed, and
//       the capacity-limited table regains its slot
#[tokio::test]
async fn an_interrupted_replacement_is_collapsed_on_the_next_poll() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    agent.requests().await;
    let new_rule = rule_of(&route(2_000.0));
    assert_eq!(
        client
            .add_rule(new_rule)
            .await
            .expect("the first flip commits"),
        2
    );
    assert_eq!(
        agent.published().await.len(),
        2,
        "the crash leaves two rules"
    );
    agent.requests().await;

    reconciler
        .apply(&client, &[route(2_000.0)], Family::Ipv4)
        .await;
    assert_eq!(
        agent.requests().await,
        vec![del_rule(1), commit()],
        "the orphaned rule is withdrawn and the new one is kept, in one commit"
    );
    let published = agent.published().await;
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].actions, rule_of(&route(2_000.0)).actions);

    let fresh = FakeAgent::start(0);
    let fresh_client = fresh.client();
    let mut reconciler = Reconciler::new(None);
    reconciler
        .apply(
            &fresh_client,
            &[route(1_000.0), other_route()],
            Family::Ipv4,
        )
        .await;
    assert_eq!(
        fresh.published().await.len(),
        2,
        "both slots are usable after the orphan is gone"
    );
}

#[tokio::test]
async fn a_full_table_withdraws_the_old_rule_then_commits_the_replacement() {
    // a table with two slots, both taken: the replacement cannot be staged
    // before the old rule's removal frees one
    let agent = FakeAgent::start_with(0, 2);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    assert_eq!(
        client
            .add_rule(rule_of(&other_route()))
            .await
            .expect("the table has room"),
        2,
        "another client adds a second rule, filling the table"
    );
    agent.requests().await;
    assert_eq!(agent.published().await.len(), 2, "every slot is taken");

    reconciler
        .apply(&client, &[route(2_000.0)], Family::Ipv4)
        .await;
    assert_eq!(
        agent.requests().await,
        vec![
            add_rule(rule_of(&route(2_000.0))),
            del_rule(1),
            add_rule(rule_of(&route(2_000.0))),
            commit(),
        ],
        "the full table rejects the replacement, the withdrawal frees its slot, and the one commit publishes both"
    );
    let published = agent.published().await;
    assert_eq!(published.len(), 2, "the table stays full: {published:?}");
    assert!(
        published
            .iter()
            .any(|rule| rule.actions == rule_of(&route(2_000.0)).actions),
        "the replacement is published: {published:?}"
    );
}

#[tokio::test]
async fn a_withdraw_path_deletes_the_rule() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    agent.requests().await;

    let mut withdrawn = route(1_000.0);
    withdrawn.is_withdraw = true;
    reconciler.apply(&client, &[withdrawn], Family::Ipv4).await;
    assert_eq!(
        agent.requests().await,
        vec![del_rule(1), commit()],
        "the withdraw path stages the removal and the cycle commits it"
    );
    assert!(agent.published().await.is_empty());
}

#[tokio::test]
async fn a_rejected_install_is_retried_on_the_next_poll() {
    let agent = FakeAgent::start(1);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    assert_eq!(
        agent.requests().await,
        vec![add_rule(rule_of(&route(1_000.0)))],
        "the first attempt reaches the agent and stages nothing"
    );

    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    assert_eq!(
        agent.requests().await,
        vec![add_rule(rule_of(&route(1_000.0))), commit()],
        "a rejected rule is staged and published again on the next poll"
    );
    assert_eq!(agent.published().await.len(), 1);
}

// given: the adapter installed a route, then the agent lost its state (a
// restart or an operator flush)
// when: the next poll runs
// then: the route is re-installed from the snapshot, not from send history
#[tokio::test]
async fn an_agent_that_lost_its_state_is_repaired() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    agent.requests().await;

    agent.clear_rules().await;
    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    let requests = agent.requests().await;
    assert_eq!(
        requests,
        vec![add_rule(rule_of(&route(1_000.0))), commit()],
        "the route is staged again and the cycle commits it"
    );
    assert_eq!(agent.published().await.len(), 1);
}

#[tokio::test]
async fn a_second_path_for_the_same_nlri_is_ignored() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    reconciler
        .apply(&client, &[route(1_000.0), route(2_000.0)], Family::Ipv4)
        .await;
    let requests = agent.requests().await;
    assert_eq!(
        requests,
        vec![add_rule(rule_of(&route(1_000.0))), commit()],
        "only the first path is staged"
    );
    let published = agent.published().await;
    assert_eq!(published.len(), 1);
    assert_eq!(
        published[0].actions,
        rule_of(&route(1_000.0)).actions,
        "the first path for an NLRI is the one installed"
    );
}

#[tokio::test]
async fn a_redirect_rule_needs_a_configured_egress_interface() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let hex = convert::rule_from_path(&redirect_route(7), Family::Ipv4)
        .expect("the fixture converts")
        .nlri_hex;

    let mut refused = Reconciler::new(None);
    refused
        .apply(&client, &[redirect_route(7)], Family::Ipv4)
        .await;
    assert!(
        agent.requests().await.is_empty(),
        "a redirect without --redirect-ifindex is not installed"
    );
    assert!(refused.unsatisfied.contains_key(&hex));

    let mut configured = Reconciler::new(Some(5));
    configured
        .apply(&client, &[redirect_route(7)], Family::Ipv4)
        .await;
    let mut installed = rule_of(&redirect_route(7));
    installed.actions[0].ifindex = Some(5);
    assert_eq!(
        agent.requests().await,
        vec![add_rule(installed), commit()],
        "the ifindex is filled at staging time"
    );
    let published = agent.published().await;
    let redirect = published[0]
        .actions
        .iter()
        .find(|action| action.kind == "redirect")
        .expect("the redirect action is installed");
    assert_eq!(redirect.redirect_id, Some(7));
    assert_eq!(
        redirect.ifindex,
        Some(5),
        "the ifindex is filled at install"
    );
    assert!(configured.unsatisfied.is_empty());
}

#[tokio::test]
async fn conversion_failures_are_keyed_by_nlri_identity() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    reconciler
        .apply(
            &client,
            &[malformed_component_route(), malformed_prefix_route()],
            Family::Ipv4,
        )
        .await;
    assert_eq!(
        reconciler.unsatisfied.len(),
        2,
        "each bad rule keeps its own reason: {:?}",
        reconciler.unsatisfied
    );
    assert!(
        !reconciler.unsatisfied.contains_key("<conversion>"),
        "conversion failures must not share one key: {:?}",
        reconciler.unsatisfied
    );
    assert!(agent.requests().await.is_empty());

    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    assert!(
        reconciler.unsatisfied.is_empty(),
        "a poison rule that left the snapshot stops being reported: {:?}",
        reconciler.unsatisfied
    );
}

#[tokio::test]
async fn a_withdraw_path_that_does_not_convert_is_not_reported_unenforced() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    let mut withdrawn = malformed_component_route();
    withdrawn.is_withdraw = true;
    reconciler.apply(&client, &[withdrawn], Family::Ipv4).await;

    assert!(
        reconciler.unsatisfied.is_empty(),
        "a failed conversion of a withdrawal has nothing to enforce"
    );
    assert!(agent.requests().await.is_empty());
}

// given: a snapshot that installs, replaces and withdraws rules in one poll
// when: the cycle runs
// then: every change is staged and the whole cycle costs exactly one commit
#[tokio::test]
async fn a_cycle_publishes_every_staged_change_with_one_commit() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    reconciler
        .apply(&client, &[route(1_000.0), other_route()], Family::Ipv4)
        .await;
    assert_eq!(
        agent.requests().await,
        vec![
            add_rule(rule_of(&route(1_000.0))),
            add_rule(rule_of(&other_route())),
            commit(),
        ],
        "two installs share the cycle's commit"
    );

    // route(1_000.0) changes, other_route() disappears, third_route() appears
    reconciler
        .apply(&client, &[route(2_000.0), third_route()], Family::Ipv4)
        .await;
    let requests = agent.requests().await;
    assert_eq!(
        requests,
        vec![
            add_rule(rule_of(&route(2_000.0))),
            del_rule(1),
            add_rule(rule_of(&third_route())),
            del_rule(2),
            commit(),
        ],
        "one commit publishes the replacement, the install and the withdrawal"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|request| matches!(request, Request::Commit { .. }))
            .count(),
        1,
        "a reconcile cycle publishes once"
    );
    let published = agent.published().await;
    assert_eq!(published.len(), 2, "{published:?}");
    assert!(
        published
            .iter()
            .any(|rule| rule.actions == rule_of(&route(2_000.0)).actions),
        "the replacement is published: {published:?}"
    );
    assert!(
        published
            .iter()
            .any(|rule| rule.nlri_hex == rule_of(&third_route()).nlri_hex),
        "the new route is published: {published:?}"
    );
}

// given: a cycle staged its rules and the adapter died before the commit, so
//        the agent still holds them staged but the dump cannot show them
// when: a fresh adapter (its in-memory state gone) reconciles the snapshot
// then: the duplicate rejection makes it publish the staging set, and the poll
//       after that adopts the rules from the dump
#[tokio::test]
async fn a_crash_before_the_commit_is_repaired_on_the_next_poll() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let route = route(1_000.0);

    assert_eq!(
        client
            .stage_add_rule(rule_of(&route))
            .await
            .expect("the agent stages the rule"),
        AddOutcome::Installed(1),
        "the first adapter stages the rule and dies before its commit"
    );
    assert!(agent.published().await.is_empty());
    agent.requests().await;

    let mut restarted = Reconciler::new(None);
    restarted
        .apply(&client, std::slice::from_ref(&route), Family::Ipv4)
        .await;
    assert_eq!(
        agent.requests().await,
        vec![add_rule(rule_of(&route))],
        "the restarted adapter's install is rejected as a duplicate of the staged rule"
    );
    assert!(
        agent.published().await.is_empty(),
        "the rejection alone publishes nothing"
    );

    restarted
        .apply(&client, std::slice::from_ref(&route), Family::Ipv4)
        .await;
    assert_eq!(
        agent.requests().await,
        vec![commit()],
        "the next poll publishes the staging set the crash left behind"
    );
    assert_eq!(agent.published().await.len(), 1);

    restarted
        .apply(&client, std::slice::from_ref(&route), Family::Ipv4)
        .await;
    assert!(
        agent.requests().await.is_empty(),
        "the rule is adopted from the dump"
    );
    assert!(restarted.unsatisfied.is_empty());
}

// given: a snapshot of 1,024 rules (the count a full 0.3.0-era table holds)
// when: the adapter reconciles it from a cold agent
// then: 1,024 staged adds cost one commit, so the reconcile is one flip and
//       not 1,024
#[tokio::test]
async fn a_table_sized_reconcile_publishes_with_one_commit() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    // the octets derive from the rule index, so every rule is a distinct /32
    let paths: Vec<api::Path> = (0..1024u32)
        .map(|i| {
            path(
                vec![prefix_rule(
                    1,
                    &format!("192.0.{}.{}", i >> 8, i & 0xff),
                    32,
                    0,
                )],
                Vec::new(),
            )
        })
        .collect();

    reconciler.apply(&client, &paths, Family::Ipv4).await;
    let requests = agent.requests().await;
    assert_eq!(requests.len(), 1025, "1,024 adds and one commit");
    assert!(
        requests[..1024]
            .iter()
            .all(|request| matches!(request, Request::AddRule { commit: false, .. })),
        "every install is staged"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|request| matches!(request, Request::Commit { .. }))
            .count(),
        1,
        "the whole reconcile publishes once"
    );
    assert_eq!(*requests.last().expect("a request"), commit());
    assert_eq!(agent.published().await.len(), 1024);
}

// given: a table with a single free slot and a snapshot of three rules
// when: the cycle fills the slot and the next rule finds the table full
// then: the rules staged before the full table are published right away and
//       the rules that do not fit are reported unenforced, not staged
#[tokio::test]
async fn a_full_table_mid_batch_publishes_the_rules_staged_before_it() {
    let agent = FakeAgent::start_with(0, 1);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    reconciler
        .apply(
            &client,
            &[route(1_000.0), other_route(), third_route()],
            Family::Ipv4,
        )
        .await;
    assert_eq!(
        agent.requests().await,
        vec![
            add_rule(rule_of(&route(1_000.0))),
            add_rule(rule_of(&other_route())),
            commit(),
            add_rule(rule_of(&third_route())),
        ],
        "the rule that fit is published at the full table, and the rest is still reported per rule"
    );
    let published = agent.published().await;
    assert_eq!(published.len(), 1, "{published:?}");
    assert_eq!(published[0].actions, rule_of(&route(1_000.0)).actions);
    assert_eq!(
        reconciler.unsatisfied.len(),
        2,
        "both rules that did not fit are reported: {:?}",
        reconciler.unsatisfied
    );
}

// given: the agent refuses the cycle's commit
// when: the next poll runs
// then: it retries that commit before it reconciles, instead of re-staging a
//       rule the agent still holds as staged (a duplicate)
#[tokio::test]
async fn a_failed_commit_is_retried_before_the_next_poll_reconciles() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);
    let route = route(1_000.0);

    agent.fail_next_commit();
    reconciler
        .apply(&client, std::slice::from_ref(&route), Family::Ipv4)
        .await;
    assert_eq!(
        agent.requests().await,
        vec![add_rule(rule_of(&route)), commit()],
        "the commit that failed published nothing"
    );
    assert!(agent.published().await.is_empty());

    reconciler
        .apply(&client, std::slice::from_ref(&route), Family::Ipv4)
        .await;
    assert_eq!(
        agent.requests().await,
        vec![commit()],
        "the next poll publishes the staged rule before it looks at the snapshot"
    );
    let published = agent.published().await;
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].actions, rule_of(&route).actions);

    reconciler
        .apply(&client, std::slice::from_ref(&route), Family::Ipv4)
        .await;
    assert!(
        agent.requests().await.is_empty(),
        "the retried commit leaves nothing to reconcile"
    );
}

fn vpn_route(rd: u32, prefix: &str) -> api::Path {
    vpn_path(
        rd_as2(65000, rd),
        vec![prefix_rule(1, prefix, 24, 0)],
        Vec::new(),
    )
}

fn vpn_rule_of(path: &api::Path) -> RuleJson {
    convert::vpn_rule_from_path(path, Family::Ipv4)
        .expect("the fixture converts")
        .into_rule(Family::Ipv4)
        .rule
}

// A SAFI-134 snapshot reaches the agent as an RD-framed rule with the safi
// selector, and the install carries its commit: the mapped instance is one the
// adapter's own default-scoped cycle commit cannot publish.
#[tokio::test]
async fn a_safi_134_snapshot_is_forwarded_with_its_safi() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);
    let route = vpn_route(1, "192.168.100.0");

    reconciler
        .apply_safi(
            &client,
            std::slice::from_ref(&route),
            Family::Ipv4,
            convert::Safi::FlowSpecVpn,
        )
        .await;

    let expected = vpn_rule_of(&route);
    assert_eq!(expected.safi, Some(SAFI_FLOW_SPEC_VPN));
    assert_eq!(
        agent.requests().await,
        vec![committed_add_rule(expected.clone())],
        "the RD-framed rule is forwarded with the safi selector and its own commit"
    );
    assert_eq!(agent.published().await, vec![expected]);
}

// Two route distinguishers mapped to one VRF state one policy. The first
// committed add publishes it; the agent answers the second with a duplicate
// naming it, so the adapter binds the second identity to that rule instead of
// reporting a failure or withdrawing a rule the first identity still needs.
#[tokio::test]
async fn a_second_rd_mapped_to_one_vrf_binds_to_the_published_rule() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);
    let first = vpn_route(1, "192.168.100.0");
    let second = vpn_route(2, "192.168.100.0");

    // the first poll stages the first rule and is told the second duplicates
    // it; the cycle's commit publishes it, so the next poll binds the second
    reconciler
        .apply_safi(
            &client,
            &[first.clone(), second.clone()],
            Family::Ipv4,
            convert::Safi::FlowSpecVpn,
        )
        .await;
    reconciler
        .apply_safi(
            &client,
            &[first.clone(), second.clone()],
            Family::Ipv4,
            convert::Safi::FlowSpecVpn,
        )
        .await;

    assert_eq!(agent.published().await.len(), 1, "one policy, not two");
    assert!(
        reconciler.unsatisfied.is_empty(),
        "both identities report the rule enforced: {:?}",
        reconciler.unsatisfied
    );

    // the first identity leaves the snapshot: the rule it shares with the
    // second must stay published
    reconciler
        .apply_safi(
            &client,
            std::slice::from_ref(&second),
            Family::Ipv4,
            convert::Safi::FlowSpecVpn,
        )
        .await;
    assert!(
        agent
            .requests()
            .await
            .iter()
            .all(|request| !matches!(request, Request::DelRule { .. })),
        "the shared rule must not be withdrawn while one identity still states it"
    );
    assert_eq!(agent.published().await.len(), 1);
    assert!(reconciler.unsatisfied.is_empty());
}

// An unmappable VPN path is reported under its own identity: two rules that
// differ only in their route distinguisher must not share one key.
#[tokio::test]
async fn two_unconvertible_vpn_paths_keep_distinct_identities() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);
    // component type 14 makes both paths fail to convert; only the RD differs
    let first = vpn_path(
        rd_as2(65000, 1),
        vec![component_rule(14, &[(0x81, 6)])],
        Vec::new(),
    );
    let second = vpn_path(
        rd_as2(65000, 3),
        vec![component_rule(14, &[(0x81, 6)])],
        Vec::new(),
    );

    reconciler
        .apply_safi(
            &client,
            &[first, second],
            Family::Ipv4,
            convert::Safi::FlowSpecVpn,
        )
        .await;

    assert_eq!(
        reconciler.unsatisfied.len(),
        2,
        "each RD keeps its own unsatisfied key: {:?}",
        reconciler.unsatisfied
    );
    assert!(
        reconciler
            .unsatisfied
            .keys()
            .all(|key| key.starts_with("vpnflowspec:65000:")),
        "{:?}",
        reconciler.unsatisfied
    );
    assert!(agent.requests().await.is_empty());
}
