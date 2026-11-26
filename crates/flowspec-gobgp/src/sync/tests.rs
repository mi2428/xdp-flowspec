use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use flowspec_common::fib::MAX_RULES;
use flowspec_common::proto::{DumpedRule, Request, Response, RuleJson};
use flowspec_common::wire::{Family, T_IP_PROTOCOL};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::Mutex;

use super::*;
use crate::api;
use crate::convert::fixtures::{component_rule, extcom, extcom_attrs, path, prefix_rule};

type RequestLog = Arc<Mutex<Vec<Request>>>;
type Rules = Arc<Mutex<HashMap<u32, RuleJson>>>;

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
    unstaged_publishes: Arc<AtomicUsize>,
    server: tokio::task::JoinHandle<()>,
}

impl FakeAgent {
    fn start(reject_adds: usize) -> Self {
        let socket = socket_path();
        let listener = UnixListener::bind(&socket).expect("bind the fake agent");
        let requests: RequestLog = Arc::new(Mutex::new(Vec::new()));
        let staged: Rules = Arc::new(Mutex::new(HashMap::new()));
        let active: Rules = Arc::new(Mutex::new(HashMap::new()));
        let unstaged_publishes = Arc::new(AtomicUsize::new(0));
        let log = Arc::clone(&requests);
        let shared_staged = Arc::clone(&staged);
        let shared_active = Arc::clone(&active);
        let unstaged = Arc::clone(&unstaged_publishes);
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
                    Request::AddRule { rule, commit } => {
                        adds += 1;
                        if adds <= reject_adds {
                            Response::err("invalid_rule", "injected failure")
                        } else if shared_staged.lock().await.len() >= MAX_RULES {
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
                    Request::DelRule { rule_id, commit } => {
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
                    Request::Dump => {
                        let stored = shared_active.lock().await.clone();
                        Response {
                            ok: true,
                            rules: Some(
                                stored
                                    .into_iter()
                                    .map(|(rule_id, rule)| DumpedRule { rule_id, rule })
                                    .collect(),
                            ),
                            active: Some(true),
                            ..Response::default()
                        }
                    }
                    _ => Response::err("bad_request", "unexpected request"),
                };
                if !matches!(request, Request::Dump) {
                    log.lock().await.push(request);
                }
                let staged_now = shared_staged.lock().await;
                let active_now = shared_active.lock().await;
                if active_now.keys().any(|id| !staged_now.contains_key(id)) {
                    unstaged.fetch_add(1, Ordering::SeqCst);
                }
                drop(staged_now);
                drop(active_now);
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
            unstaged_publishes,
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

    fn unstaged_publishes(&self) -> usize {
        self.unstaged_publishes.load(Ordering::SeqCst)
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

fn is_add_rule(request: &Request) -> bool {
    matches!(request, Request::AddRule { commit: true, .. })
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
    let installed = agent.requests().await;
    assert_eq!(installed.len(), 1);
    assert!(is_add_rule(&installed[0]), "{:?}", installed[0]);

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
        vec![Request::DelRule {
            rule_id: 1,
            commit: true
        }]
    );
    assert_eq!(agent.unstaged_publishes(), 0);
}

#[tokio::test]
async fn changed_actions_replace_the_rule() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    assert_eq!(agent.requests().await.len(), 1);

    reconciler
        .apply(&client, &[route(2_000.0)], Family::Ipv4)
        .await;
    let replacement = agent.requests().await;
    assert_eq!(replacement.len(), 2, "{replacement:?}");
    assert!(
        is_add_rule(&replacement[0]),
        "the replacement is committed before the old rule leaves: {:?}",
        replacement[0]
    );
    assert_eq!(
        replacement[1],
        Request::DelRule {
            rule_id: 1,
            commit: true
        }
    );
    let published = agent.published().await;
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].actions, rule_of(&route(2_000.0)).actions);
}

// given: a rule advertised with one action set and installed by the adapter
// when: gobgpd advertises different actions for the same NLRI
// then: every step of the replacement keeps a published rule staged, so no
//       crash or concurrent client commit can publish a deletion of a rule
//       gobgpd still advertises
#[tokio::test]
async fn a_replacement_never_stages_a_deletion_of_the_advertised_rule() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    agent.requests().await;

    for rate in [2_000.0, 3_000.0, 1_000.0] {
        reconciler
            .apply(&client, &[route(rate)], Family::Ipv4)
            .await;
        agent.requests().await;
        assert_eq!(
            agent.unstaged_publishes(),
            0,
            "a replacement staged a deletion of a published rule (rate {rate})"
        );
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
        vec![Request::DelRule {
            rule_id: 1,
            commit: true
        }],
        "the orphaned rule is withdrawn and the new one is kept"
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
    let agent = FakeAgent::start(0);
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
        "another client adds a second rule"
    );
    // The remaining slots fill with distinct prefixes: the table holds
    // MAX_RULES rules, so the reconciler's replacement cannot install
    // before its own old rule is withdrawn. The fill derives its octets
    // from the slot index ((i >> 8, i & 0xff)), spanning as many /24s as
    // MAX_RULES/256 — a single 192.0.2.0/24 carries only 256 distinct /32
    // hosts.
    for i in 0..(MAX_RULES - 2) {
        let addr = format!("192.0.{}.{}", i >> 8, i & 0xff);
        client
            .add_rule(rule_of(&path(
                vec![prefix_rule(1, &addr, 32, 0)],
                Vec::new(),
            )))
            .await
            .expect("the table has room");
    }
    agent.requests().await;

    reconciler
        .apply(&client, &[route(2_000.0)], Family::Ipv4)
        .await;
    let replacement = agent.requests().await;
    assert_eq!(replacement.len(), 3, "{replacement:?}");
    assert!(
        is_add_rule(&replacement[0]),
        "the replacement is tried before the old rule goes: {:?}",
        replacement[0]
    );
    assert_eq!(
        replacement[1],
        Request::DelRule {
            rule_id: 1,
            commit: true
        },
        "no room for both rules: the old one is withdrawn with a committed flip"
    );
    assert!(is_add_rule(&replacement[2]), "{:?}", replacement[2]);
    assert_eq!(agent.unstaged_publishes(), 0);
    let published = agent.published().await;
    assert_eq!(published.len(), MAX_RULES);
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
        vec![Request::DelRule {
            rule_id: 1,
            commit: true
        }]
    );
}

#[tokio::test]
async fn a_rejected_install_is_retried_on_the_next_poll() {
    let agent = FakeAgent::start(1);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    assert!(
        is_add_rule(&agent.requests().await[0]),
        "the first attempt reaches the agent"
    );

    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    let retry = agent.requests().await;
    assert_eq!(retry.len(), 1, "{retry:?}");
    assert!(is_add_rule(&retry[0]), "a rejected rule is installed again");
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
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(is_add_rule(&requests[0]), "{requests:?}");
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
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(is_add_rule(&requests[0]));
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
    assert_eq!(agent.requests().await.len(), 1);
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
