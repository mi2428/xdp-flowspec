use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use flowspec_common::proto::{Op, Request, Response, RuleJson};
use flowspec_common::vrf::{VrfTable, DEFAULT_VRF};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use super::*;
use crate::test_support::{numeric, prefix_rule, redirect, FakeFib, Faults, ManualClock};

fn socket_path(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let unique = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "flowspec-agent-{tag}-{}-{unique}.sock",
        std::process::id()
    ))
}

fn dump() -> Request {
    Request::Dump {
        vrf: None,
        rd: None,
        all: false,
    }
}

fn dump_in(vrf: &str) -> Request {
    Request::Dump {
        vrf: Some(vrf.to_owned()),
        rd: None,
        all: false,
    }
}

fn commit() -> Request {
    Request::Commit {
        vrf: None,
        rd: None,
    }
}

fn add(rule: RuleJson, commit: bool) -> Request {
    Request::AddRule {
        rule,
        vrf: None,
        commit,
    }
}

fn flush_staged() -> Request {
    Request::Flush {
        vrf: None,
        commit: false,
        all_staged: false,
    }
}

fn flush_all_staged() -> Request {
    Request::Flush {
        vrf: None,
        commit: false,
        all_staged: true,
    }
}

fn flush_committed() -> Request {
    Request::Flush {
        vrf: None,
        commit: true,
        all_staged: false,
    }
}

fn router<C: Clock + 'static>(
    stores: Vec<(&str, RuleStore<FakeFib, C>)>,
    table: Option<VrfTable>,
) -> Arc<Router<FakeFib, C>> {
    let mut map = BTreeMap::new();
    for (name, store) in stores {
        map.insert(name.to_owned(), Arc::new(Mutex::new(store)));
    }
    // A table path that does not exist exercises the keep-the-previous-table
    // policy: the seeding table stays in effect.
    let table = table.map(|table| (PathBuf::from("/tmp/flowspec-test-vrf-table.json"), table));
    Arc::new(Router::new(map, table))
}

async fn start_router<C: Clock + 'static>(
    router: Arc<Router<FakeFib, C>>,
) -> (PathBuf, tokio::task::JoinHandle<Result<()>>) {
    let path = socket_path("test");
    let listener = UnixListener::bind(&path).expect("bind the test socket");
    let control = tokio::spawn(serve_on(listener, router));
    (path, control)
}

async fn start() -> (PathBuf, tokio::task::JoinHandle<Result<()>>) {
    start_with_stores(vec![(
        DEFAULT_VRF,
        RuleStore::new(FakeFib::default(), ManualClock::new()),
    )])
    .await
}

async fn start_with_stores<C: Clock + 'static>(
    stores: Vec<(&str, RuleStore<FakeFib, C>)>,
) -> (PathBuf, tokio::task::JoinHandle<Result<()>>) {
    start_router(router(stores, None)).await
}

async fn start_with_store<C: Clock + 'static>(
    store: RuleStore<FakeFib, C>,
) -> (PathBuf, tokio::task::JoinHandle<Result<()>>) {
    start_with_stores(vec![(DEFAULT_VRF, store)]).await
}

async fn start_with_timeouts(timeouts: Timeouts) -> (PathBuf, tokio::task::JoinHandle<Result<()>>) {
    let path = socket_path("timeout");
    let listener = UnixListener::bind(&path).expect("bind the test socket");
    let router = router(
        vec![(
            DEFAULT_VRF,
            RuleStore::new(FakeFib::default(), ManualClock::new()),
        )],
        None,
    );
    let control = tokio::spawn(serve_on_with(listener, router, timeouts));
    (path, control)
}

async fn start_with_faults() -> (PathBuf, tokio::task::JoinHandle<Result<()>>, Arc<Faults>) {
    let faults = Arc::new(Faults::default());
    let store = RuleStore::new(
        FakeFib::with_faults(Arc::clone(&faults)),
        ManualClock::new(),
    );
    let (path, control) = start_with_store(store).await;
    (path, control, faults)
}

struct Client {
    stream: BufReader<UnixStream>,
    buffered: Vec<u8>,
}

impl Client {
    async fn connect(path: &std::path::Path) -> Self {
        let stream = UnixStream::connect(path).await.expect("connect");
        Self {
            stream: BufReader::new(stream),
            buffered: Vec::new(),
        }
    }

    async fn send(&mut self, request: &Request) -> Response {
        let mut line = serde_json::to_vec(request).expect("encode the request");
        line.push(b'\n');
        self.write(&line).await
    }

    async fn send_raw(&mut self, line: &[u8]) -> Response {
        self.write(line).await
    }

    async fn write(&mut self, line: &[u8]) -> Response {
        self.stream
            .get_mut()
            .write_all(line)
            .await
            .expect("write the request");
        self.read().await
    }

    async fn read(&mut self) -> Response {
        loop {
            if let Some(newline) = self.buffered.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.buffered.drain(..=newline).collect();
                return serde_json::from_slice(&line[..line.len() - 1]).expect("a JSON response");
            }
            let read = self
                .stream
                .read_until(b'\n', &mut self.buffered)
                .await
                .expect("read a response");
            assert!(read > 0, "the server closed the control connection");
        }
    }
}

/// A clock whose sleeps block until the test opens the gate, so a commit can
/// be held inside its grace window while other requests run.
#[derive(Clone)]
struct GatedClock {
    now: Arc<StdMutex<Instant>>,
    sleeps: Arc<StdMutex<Vec<Duration>>>,
    open: Arc<AtomicBool>,
    gate: Arc<tokio::sync::Notify>,
}

impl GatedClock {
    fn new() -> Self {
        Self {
            now: Arc::new(StdMutex::new(Instant::now())),
            sleeps: Arc::new(StdMutex::new(Vec::new())),
            open: Arc::new(AtomicBool::new(false)),
            gate: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn open(&self) {
        self.open.store(true, Ordering::SeqCst);
        self.gate.notify_waiters();
    }

    fn sleeps(&self) -> Vec<Duration> {
        self.sleeps.lock().unwrap().clone()
    }
}

impl Clock for GatedClock {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap()
    }

    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            self.sleeps.lock().unwrap().push(duration);
            while !self.open.load(Ordering::SeqCst) {
                self.gate.notified().await;
            }
            *self.now.lock().unwrap() += duration;
        })
    }
}

#[tokio::test]
async fn control_socket_applies_an_add_rule_with_commit() {
    let (path, control) = start().await;
    let mut client = Client::connect(&path).await;

    let added = client
        .send(&add(prefix_rule("192.0.2.0", 24, 25), true))
        .await;
    assert!(added.ok, "{added:?}");
    assert_eq!(added.rule_id, Some(1));

    let dumped = client.send(&dump()).await;
    assert_eq!(dumped.rules.as_ref().map(Vec::len), Some(1));
    assert_eq!(dumped.active, Some(true));
    assert_eq!(dumped.rules.as_ref().map(|rules| rules[0].rule_id), Some(1));
    assert_eq!(
        dumped.rules.as_ref().map(|rules| rules[0].vrf.as_str()),
        Some(DEFAULT_VRF),
        "the dump row names the instance that holds the rule"
    );

    control.abort();
    std::fs::remove_file(&path).expect("remove the test socket");
}

#[tokio::test]
async fn control_socket_answers_a_malformed_line_with_bad_request() {
    let (path, control) = start().await;
    let mut client = Client::connect(&path).await;

    let response = client.send_raw(b"{\"op\":\"rewrite_everything\"}\n").await;
    assert!(!response.ok);
    assert_eq!(response.error.as_deref(), Some("bad_request"));

    control.abort();
    std::fs::remove_file(&path).expect("remove the test socket");
}

#[tokio::test]
async fn control_socket_reports_an_invalid_rule() {
    let (path, control) = start().await;
    let mut client = Client::connect(&path).await;

    let mut bad = prefix_rule("192.0.2.0", 24, 25);
    bad.components.push(numeric("mpls-label", Op::Eq, 1));
    let response = client.send(&add(bad, true)).await;
    assert!(!response.ok);
    assert_eq!(response.error.as_deref(), Some("invalid_rule"));

    control.abort();
    std::fs::remove_file(&path).expect("remove the test socket");
}

#[tokio::test]
async fn a_dump_during_the_commit_grace_is_served_without_waiting() {
    let clock = GatedClock::new();
    let (path, control) = start_with_store(RuleStore::new(FakeFib::default(), clock.clone())).await;
    let mut publisher = Client::connect(&path).await;
    let mut reader = Client::connect(&path).await;

    let added = publisher
        .send(&add(prefix_rule("192.0.2.0", 24, 25), true))
        .await;
    assert!(added.ok, "{added:?}");

    // the next commit owes the retired buffer one grace period
    let pending = tokio::spawn(async move { publisher.send(&commit()).await });
    tokio::time::timeout(Duration::from_secs(5), async {
        while clock.sleeps().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the second commit waits out the grace");

    let dumped = tokio::time::timeout(Duration::from_secs(5), reader.send(&dump()))
        .await
        .expect("the dump is not blocked by the grace sleep");
    assert!(dumped.ok, "{dumped:?}");
    assert_eq!(
        dumped.rules.as_ref().map(Vec::len),
        Some(1),
        "the waiting commit has not published yet"
    );

    clock.open();
    let committed = pending.await.expect("the commit task");
    assert!(committed.ok, "{committed:?}");

    control.abort();
    std::fs::remove_file(&path).expect("remove the test socket");
}

#[tokio::test(start_paused = true)]
async fn a_silent_connection_is_closed_after_the_idle_budget() {
    let timeouts = Timeouts {
        idle: Duration::from_secs(30),
        partial: Duration::from_secs(5),
    };
    let (path, control) = start_with_timeouts(timeouts).await;
    let mut stream = UnixStream::connect(&path).await.expect("connect");

    // let the server accept and arm its idle timer, then overshoot it
    tokio::time::sleep(Duration::from_millis(1)).await;
    tokio::time::advance(Duration::from_secs(31)).await;

    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        let mut buffer = [0u8; 1];
        stream.read(&mut buffer).await
    })
    .await
    .expect("the server closes the idle connection")
    .expect("reading from the closed connection");
    assert_eq!(closed, 0, "a silent connection is dropped, not kept open");

    control.abort();
    std::fs::remove_file(&path).ok();
}

#[tokio::test(start_paused = true)]
async fn a_partial_line_is_closed_after_the_partial_budget() {
    let timeouts = Timeouts {
        idle: Duration::from_secs(30),
        partial: Duration::from_secs(5),
    };
    let (path, control) = start_with_timeouts(timeouts).await;
    let mut stream = UnixStream::connect(&path).await.expect("connect");
    stream
        .write_all(b"{\"op\":")
        .await
        .expect("write a partial line");

    tokio::time::sleep(Duration::from_millis(1)).await;
    // past the partial budget, well before the idle one
    tokio::time::advance(Duration::from_secs(6)).await;

    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        let mut buffer = [0u8; 1];
        stream.read(&mut buffer).await
    })
    .await
    .expect("the server closes a half-sent request")
    .expect("reading from the closed connection");
    assert_eq!(closed, 0);

    control.abort();
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn a_failed_del_commit_keeps_the_rule_staged() {
    let (path, control, faults) = start_with_faults().await;
    let mut client = Client::connect(&path).await;

    let added = client
        .send(&add(prefix_rule("192.0.2.0", 24, 25), false))
        .await;
    let rule_id = added.rule_id.expect("a staged rule id");

    faults.fail_flip_active();
    let failed = client
        .send(&Request::DelRule {
            rule_id,
            vrf: None,
            rd: None,
            force: false,
            commit: true,
        })
        .await;
    assert!(!failed.ok);
    assert_eq!(failed.error.as_deref(), Some("commit_failed"));

    // nothing was published, so the deletion must still be staged: the retry
    // would answer unknown_rule if the store had kept the failed mutation
    faults.clear();
    let retried = client
        .send(&Request::DelRule {
            rule_id,
            vrf: None,
            rd: None,
            force: false,
            commit: true,
        })
        .await;
    assert!(retried.ok, "{retried:?}");

    control.abort();
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn a_failed_flush_commit_keeps_the_staged_rules() {
    let (path, control, faults) = start_with_faults().await;
    let mut client = Client::connect(&path).await;

    for (addr, port) in [("192.0.2.0", 25), ("198.51.100.0", 443)] {
        let added = client.send(&add(prefix_rule(addr, 24, port), false)).await;
        assert!(added.ok, "{added:?}");
    }

    faults.fail_flip_active();
    let failed = client.send(&flush_committed()).await;
    assert!(!failed.ok);
    assert_eq!(failed.error.as_deref(), Some("commit_failed"));

    faults.clear();
    let committed = client.send(&commit()).await;
    assert!(committed.ok, "{committed:?}");
    let dumped = client.send(&dump()).await;
    assert_eq!(
        dumped.rules.as_ref().map(Vec::len),
        Some(2),
        "the failed flush must not empty the staged set"
    );

    control.abort();
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn a_failed_add_commit_leaves_nothing_staged() {
    let (path, control, faults) = start_with_faults().await;
    let mut client = Client::connect(&path).await;

    faults.fail_flip_active();
    let failed = client
        .send(&add(prefix_rule("192.0.2.0", 24, 25), true))
        .await;
    assert!(!failed.ok);
    assert_eq!(failed.error.as_deref(), Some("commit_failed"));

    faults.clear();
    let committed = client.send(&commit()).await;
    assert!(committed.ok, "{committed:?}");
    let dumped = client.send(&dump()).await;
    assert_eq!(
        dumped.rules.as_ref().map(Vec::len),
        Some(0),
        "the rolled-back add must not be published by the next commit"
    );

    control.abort();
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn a_post_flip_failure_does_not_undo_a_published_add() {
    let (path, control, faults) = start_with_faults().await;
    let mut client = Client::connect(&path).await;

    faults.fail_zero_rule_state();
    let added = client
        .send(&add(prefix_rule("192.0.2.0", 24, 25), true))
        .await;
    assert!(
        added.ok,
        "the flip published the rule; a best-effort reset must not fail the commit: {added:?}"
    );

    let dumped = client.send(&dump()).await;
    assert_eq!(dumped.rules.as_ref().map(Vec::len), Some(1));
    assert_eq!(dumped.active, Some(true));

    control.abort();
    std::fs::remove_file(&path).ok();
}

// The headline Phase C property on the control path: the same rule in two
// instances is two rules with two ids and two independent tables.
#[tokio::test]
async fn two_instances_keep_independent_tables() {
    let (path, control) = start_with_stores(vec![
        (
            DEFAULT_VRF,
            RuleStore::new(FakeFib::default(), ManualClock::new()),
        ),
        (
            "blue",
            RuleStore::new(FakeFib::default(), ManualClock::new()),
        ),
    ])
    .await;
    let mut client = Client::connect(&path).await;

    let rule = prefix_rule("192.168.100.2", 32, 25);
    let added = client
        .send(&Request::AddRule {
            rule: rule.clone(),
            vrf: Some("blue".to_owned()),
            commit: true,
        })
        .await;
    assert!(added.ok, "{added:?}");
    assert_eq!(added.rule_id, Some(1), "each instance counts from 1");

    let blue = client.send(&dump_in("blue")).await;
    assert_eq!(blue.rules.as_ref().map(Vec::len), Some(1));
    assert_eq!(
        blue.rules.as_ref().map(|rules| rules[0].vrf.as_str()),
        Some("blue")
    );
    let default = client.send(&dump()).await;
    assert_eq!(
        default.rules.as_ref().map(Vec::len),
        Some(0),
        "the blue rule must not be visible in default"
    );

    // The same policy in the other instance is a second rule: nothing is
    // shared between instances.
    let duplicated = client
        .send(&Request::AddRule {
            rule,
            vrf: None,
            commit: true,
        })
        .await;
    assert!(duplicated.ok, "{duplicated:?}");
    assert_eq!(duplicated.rule_id, Some(1));
    assert_eq!(
        client.send(&dump()).await.rules.as_ref().map(Vec::len),
        Some(1)
    );

    // An administrative request scoped to one instance leaves the other alone.
    let flushed = client
        .send(&Request::Flush {
            vrf: Some("blue".to_owned()),
            commit: true,
            all_staged: false,
        })
        .await;
    assert!(flushed.ok, "{flushed:?}");
    assert_eq!(
        client
            .send(&dump_in("blue"))
            .await
            .rules
            .as_ref()
            .map(Vec::len),
        Some(0)
    );
    assert_eq!(
        client.send(&dump()).await.rules.as_ref().map(Vec::len),
        Some(1)
    );

    control.abort();
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn an_unknown_instance_is_refused_with_the_served_names() {
    let (path, control) = start().await;
    let mut client = Client::connect(&path).await;

    for request in [
        dump_in("red"),
        Request::Stats {
            vrf: Some("red".to_owned()),
            all: false,
        },
        Request::Commit {
            vrf: Some("red".to_owned()),
            rd: None,
        },
        Request::AddRule {
            rule: prefix_rule("192.0.2.0", 24, 25),
            vrf: Some("red".to_owned()),
            commit: false,
        },
    ] {
        let response = client.send(&request).await;
        assert!(!response.ok, "{request:?}");
        assert_eq!(
            response.error.as_deref(),
            Some("unknown_vrf"),
            "{request:?}"
        );
        assert_eq!(
            response.message.as_deref(),
            Some("no VRF instance named \"red\"; this agent serves: default"),
            "{request:?}"
        );
    }

    control.abort();
    std::fs::remove_file(&path).ok();
}

fn vrf_table() -> VrfTable {
    VrfTable::parse(
        r#"{
            "ifaces": [
                {"iface": "fs-a", "vrf": "default"},
                {"iface": "fs-e", "vrf": "blue"}
            ],
            "rds": [{"rd-as2": {"asn": 65000, "assigned": 1}, "vrf": "blue"}]
        }"#,
    )
    .expect("the test table parses")
}

fn vpn_rule() -> RuleJson {
    RuleJson {
        components: Vec::new(),
        actions: Vec::new(),
        // RD 65000:1, dst 192.0.2.0/24 + ip-protocol tcp
        nlri_hex: Some("100000fde8000000010118c00002038106".to_owned()),
        family: Some("ipv4".to_owned()),
        safi: Some(flowspec_common::proto::SAFI_FLOW_SPEC_VPN),
    }
}

#[tokio::test]
async fn a_safi_134_rule_lands_in_the_vrf_its_rd_maps_to() {
    let (path, control) = start_router(router(
        vec![
            (
                DEFAULT_VRF,
                RuleStore::new(FakeFib::default(), ManualClock::new()),
            ),
            (
                "blue",
                RuleStore::new(FakeFib::default(), ManualClock::new()),
            ),
        ],
        Some(vrf_table()),
    ))
    .await;
    let mut client = Client::connect(&path).await;

    let added = client
        .send(&Request::AddRule {
            rule: vpn_rule(),
            vrf: None,
            commit: true,
        })
        .await;
    assert!(added.ok, "{added:?}");

    let blue = client.send(&dump_in("blue")).await;
    assert_eq!(blue.rules.as_ref().map(Vec::len), Some(1));
    let dumped = &blue.rules.as_ref().expect("blue rules")[0];
    assert_eq!(
        dumped.rule.nlri_hex.as_deref(),
        Some("100000fde8000000010118c00002038106"),
        "the dump re-emits the RD-framed hex the client sent"
    );
    assert_eq!(
        dumped.rule.safi,
        Some(flowspec_common::proto::SAFI_FLOW_SPEC_VPN)
    );
    assert_eq!(dumped.vrf, "blue");
    assert_eq!(
        client.send(&dump()).await.rules.as_ref().map(Vec::len),
        Some(0),
        "a mapped VPN rule must not widen into the default instance"
    );

    control.abort();
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn an_unmapped_route_distinguisher_is_refused_by_name() {
    let (path, control) = start_router(router(
        vec![(
            DEFAULT_VRF,
            RuleStore::new(FakeFib::default(), ManualClock::new()),
        )],
        Some(vrf_table()),
    ))
    .await;
    let mut client = Client::connect(&path).await;

    let mut unmapped = vpn_rule();
    // RD 65000:3, same components
    unmapped.nlri_hex = Some("110000fde8000000030120c0a86402038111".to_owned());
    let response = client
        .send(&Request::AddRule {
            rule: unmapped,
            vrf: None,
            commit: true,
        })
        .await;
    assert!(!response.ok, "{response:?}");
    assert_eq!(
        response.error.as_deref(),
        Some("vpn_rd_unmapped"),
        "{response:?}"
    );
    assert!(
        response
            .message
            .as_deref()
            .is_some_and(|message| message.contains("route distinguisher 65000:3")
                && message.contains("is not mapped to a VRF")),
        "{response:?}"
    );

    control.abort();
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn a_safi_134_rule_must_not_carry_vrf() {
    let (path, control) = start_router(router(
        vec![(
            "blue",
            RuleStore::new(FakeFib::default(), ManualClock::new()),
        )],
        Some(vrf_table()),
    ))
    .await;
    let mut client = Client::connect(&path).await;

    let response = client
        .send(&Request::AddRule {
            rule: vpn_rule(),
            vrf: Some("blue".to_owned()),
            commit: true,
        })
        .await;
    assert!(!response.ok, "{response:?}");
    assert_eq!(response.error.as_deref(), Some("invalid_rule"));
    assert_eq!(
        response.message.as_deref(),
        Some(
            "a SAFI-134 rule names its VRF through its route distinguisher, so it must not carry vrf as well"
        )
    );

    control.abort();
    std::fs::remove_file(&path).ok();
}

// Two RDs mapped to one VRF with identical components are one policy: the
// second add is refused, and the refusal names the rule that already holds it.
#[tokio::test]
async fn a_duplicate_rejection_names_the_holding_rule() {
    let (path, control) = start().await;
    let mut client = Client::connect(&path).await;

    let added = client
        .send(&add(prefix_rule("192.0.2.0", 24, 25), true))
        .await;
    assert_eq!(added.rule_id, Some(1));

    let duplicate = client
        .send(&add(prefix_rule("192.0.2.0", 24, 25), false))
        .await;
    assert!(!duplicate.ok, "{duplicate:?}");
    assert_eq!(duplicate.error.as_deref(), Some("invalid_rule"));
    assert_eq!(duplicate.rule_id, Some(1), "the holding rule's id");
    assert!(
        duplicate
            .message
            .as_deref()
            .is_some_and(|message| message.contains("duplicates rule 1")),
        "{duplicate:?}"
    );

    control.abort();
    std::fs::remove_file(&path).ok();
}

// The same components with a different action tie in the RFC 8955 §5.1
// precedence, so the published order would decide the action by arrival: the
// agent refuses the second rule under its own code, and names no rule id for
// the client to adopt.
#[tokio::test]
async fn a_conflicting_action_is_refused_under_its_own_code() {
    let (path, control) = start().await;
    let mut client = Client::connect(&path).await;

    let added = client
        .send(&add(prefix_rule("192.0.2.0", 24, 25), true))
        .await;
    assert_eq!(added.rule_id, Some(1));

    let mut conflicting = prefix_rule("192.0.2.0", 24, 25);
    conflicting.actions = vec![redirect(5, 2)];
    let refused = client.send(&add(conflicting, false)).await;
    assert!(!refused.ok, "{refused:?}");
    assert_eq!(refused.error.as_deref(), Some("conflicting_action"));
    assert_eq!(refused.rule_id, None, "no rule was staged for this add");
    assert!(
        refused
            .message
            .as_deref()
            .is_some_and(|message| message.contains("rule 1")),
        "{refused:?}"
    );

    control.abort();
    std::fs::remove_file(&path).ok();
}

#[test]
fn accept_retry_delay_backs_off_on_descriptor_exhaustion() {
    let exhausted = std::io::Error::from_raw_os_error(libc::EMFILE);
    assert_eq!(accept_retry_delay(&exhausted), Duration::from_millis(50));
    let aborted = std::io::Error::from_raw_os_error(libc::ECONNABORTED);
    assert_eq!(accept_retry_delay(&aborted), Duration::from_millis(1));
    let interrupted = std::io::Error::from(std::io::ErrorKind::Interrupted);
    assert_eq!(accept_retry_delay(&interrupted), Duration::from_millis(1));
}

#[test]
fn the_socket_guard_removes_the_socket_on_drop() {
    let path = socket_path("guard");
    std::fs::write(&path, b"").expect("create a socket file stand-in");
    {
        let _guard = SocketFileGuard::new(path.clone());
    }
    assert!(!path.exists(), "dropping the guard removes the socket");

    // dropping a guard for an already-missing file is not an error path
    let _guard = SocketFileGuard::new(path);
}

#[tokio::test]
async fn bind_survives_the_first_boot_and_refuses_a_live_listener() {
    let path = socket_path("bind");

    // first boot: no socket file exists yet
    let first = bind(&path).await;
    assert!(first.is_ok(), "{first:?}");
    assert!(path.exists(), "the listener created its socket");

    // a live agent is detected and its socket left alone
    let second = bind(&path).await;
    assert!(
        second
            .as_ref()
            .is_err_and(|err| err.to_string().contains("already listening")),
        "{second:?}"
    );
    assert!(path.exists(), "the live socket must not be unlinked");
    drop(first);
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn bind_replaces_a_stale_socket_file() {
    // a crashed agent leaves a socket file that refuses connections
    let path = socket_path("stale");
    std::fs::write(&path, b"").expect("create the stale file");

    let listener = bind(&path).await;
    assert!(listener.is_ok(), "{listener:?}");
    drop(listener);
    std::fs::remove_file(&path).ok();
}

// --- the instance dimension of the control protocol ----------------------

/// An RD-framed rule (RD 65000:<assigned>, dst 192.0.2.0/24 + ip-proto tcp).
fn vpn_rule_rd(assigned: u32) -> RuleJson {
    RuleJson {
        components: Vec::new(),
        actions: Vec::new(),
        nlri_hex: Some(format!("100000fde8{assigned:08x}0118c00002038106")),
        family: Some("ipv4".to_owned()),
        safi: Some(flowspec_common::proto::SAFI_FLOW_SPEC_VPN),
    }
}

fn two_rd_table() -> VrfTable {
    VrfTable::parse(
        r#"{
            "ifaces": [
                {"iface": "fs-a", "vrf": "default"},
                {"iface": "fs-e", "vrf": "blue"}
            ],
            "rds": [
                {"rd-as2": {"asn": 65000, "assigned": 1}, "vrf": "blue"},
                {"rd-as2": {"asn": 65000, "assigned": 2}, "vrf": "blue"}
            ]
        }"#,
    )
    .expect("the test table parses")
}

async fn start_two_instance_router() -> (PathBuf, tokio::task::JoinHandle<Result<()>>) {
    start_router(router(
        vec![
            (
                DEFAULT_VRF,
                RuleStore::new(FakeFib::default(), ManualClock::new()),
            ),
            (
                "blue",
                RuleStore::new(FakeFib::default(), ManualClock::new()),
            ),
        ],
        Some(two_rd_table()),
    ))
    .await
}

fn del_in(vrf: &str, rule_id: u32) -> Request {
    Request::DelRule {
        rule_id,
        vrf: Some(vrf.to_owned()),
        rd: None,
        force: false,
        commit: true,
    }
}

/// The RD text the protocol carries: `asn:assigned`, an IPv4 administrator, or
/// the typed spellings that state the RFC 4364 4.2 type exactly.
#[test]
fn parse_rd_accepts_the_bare_and_typed_forms() {
    assert_eq!(
        parse_rd("65000:1"),
        Ok(flowspec_common::wire::Rd::As2 {
            asn: 65000,
            assigned: 1
        })
    );
    assert_eq!(
        parse_rd("4200000000:7"),
        Ok(flowspec_common::wire::Rd::As4 {
            asn: 4_200_000_000,
            assigned: 7
        })
    );
    assert_eq!(
        parse_rd("192.0.2.1:7"),
        Ok(flowspec_common::wire::Rd::Ipv4 {
            addr: [192, 0, 2, 1],
            assigned: 7
        })
    );
    // the typed forms are the only unambiguous spelling of a 4-octet AS below
    // 65536 and of an IPv4 administrator
    assert_eq!(
        parse_rd("as4:65000:1"),
        Ok(flowspec_common::wire::Rd::As4 {
            asn: 65000,
            assigned: 1
        })
    );
    assert_eq!(
        parse_rd("as2:65000:1"),
        Ok(flowspec_common::wire::Rd::As2 {
            asn: 65000,
            assigned: 1
        })
    );
    assert_eq!(
        parse_rd("ipv4:192.0.2.1:7"),
        Ok(flowspec_common::wire::Rd::Ipv4 {
            addr: [192, 0, 2, 1],
            assigned: 7
        })
    );
    for bad in ["65000", "x:1", "as2:70000:1", "1.2.3.4:70000", "as4:1:1:1"] {
        assert!(parse_rd(bad).is_err(), "{bad} must be refused");
    }
}

#[tokio::test]
async fn the_add_reply_names_the_instance_the_rule_landed_in() {
    let (path, control) = start_two_instance_router().await;
    let mut client = Client::connect(&path).await;

    let added = client
        .send(&Request::AddRule {
            rule: vpn_rule_rd(1),
            vrf: None,
            commit: true,
        })
        .await;
    assert!(added.ok, "{added:?}");
    assert_eq!(added.rule_id, Some(1));
    assert_eq!(
        added.vrf.as_deref(),
        Some("blue"),
        "rule ids are per instance, so the id alone does not name the rule"
    );

    // a scoped add names its instance too, which is how a session that reads
    // the reply can scope the follow-up del
    let scoped = client
        .send(&Request::AddRule {
            rule: prefix_rule("198.51.100.0", 24, 443),
            vrf: Some("blue".to_owned()),
            commit: false,
        })
        .await;
    assert_eq!(scoped.vrf.as_deref(), Some("blue"));

    control.abort();
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn a_del_by_rd_drops_one_coverage_and_keeps_the_rule_for_the_other() {
    let (path, control) = start_two_instance_router().await;
    let mut client = Client::connect(&path).await;

    for assigned in [1, 2] {
        let added = client
            .send(&Request::AddRule {
                rule: vpn_rule_rd(assigned),
                vrf: None,
                commit: true,
            })
            .await;
        assert!(added.ok, "{added:?}");
        assert_eq!(added.rule_id, Some(1), "one policy, one rule");
    }
    let blue = client.send(&dump_in("blue")).await;
    assert_eq!(blue.rules.as_ref().map(Vec::len), Some(1));
    assert_eq!(
        blue.rules.as_ref().map(|rules| rules[0].rds.clone()),
        Some(vec!["as2:65000:1".to_owned(), "as2:65000:2".to_owned()])
    );

    // The withdraw of one RD addresses the coverage, not the rule.
    let withdrawn = client
        .send(&Request::DelRule {
            rule_id: 1,
            vrf: None,
            rd: Some("65000:2".to_owned()),
            force: false,
            commit: true,
        })
        .await;
    assert!(withdrawn.ok, "{withdrawn:?}");
    assert_eq!(withdrawn.vrf.as_deref(), Some("blue"));
    let blue = client.send(&dump_in("blue")).await;
    assert_eq!(blue.rules.as_ref().map(Vec::len), Some(1));
    assert_eq!(
        blue.rules.as_ref().map(|rules| rules[0].rds.clone()),
        Some(vec!["as2:65000:1".to_owned()])
    );

    // and the last RD takes the rule with it
    let last = client
        .send(&Request::DelRule {
            rule_id: 1,
            vrf: None,
            rd: Some("65000:1".to_owned()),
            force: false,
            commit: true,
        })
        .await;
    assert!(last.ok, "{last:?}");
    assert_eq!(
        client
            .send(&dump_in("blue"))
            .await
            .rules
            .as_ref()
            .map(Vec::len),
        Some(0)
    );

    control.abort();
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn a_del_by_id_refuses_to_drop_an_rd_the_table_still_maps() {
    let (path, control) = start_two_instance_router().await;
    let mut client = Client::connect(&path).await;

    for assigned in [1, 2] {
        client
            .send(&Request::AddRule {
                rule: vpn_rule_rd(assigned),
                vrf: None,
                commit: true,
            })
            .await;
    }

    let refused = client.send(&del_in("blue", 1)).await;
    assert!(!refused.ok, "{refused:?}");
    assert_eq!(refused.error.as_deref(), Some("rd_in_use"));
    assert!(
        refused
            .message
            .as_deref()
            .is_some_and(|message| message.contains("65000:1")
                && message.contains("65000:2")
                && message.contains("force")),
        "{refused:?}"
    );
    assert_eq!(
        client
            .send(&dump_in("blue"))
            .await
            .rules
            .as_ref()
            .map(Vec::len),
        Some(1),
        "the refusal must not touch the rule"
    );

    let forced = client
        .send(&Request::DelRule {
            rule_id: 1,
            vrf: Some("blue".to_owned()),
            rd: None,
            force: true,
            commit: true,
        })
        .await;
    assert!(forced.ok, "{forced:?}");
    assert_eq!(
        client
            .send(&dump_in("blue"))
            .await
            .rules
            .as_ref()
            .map(Vec::len),
        Some(0)
    );

    control.abort();
    std::fs::remove_file(&path).ok();
}

// An unscoped del cannot prove whose rule it means: ids are instance-local.
// It resolves the sole holder and refuses an id two instances answer to
// instead of deleting the default instance's rule and leaving the operator's
// VPN rule enforcing.
#[tokio::test]
async fn an_unscoped_del_resolves_the_sole_holder_and_refuses_an_ambiguous_id() {
    let (path, control) = start_two_instance_router().await;
    let mut client = Client::connect(&path).await;

    for (vrf, addr, port) in [
        (DEFAULT_VRF, "192.0.2.0", 25),
        ("blue", "198.51.100.0", 443),
    ] {
        let added = client
            .send(&Request::AddRule {
                rule: prefix_rule(addr, 24, port),
                vrf: Some(vrf.to_owned()),
                commit: true,
            })
            .await;
        assert_eq!(added.rule_id, Some(1), "each instance counts from 1");
    }

    let ambiguous = client
        .send(&Request::DelRule {
            rule_id: 1,
            vrf: None,
            rd: None,
            force: false,
            commit: true,
        })
        .await;
    assert!(!ambiguous.ok, "{ambiguous:?}");
    assert_eq!(ambiguous.error.as_deref(), Some("ambiguous_rule"));
    assert!(
        ambiguous
            .message
            .as_deref()
            .is_some_and(|message| message.contains("blue") && message.contains("default")),
        "{ambiguous:?}"
    );
    // both rules survive the refusal
    assert_eq!(
        client.send(&dump()).await.rules.as_ref().map(Vec::len),
        Some(1)
    );
    assert_eq!(
        client
            .send(&dump_in("blue"))
            .await
            .rules
            .as_ref()
            .map(Vec::len),
        Some(1)
    );

    // Once the id has one holder, the unscoped del resolves to it.
    assert!(client.send(&del_in("blue", 1)).await.ok);
    let resolved = client
        .send(&Request::DelRule {
            rule_id: 1,
            vrf: None,
            rd: None,
            force: false,
            commit: true,
        })
        .await;
    assert!(resolved.ok, "{resolved:?}");
    assert_eq!(resolved.vrf.as_deref(), Some(DEFAULT_VRF));
    assert_eq!(
        client.send(&dump()).await.rules.as_ref().map(Vec::len),
        Some(0)
    );

    let unknown = client
        .send(&Request::DelRule {
            rule_id: 9,
            vrf: None,
            rd: None,
            force: false,
            commit: true,
        })
        .await;
    assert_eq!(unknown.error.as_deref(), Some("unknown_rule"));

    control.abort();
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn a_dump_shows_a_staged_rule_where_its_published_sibling_would_be() {
    let (path, control) = start().await;
    let mut client = Client::connect(&path).await;

    let added = client
        .send(&add(prefix_rule("192.0.2.0", 24, 25), false))
        .await;
    let rule_id = added.rule_id.expect("a staged rule id");

    let dumped = client.send(&dump()).await;
    assert_eq!(dumped.rules.as_ref().map(Vec::len), Some(0));
    let staged = dumped
        .staged
        .as_ref()
        .expect("the dump carries the staged set");
    assert_eq!(staged.len(), 1);
    assert_eq!(staged[0].rule_id, rule_id);
    assert_eq!(staged[0].vrf, DEFAULT_VRF);

    assert!(client.send(&commit()).await.ok);
    let dumped = client.send(&dump()).await;
    assert_eq!(dumped.rules.as_ref().map(Vec::len), Some(1));
    assert_eq!(dumped.staged.as_ref().map(Vec::len), Some(0));

    control.abort();
    std::fs::remove_file(&path).ok();
}

// Control F6: the staged set is shared between clients, but its destructive
// half is scoped. One connection discarding its own staging must not take a
// pending batch another connection staged with it.
#[tokio::test]
async fn a_staged_flush_discards_only_the_asking_connections_staging() {
    let (path, control) = start().await;
    let mut adapter = Client::connect(&path).await;
    let mut operator = Client::connect(&path).await;

    let batch = adapter
        .send(&add(prefix_rule("192.0.2.0", 24, 25), false))
        .await;
    let batch = batch.rule_id.expect("the adapter's staged rule id");
    let own = operator
        .send(&add(prefix_rule("198.51.100.0", 24, 443), false))
        .await;
    let own = own.rule_id.expect("the operator's staged rule id");

    // every staged row names the connection that staged it, so an operator
    // reading `staged:` can tell whose pending work is whose
    let attribution: Vec<(u32, Option<u64>)> = operator
        .send(&dump())
        .await
        .staged
        .expect("the staged set")
        .iter()
        .map(|row| (row.rule_id, row.staged_by))
        .collect();
    assert_eq!(attribution.len(), 2);
    assert!(
        attribution.iter().all(|(_, client)| client.is_some()),
        "a staged rule names its client: {attribution:?}"
    );
    assert_ne!(
        attribution[0].1, attribution[1].1,
        "two connections stage under two ids: {attribution:?}"
    );

    let flushed = operator.send(&flush_staged()).await;
    assert!(flushed.ok, "{flushed:?}");
    let staged = operator.send(&dump()).await;
    assert_eq!(
        staged
            .staged
            .as_ref()
            .map(|rows| rows.iter().map(|row| row.rule_id).collect::<Vec<_>>()),
        Some(vec![batch]),
        "the batch staged by the other connection survives the scoped discard"
    );
    assert!(
        !staged
            .staged
            .as_ref()
            .is_some_and(|rows| rows.iter().any(|row| row.rule_id == own)),
        "the asking connection's own staging is gone"
    );

    // and the commit still spans the set: the surviving batch is published
    assert!(operator.send(&commit()).await.ok);
    assert_eq!(
        operator
            .send(&dump())
            .await
            .rules
            .as_ref()
            .map(|rules| rules.iter().map(|rule| rule.rule_id).collect::<Vec<_>>()),
        Some(vec![batch]),
        "the surviving staged batch is what the instance now serves"
    );

    control.abort();
    std::fs::remove_file(&path).ok();
}

// `--all-staged` is the spanning form of the staged discard, and a committing
// flush keeps spanning the whole staged set by its own meaning.
#[tokio::test]
async fn the_spanning_flags_reach_every_connections_staging() {
    let (path, control) = start().await;
    let mut first = Client::connect(&path).await;
    let mut second = Client::connect(&path).await;

    for (client, addr, port) in [(0, "192.0.2.0", 25u64), (1, "198.51.100.0", 443)] {
        let request = add(prefix_rule(addr, 24, port), false);
        let response = if client == 0 {
            first.send(&request).await
        } else {
            second.send(&request).await
        };
        assert!(response.ok, "{response:?}");
    }
    assert_eq!(
        first.send(&dump()).await.staged.as_ref().map(Vec::len),
        Some(2)
    );

    assert!(second.send(&flush_all_staged()).await.ok);
    assert_eq!(
        first.send(&dump()).await.staged.as_ref().map(Vec::len),
        Some(0),
        "--all-staged discards every connection's staged rules"
    );

    // stage one from each connection again; a committing flush, which asks for
    // no scope, still empties and publishes the whole set
    for (client, addr, port) in [(0, "203.0.113.0", 22u64), (1, "198.18.0.0", 80)] {
        let request = add(prefix_rule(addr, 24, port), false);
        let response = if client == 0 {
            first.send(&request).await
        } else {
            second.send(&request).await
        };
        assert!(response.ok, "{response:?}");
    }
    assert!(first.send(&flush_committed()).await.ok);
    let dumped = second.send(&dump()).await;
    assert_eq!(
        dumped.rules.as_ref().map(Vec::len),
        Some(0),
        "a committing flush publishes the empty set the discard left"
    );
    assert_eq!(dumped.staged.as_ref().map(Vec::len), Some(0));

    control.abort();
    std::fs::remove_file(&path).ok();
}

/// A redirect with no explicit ifindex, as a client without a route-target
/// table entry sends it.
fn unresolved_redirect() -> RuleJson {
    RuleJson {
        components: vec![flowspec_common::proto::ComponentJson {
            r#type: "dst-prefix".to_owned(),
            addr: Some("192.0.2.0".to_owned()),
            prefix_len: Some(24),
            offset: None,
            op: None,
            value: None,
            mask: None,
            pairs: None,
        }],
        actions: vec![flowspec_common::proto::ActionJson {
            kind: "redirect".to_owned(),
            bytes_per_sec: None,
            pps: None,
            terminal: None,
            sample: None,
            redirect_id: Some(7),
            ifindex: None,
            dscp: None,
        }],
        nlri_hex: None,
        family: Some("ipv4".to_owned()),
        safi: None,
    }
}

// A committed add whose redirect cannot resolve used to answer ok while
// publishing nothing. It now names the rule and says it is only staged.
#[tokio::test]
async fn a_committed_add_that_cannot_publish_says_so_and_stays_staged() {
    let (path, control) = start().await;
    let mut client = Client::connect(&path).await;

    let response = client.send(&add(unresolved_redirect(), true)).await;
    assert!(!response.ok, "{response:?}");
    assert_eq!(response.error.as_deref(), Some("rule_redirect_unresolved"));
    let rule_id = response.rule_id.expect("the staged rule's id");
    assert_eq!(response.vrf.as_deref(), Some(DEFAULT_VRF));

    let dumped = client.send(&dump()).await;
    assert_eq!(dumped.rules.as_ref().map(Vec::len), Some(0));
    assert_eq!(
        dumped
            .staged
            .as_ref()
            .map(|rules| rules.iter().map(|rule| rule.rule_id).collect::<Vec<_>>()),
        Some(vec![rule_id]),
        "the skipped rule is staged, not published, and the dump says where"
    );

    // and the next commit keeps naming it
    let committed = client.send(&commit()).await;
    assert!(committed.ok, "{committed:?}");
    assert_eq!(committed.skipped, Some(vec![rule_id]));

    control.abort();
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn an_all_instances_dump_and_stats_cover_every_instance() {
    let (path, control) = start_two_instance_router().await;
    let mut client = Client::connect(&path).await;

    for (vrf, addr, port) in [
        (DEFAULT_VRF, "192.0.2.0", 25),
        ("blue", "198.51.100.0", 443),
    ] {
        assert!(
            client
                .send(&Request::AddRule {
                    rule: prefix_rule(addr, 24, port),
                    vrf: Some(vrf.to_owned()),
                    commit: true,
                })
                .await
                .ok
        );
    }
    assert!(
        client
            .send(&add(prefix_rule("203.0.113.0", 24, 22), false))
            .await
            .ok
    );

    let all = client
        .send(&Request::Dump {
            vrf: None,
            rd: None,
            all: true,
        })
        .await;
    assert!(all.ok, "{all:?}");
    assert_eq!(all.active, None, "the instances may disagree");
    let mut vrfs: Vec<&str> = all
        .rules
        .as_ref()
        .expect("rules")
        .iter()
        .map(|rule| rule.vrf.as_str())
        .collect();
    vrfs.sort_unstable();
    assert_eq!(vrfs, vec!["blue", "default"]);
    assert_eq!(
        all.staged.as_ref().map(Vec::len),
        Some(1),
        "the staged rule of the default instance is visible too"
    );

    let stats = client
        .send(&Request::Stats {
            vrf: None,
            all: true,
        })
        .await;
    assert!(stats.ok, "{stats:?}");
    let mut vrfs: Vec<&str> = stats
        .stats
        .as_ref()
        .expect("stats")
        .iter()
        .map(|row| row.vrf.as_str())
        .collect();
    vrfs.sort_unstable();
    assert_eq!(vrfs, vec!["blue", "default"]);
    assert_eq!(
        stats.global.as_ref().map(|row| row.vrf.as_str()),
        Some(""),
        "the aggregate row belongs to no single instance"
    );

    // A selector-less rd-scoped dump names the instance it resolved.
    let by_rd = client
        .send(&Request::Dump {
            vrf: None,
            rd: Some("65000:1".to_owned()),
            all: false,
        })
        .await;
    assert_eq!(by_rd.vrf.as_deref(), Some("blue"));
    assert!(
        client
            .send(&Request::Dump {
                vrf: None,
                rd: Some("65000:9".to_owned()),
                all: false,
            })
            .await
            .error
            .as_deref()
            == Some("vpn_rd_unmapped")
    );

    control.abort();
    std::fs::remove_file(&path).ok();
}

// A withdrawal after an RD remap has to reach the instance the rule lives in,
// which the current mapping no longer names: the explicit instance wins and
// the RD then only narrows which coverage the delete addresses.
#[tokio::test]
async fn an_explicit_instance_wins_over_the_rd_selector() {
    let (path, control) = start_router(router(
        vec![
            (
                DEFAULT_VRF,
                RuleStore::new(FakeFib::default(), ManualClock::new()),
            ),
            (
                "blue",
                RuleStore::new(FakeFib::default(), ManualClock::new()),
            ),
            (
                "green",
                RuleStore::new(FakeFib::default(), ManualClock::new()),
            ),
        ],
        Some(two_rd_table()),
    ))
    .await;
    let mut client = Client::connect(&path).await;

    // RD 65000:1 maps to blue, so a request that let the RD decide would route
    // here to blue and answer blue's rule; the explicit instance must win.
    let response = client
        .send(&Request::DelRule {
            rule_id: 7,
            vrf: Some("green".to_owned()),
            rd: Some("as2:65000:1".to_owned()),
            force: false,
            commit: true,
        })
        .await;
    assert_eq!(
        response.vrf.as_deref(),
        Some("green"),
        "the request named green, not the RD's instance"
    );
    assert_eq!(response.error.as_deref(), Some("unknown_rule"));

    control.abort();
    std::fs::remove_file(&path).ok();
}

// --- panic containment ---------------------------------------------------

// A handler panic must cost one request, not the control plane: the connection
// answers a generic error and the next request keeps being served.
#[tokio::test]
async fn a_panicking_handler_answers_an_error_and_the_connection_keeps_serving() {
    let router = router(
        vec![(
            DEFAULT_VRF,
            RuleStore::new(FakeFib::default(), ManualClock::new()),
        )],
        None,
    );
    let (path, control) = start_router(Arc::clone(&router)).await;
    let mut client = Client::connect(&path).await;

    router.panic_next.store(true, Ordering::SeqCst);
    let panicked = client
        .send(&add(prefix_rule("192.0.2.0", 24, 25), false))
        .await;
    assert!(!panicked.ok, "{panicked:?}");
    assert_eq!(panicked.error.as_deref(), Some("internal_error"));

    let next = client.send(&dump()).await;
    assert!(next.ok, "{next:?}");
    assert_eq!(next.rules.as_ref().map(Vec::len), Some(0));

    let mut other = Client::connect(&path).await;
    assert!(
        other.send(&dump()).await.ok,
        "the server keeps accepting control connections"
    );

    control.abort();
    std::fs::remove_file(&path).ok();
}

// A panic while a handler held the VRF-table lock poisons it. The table is one
// whole value that is only ever replaced, so recovering the guard reads a
// consistent table instead of re-panicking every later request into a control
// plane that answers nothing while the process keeps enforcing the last set.
#[tokio::test]
async fn a_poisoned_vrf_table_lock_does_not_wedge_the_control_plane() {
    let router = router(
        vec![
            (
                DEFAULT_VRF,
                RuleStore::new(FakeFib::default(), ManualClock::new()),
            ),
            (
                "blue",
                RuleStore::new(FakeFib::default(), ManualClock::new()),
            ),
        ],
        Some(vrf_table()),
    );

    // Poison the table lock exactly as a handler that panicked while holding
    // it would leave it.
    let poison = Arc::clone(&router);
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _held = poison.table.lock().expect("the table lock starts clean");
        panic!("poison the VRF table lock");
    }));
    assert!(
        outcome.is_err(),
        "the fixture panics while holding the lock"
    );
    assert!(router.table.is_poisoned(), "the fixture poisoned the lock");

    let (path, control) = start_router(Arc::clone(&router)).await;
    let mut client = Client::connect(&path).await;

    // a VPN add re-reads the mapping (`refresh_table`) and snapshots it
    let added = client.send(&add(vpn_rule(), true)).await;
    assert!(
        added.ok,
        "the poisoned lock must not wedge the VPN path: {added:?}"
    );
    assert_eq!(added.vrf.as_deref(), Some("blue"));

    let dumped = client.send(&dump_in("blue")).await;
    assert!(dumped.ok, "{dumped:?}");
    assert_eq!(dumped.rules.as_ref().map(Vec::len), Some(1));

    control.abort();
    std::fs::remove_file(&path).ok();
}

// 0.7.0 control F8: resolving a VPN rule's RD re-reads --vrf-table on the
// request path, and that read ran std::fs inline on a tokio worker (and held
// the table lock across it). A table file on a mount that stalls for seconds
// therefore parked the runtime, so an unrelated request had to wait behind it.
// The read now runs on the blocking pool and the lock is taken only to install
// the parsed result, so a stalled mount costs one blocking thread.
//
// A FIFO stands in for the stalled mount: opening it for reading blocks until a
// writer appears, and the read then waits for the writing end, so the test
// controls exactly when the read returns and can prove the runtime responds in
// between.
#[tokio::test]
async fn a_stalled_vrf_table_read_does_not_block_the_runtime() {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;

    const FRESH_TABLE: &str = r#"{
        "ifaces": [
            {"iface": "fs-a", "vrf": "default"},
            {"iface": "fs-e", "vrf": "blue"}
        ],
        "rds": [{"rd-as2": {"asn": 65000, "assigned": 1}, "vrf": "blue"}]
    }"#;

    // The mapping file a VPN rule re-reads through its RD.
    let fifo = socket_path("vrf-fifo");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).expect("a path without NUL");
    // SAFETY: mkfifo takes a NUL-terminated path in a writable directory.
    let made = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(made, 0, "mkfifo: {}", std::io::Error::last_os_error());

    let mut map = BTreeMap::new();
    for (name, store) in [
        (
            DEFAULT_VRF,
            RuleStore::new(FakeFib::default(), ManualClock::new()),
        ),
        (
            "blue",
            RuleStore::new(FakeFib::default(), ManualClock::new()),
        ),
    ] {
        map.insert(name.to_owned(), Arc::new(Mutex::new(store)));
    }
    // Seed no RD mapping: the table the FIFO delivers is what resolves the
    // RD, so a blue result proves the read completed and its content took
    // effect (a failed or skipped read would leave the RD unmapped).
    let router = Arc::new(Router::new(map, Some((fifo.clone(), VrfTable::default()))));
    let (path, control) = start_router(router).await;
    let mut vpn_client = Client::connect(&path).await;
    let mut probe_client = Client::connect(&path).await;

    // The writer holds the read open and empty until released, so the stall is
    // real for the whole time the probe runs. It reports `ready` only once its
    // write end opens, which happens when the server's read end is open.
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let writer_fifo = fifo.clone();
    let writer = std::thread::spawn(move || {
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .open(&writer_fifo)
            .expect("open the fifo write end");
        let _ = ready_tx.send(());
        let _ = go_rx.recv();
        out.write_all(FRESH_TABLE.as_bytes())
            .expect("write the table");
        // dropping `out` closes the write end, so the read reaches EOF
    });

    // The VPN add resolves its RD by re-reading the table (the read under
    // test); it parks on the stalled FIFO until the writer is released.
    let vpn = tokio::spawn(async move { vpn_client.send(&add(vpn_rule(), true)).await });

    tokio::time::timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("the request reaches the stalled table read")
        .expect("the writer rendezvoused with the read");

    // With the read parked on the blocking pool, a dump on another connection
    // is still served. If the read ran inline on a runtime worker (or held the
    // table lock), the probe could not be polled and this would never finish.
    let dumped = tokio::time::timeout(Duration::from_secs(5), probe_client.send(&dump()))
        .await
        .expect("a dump is served while the VRF read is stalled");
    assert!(dumped.ok, "{dumped:?}");
    assert_eq!(
        dumped.rules.as_ref().map(Vec::len),
        Some(0),
        "the stalled VPN add has not been applied yet"
    );

    // Releasing the writer completes the read; the freshly read table resolves
    // the RD, so the stalled add finishes into blue.
    go_tx.send(()).expect("release the writer");
    writer.join().expect("the writer finished");
    let added = tokio::time::timeout(Duration::from_secs(10), vpn)
        .await
        .expect("the VPN add finishes once the read returns")
        .expect("the VPN add task");
    assert!(added.ok, "{added:?}");
    assert_eq!(
        added.vrf.as_deref(),
        Some("blue"),
        "the blocking-pool table read resolved the RD"
    );

    control.abort();
    std::fs::remove_file(&path).ok();
    std::fs::remove_file(&fifo).ok();
}
