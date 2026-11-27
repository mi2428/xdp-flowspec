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
use crate::test_support::{numeric, prefix_rule, FakeFib, Faults, ManualClock};

fn socket_path(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let unique = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "flowspec-agent-{tag}-{}-{unique}.sock",
        std::process::id()
    ))
}

fn dump() -> Request {
    Request::Dump { vrf: None }
}

fn dump_in(vrf: &str) -> Request {
    Request::Dump {
        vrf: Some(vrf.to_owned()),
    }
}

fn commit() -> Request {
    Request::Commit { vrf: None }
}

fn add(rule: RuleJson, commit: bool) -> Request {
    Request::AddRule {
        rule,
        vrf: None,
        commit,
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
    let failed = client
        .send(&Request::Flush {
            vrf: None,
            commit: true,
        })
        .await;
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
        },
        Request::Commit {
            vrf: Some("red".to_owned()),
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
