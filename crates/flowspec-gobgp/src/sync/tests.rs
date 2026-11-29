use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use flowspec_common::fib::MAX_RULES;
use flowspec_common::nlri::{parse_vpn_nlri_frame, write_nlri_frame};
use flowspec_common::proto::{
    rd_text, DumpedRule, Request, Response, RuleJson, SAFI_FLOW_SPEC_VPN,
};
use flowspec_common::vrf::DEFAULT_VRF;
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

/// The canonical route distinguisher text a SAFI-134 rule is framed with.
fn rule_rd(rule: &RuleJson) -> Option<String> {
    let hex = rule.nlri_hex.as_deref()?;
    if rule.safi() != SAFI_FLOW_SPEC_VPN {
        return None;
    }
    let family = if rule.family.as_deref() == Some("ipv6") {
        Family::Ipv6
    } else {
        Family::Ipv4
    };
    let (vpn, _) = parse_vpn_nlri_frame(&hex_bytes(hex), family).ok()?;
    Some(rd_text(&vpn.rd))
}

/// One VRF instance of the fake agent: its own staging set, its own published
/// set, its own id counter from 1 — the three facts that make a rule id
/// meaningless without its instance.
#[derive(Default)]
struct Instance {
    staged: BTreeMap<u32, RuleJson>,
    /// The route distinguisher coverage of each staged rule (canonical text).
    staged_rds: BTreeMap<u32, Vec<String>>,
    active: BTreeMap<u32, RuleJson>,
    active_rds: BTreeMap<u32, Vec<String>>,
    next_id: u32,
}

impl Instance {
    fn commit(&mut self) {
        self.active = self.staged.clone();
        self.active_rds = self.staged_rds.clone();
    }

    fn dump_rows(&self, vrf: &str) -> Vec<DumpedRule> {
        self.active
            .iter()
            .map(|(rule_id, rule)| DumpedRule {
                rule_id: *rule_id,
                rule: rule.clone(),
                vrf: vrf.to_owned(),
                rds: self.active_rds.get(rule_id).cloned().unwrap_or_default(),
                staged_by: None,
            })
            .collect()
    }
}

type Instances = Arc<Mutex<BTreeMap<String, Instance>>>;

/// A stateful fake agent that models the real store's per-instance
/// staging/commit contract: adds and deletes touch the named instance's
/// `staged` set, a commit publishes that instance, and a dump reports one
/// instance's `active` set (or every instance's, for the all-instances form).
/// An RD resolves to its instance through the fake's own mapping, so a VPN
/// rule's install, dump and withdrawal are exercised with the scoping the real
/// agent has.
struct FakeAgent {
    socket: PathBuf,
    requests: RequestLog,
    instances: Instances,
    /// RD text -> instance name; a test may remap one mid-run.
    rds: Arc<Mutex<HashMap<String, String>>>,
    /// Commits to refuse before accepting one (an unwritable data plane).
    fail_commits: Arc<AtomicUsize>,
    /// Dels to refuse before accepting one (an agent that will not take the
    /// removal); the refusal carries `rd_not_bound`, the wire code a rule that
    /// exists without the named RD coverage gets.
    fail_dels: Arc<AtomicUsize>,
    /// While set, every dump is refused (an agent that cannot answer a read).
    fail_dumps: Arc<AtomicBool>,
    /// One-shot: after the next staged (commit=false) del is answered, restore
    /// `staged = active` — the adopt_pinned shape an agent restart produces
    /// between the del's acceptance and the adapter's cycle commit.
    readopt_on_del: Arc<AtomicBool>,
    /// The `default` instance's staged set after every non-dump request: a
    /// commit by another client publishes exactly that set, which is what the
    /// ordering assertions read.
    staged_log: Arc<Mutex<Vec<Vec<RuleJson>>>>,
    server: tokio::task::JoinHandle<()>,
}

impl FakeAgent {
    fn start(reject_adds: usize) -> Self {
        Self::start_with(reject_adds, MAX_RULES)
    }

    /// `capacity` is the size of the capacity-limited table the fake enforces,
    /// per instance. The real agent holds `MAX_RULES`; the tests that need a
    /// full table set it small so the recovery path runs without filling the
    /// table first.
    fn start_with(reject_adds: usize, capacity: usize) -> Self {
        Self::start_vrf(reject_adds, capacity, &[(DEFAULT_VRF, &[])])
    }

    /// A fake agent serving `instances` — `(name, route distinguishers that
    /// map to it)` — with `default` always present so the SAFI-133 direction
    /// has somewhere to install.
    fn start_vrf(reject_adds: usize, capacity: usize, configured: &[(&str, &[&str])]) -> Self {
        let socket = socket_path();
        let listener = UnixListener::bind(&socket).expect("bind the fake agent");
        let requests: RequestLog = Arc::new(Mutex::new(Vec::new()));
        let mut instances: BTreeMap<String, Instance> = BTreeMap::new();
        let mut rds: HashMap<String, String> = HashMap::new();
        instances.insert(DEFAULT_VRF.to_owned(), Instance::default());
        for (vrf, routes) in configured {
            instances.insert((*vrf).to_owned(), Instance::default());
            for rd in *routes {
                rds.insert((*rd).to_owned(), (*vrf).to_owned());
            }
        }
        let instances: Instances = Arc::new(Mutex::new(instances));
        let rds: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(rds));
        let fail_commits = Arc::new(AtomicUsize::new(0));
        let fail_dels = Arc::new(AtomicUsize::new(0));
        let fail_dumps = Arc::new(AtomicBool::new(false));
        let readopt_on_del = Arc::new(AtomicBool::new(false));
        let staged_log: Arc<Mutex<Vec<Vec<RuleJson>>>> = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        let shared_instances = Arc::clone(&instances);
        let shared_rds = Arc::clone(&rds);
        let shared_fail_commits = Arc::clone(&fail_commits);
        let shared_fail_dels = Arc::clone(&fail_dels);
        let shared_fail_dumps = Arc::clone(&fail_dumps);
        let shared_readopt = Arc::clone(&readopt_on_del);
        let shared_staged_log = Arc::clone(&staged_log);
        let server = tokio::spawn(async move {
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
                    Request::AddRule { rule, vrf, commit } => {
                        adds += 1;
                        answer_add(
                            &shared_instances,
                            &shared_rds,
                            adds,
                            reject_adds,
                            capacity,
                            rule,
                            vrf.as_deref(),
                            *commit,
                        )
                        .await
                    }
                    Request::DelRule {
                        rule_id,
                        vrf,
                        rd,
                        force,
                        commit,
                    } => {
                        answer_del(
                            &shared_instances,
                            &shared_rds,
                            &shared_fail_dels,
                            *rule_id,
                            vrf.as_deref(),
                            rd.as_deref(),
                            *force,
                            *commit,
                        )
                        .await
                    }
                    Request::Commit { vrf, rd } => {
                        answer_commit(
                            &shared_instances,
                            &shared_fail_commits,
                            &shared_rds,
                            vrf.as_deref(),
                            rd.as_deref(),
                        )
                        .await
                    }
                    Request::Dump { vrf, rd, all } => {
                        if shared_fail_dumps.load(Ordering::SeqCst) {
                            Response::err("commit_failed", "injected dump failure")
                        } else {
                            answer_dump(
                                &shared_instances,
                                &shared_rds,
                                vrf.as_deref(),
                                rd.as_deref(),
                                *all,
                            )
                            .await
                        }
                    }
                    _ => Response::err("bad_request", "unexpected request"),
                };
                // The one-shot adoption knob: model an agent restart that
                // completes after a staged del was answered but before the
                // adapter's cycle commit reaches the store - adopt_pinned
                // restores the published rules into the staging set,
                // discarding the staged removals.
                if let Request::DelRule { commit: false, .. } = &request {
                    if shared_readopt.swap(false, Ordering::SeqCst) {
                        let mut instances = shared_instances.lock().await;
                        if let Some(instance) = instances.get_mut(DEFAULT_VRF) {
                            instance.staged = instance.active.clone();
                            instance.staged_rds = instance.active_rds.clone();
                        }
                    }
                }
                if !matches!(request, Request::Dump { .. }) {
                    let snapshot = shared_instances
                        .lock()
                        .await
                        .get(DEFAULT_VRF)
                        .map(|instance| instance.staged.values().cloned().collect())
                        .unwrap_or_default();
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
            instances,
            rds,
            fail_commits,
            fail_dels,
            fail_dumps,
            readopt_on_del,
            staged_log,
            server,
        }
    }

    fn client(&self) -> AgentClient {
        AgentClient::new(&self.socket)
    }

    async fn clear_rules(&self) {
        for instance in self.instances.lock().await.values_mut() {
            instance.staged.clear();
            instance.staged_rds.clear();
            instance.active.clear();
            instance.active_rds.clear();
        }
    }

    async fn requests(&self) -> Vec<Request> {
        std::mem::take(&mut *self.requests.lock().await)
    }

    async fn published(&self) -> Vec<RuleJson> {
        self.published_in(DEFAULT_VRF).await
    }

    async fn published_in(&self, vrf: &str) -> Vec<RuleJson> {
        self.instances
            .lock()
            .await
            .get(vrf)
            .map(|instance| instance.active.values().cloned().collect())
            .unwrap_or_default()
    }

    async fn staged_snapshots(&self) -> Vec<Vec<RuleJson>> {
        std::mem::take(&mut *self.staged_log.lock().await)
    }

    /// Publish a rule into an instance the way another client would: straight
    /// into `staged` and `active`, with the RD coverage the rule is framed
    /// with.
    async fn install_as_other_client(&self, vrf: &str, rule: &RuleJson) -> u32 {
        let mut instances = self.instances.lock().await;
        let instance = instances
            .get_mut(vrf)
            .expect("the fake agent serves that instance");
        if instance.next_id == 0 {
            instance.next_id = 1;
        }
        let rule_id = instance.next_id;
        instance.next_id += 1;
        instance.staged.insert(rule_id, rule.clone());
        instance.active.insert(rule_id, rule.clone());
        if let Some(rd) = rule_rd(rule) {
            instance.staged_rds.insert(rule_id, vec![rd.clone()]);
            instance.active_rds.insert(rule_id, vec![rd]);
        }
        rule_id
    }

    /// Move an RD to another instance, or drop it from the mapping.
    async fn remap(&self, rd: &str, vrf: Option<&str>) {
        let mut rds = self.rds.lock().await;
        match vrf {
            Some(vrf) => {
                rds.insert(rd.to_owned(), vrf.to_owned());
            }
            None => {
                rds.remove(rd);
            }
        }
    }

    /// The agent restarting over its pins, as the store's adoption sees it: the
    /// rule ids a previous process knew are gone and the published rules come
    /// back in slot order from `first`. With `keep_rds` false the pin set
    /// predates the RD table, so every rule comes back without its coverage and
    /// the dump re-emits each NLRI flat and without its safi marker — the shape
    /// the rehydration had before the RD table existed.
    async fn rehydrate(&self, vrf: &str, first: u32, keep_rds: bool) {
        let mut instances = self.instances.lock().await;
        let instance = instances
            .get_mut(vrf)
            .expect("the fake agent serves that instance");
        let mut next = first;
        let mut active = BTreeMap::new();
        let mut rds = BTreeMap::new();
        for (old_id, mut rule) in std::mem::take(&mut instance.active) {
            if !keep_rds {
                rule.nlri_hex = policy(&rule);
                rule.safi = None;
            }
            active.insert(next, rule);
            if keep_rds {
                if let Some(coverage) = instance.active_rds.remove(&old_id) {
                    rds.insert(next, coverage);
                }
            }
            next += 1;
        }
        instance.active = active;
        instance.active_rds = rds;
        instance.staged = instance.active.clone();
        instance.staged_rds = instance.active_rds.clone();
        instance.next_id = next;
    }

    fn fail_next_commit(&self) {
        self.fail_commits.fetch_add(1, Ordering::SeqCst);
    }

    fn fail_next_del(&self) {
        self.fail_dels.fetch_add(1, Ordering::SeqCst);
    }

    fn readopt_after_next_staged_del(&self) {
        self.readopt_on_del.store(true, Ordering::SeqCst);
    }

    async fn break_dumps(&self) {
        self.fail_dumps.store(true, Ordering::SeqCst);
    }

    async fn heal_dumps(&self) {
        self.fail_dumps.store(false, Ordering::SeqCst);
    }
}

/// The instance a request addresses: an explicit instance wins (a `del` after
/// a remap names the instance the rule lives in), and only a request without
/// one resolves its `rd` through the mapping.
fn resolve(
    rds: &HashMap<String, String>,
    vrf: Option<&str>,
    rd: Option<&str>,
) -> Result<String, Box<Response>> {
    if let Some(vrf) = vrf {
        return Ok(vrf.to_owned());
    }
    match rd {
        Some(rd) => rds.get(rd).cloned().ok_or_else(|| {
            Box::new(Response::err(
                "vpn_rd_unmapped",
                format!("the VPN Flow Spec's route distinguisher {rd} is not mapped to a VRF"),
            ))
        }),
        None => Ok(DEFAULT_VRF.to_owned()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn answer_add(
    instances: &Instances,
    rds: &Arc<Mutex<HashMap<String, String>>>,
    adds: usize,
    reject_adds: usize,
    capacity: usize,
    rule: &RuleJson,
    vrf: Option<&str>,
    commit: bool,
) -> Response {
    let rds = rds.lock().await.clone();
    let target = match rule.safi() == SAFI_FLOW_SPEC_VPN {
        // a SAFI-134 rule names its instance through its RD and must not carry
        // `vrf`
        true => match resolve(&rds, None, rule_rd(rule).as_deref()) {
            Ok(target) => target,
            Err(refusal) => return *refusal,
        },
        false => resolve(&rds, vrf, None).expect("an unscoped add resolves to default"),
    };
    let mut instances = instances.lock().await;
    let Some(instance) = instances.get_mut(&target) else {
        return Response::err("unknown_vrf", format!("no VRF instance named {target:?}"));
    };
    if adds <= reject_adds {
        return Response::err("invalid_rule", "injected failure");
    }
    // The real store refuses a rate the data plane would run as discard-all
    // (crates/flowspec-agent/src/action.rs): the rule is invalid, which is
    // neither a full table nor a duplicate, so the adapter's retry paths do
    // not cover it.
    if rule.actions.iter().any(|action| {
        action.kind == "rate-limit" && action.bytes_per_sec.is_some_and(|rate| rate < 1.0)
    }) {
        return Response::err(
            "invalid_rule",
            "rate-limit bytes_per_sec must be a finite rate of at least 1.0 B/s; use {\"kind\":\"discard\"} to drop all matching traffic",
        )
        .with_vrf(&target);
    }
    let rd = rule_rd(rule);
    if let Some((held, covered)) = instance
        .staged
        .iter()
        .find(|(_, staged)| same_policy(staged, rule))
        .map(|(rule_id, _staged)| (*rule_id, instance.staged_rds.get(rule_id).cloned()))
    {
        // The real store binds a second RD into the rule that already states
        // the policy, and refuses a policy it already holds.
        let mut covered = covered.unwrap_or_default();
        match &rd {
            Some(rd) if !covered.contains(rd) => {
                covered.push(rd.clone());
                instance.staged_rds.insert(held, covered.clone());
                instance.active_rds.insert(held, covered);
                return Response::ok_with_rule_id(held).with_vrf(&target);
            }
            Some(_) | None => {
                let mut response = Response::err(
                    "invalid_rule",
                    format!(
                        "the rule duplicates rule {held} (same family, components and actions)"
                    ),
                );
                response.rule_id = Some(held);
                return response.with_vrf(&target);
            }
        }
    }
    if instance.staged.len() >= capacity {
        return Response::err(
            "rule_table_full",
            format!("the rule table of {target} is full"),
        )
        .with_vrf(&target);
    }
    if instance.next_id == 0 {
        instance.next_id = 1;
    }
    let rule_id = instance.next_id;
    instance.next_id += 1;
    instance.staged.insert(rule_id, rule.clone());
    if let Some(rd) = rd {
        instance.staged_rds.insert(rule_id, vec![rd]);
    }
    if commit {
        instance.commit();
    }
    Response::ok_with_rule_id(rule_id).with_vrf(&target)
}

#[allow(clippy::too_many_arguments)]
async fn answer_del(
    instances: &Instances,
    rds: &Arc<Mutex<HashMap<String, String>>>,
    fail_dels: &AtomicUsize,
    rule_id: u32,
    vrf: Option<&str>,
    rd: Option<&str>,
    force: bool,
    commit: bool,
) -> Response {
    let rds = rds.lock().await.clone();
    let target = match resolve(&rds, vrf, rd) {
        Ok(target) => target,
        Err(refusal) => return *refusal,
    };
    let mut instances = instances.lock().await;
    let Some(instance) = instances.get_mut(&target) else {
        return Response::err("unknown_vrf", format!("no VRF instance named {target:?}"));
    };
    if fail_dels.load(Ordering::SeqCst) > 0 {
        fail_dels.fetch_sub(1, Ordering::SeqCst);
        return Response::err("rd_not_bound", "injected removal failure").with_vrf(&target);
    }
    let Some(staged) = instance.staged.get(&rule_id) else {
        return Response::err(
            "unknown_rule",
            format!("no staged rule with id {rule_id} in {target}"),
        );
    };
    let _ = staged;
    match rd {
        Some(rd) => {
            let covered = instance.staged_rds.get_mut(&rule_id);
            let Some(covered) = covered else {
                return Response::err(
                    "rd_not_bound",
                    format!("rule {rule_id} covers no route distinguisher"),
                );
            };
            let Some(position) = covered.iter().position(|bound| bound == rd) else {
                return Response::err(
                    "rd_not_bound",
                    format!("rule {rule_id} does not cover route distinguisher {rd}"),
                );
            };
            if covered.len() > 1 {
                covered.remove(position);
                if commit {
                    instance.commit();
                }
                return Response {
                    ok: true,
                    ..Response::default()
                }
                .with_vrf(&target);
            }
        }
        None => {
            let covered = instance
                .staged_rds
                .get(&rule_id)
                .map(|rds| rds.len())
                .unwrap_or(0);
            if covered > 1 && !force {
                return Response::err(
                    "rd_in_use",
                    format!("rule {rule_id} still enforces {covered} route distinguishers"),
                )
                .with_vrf(&target);
            }
        }
    }
    instance.staged.remove(&rule_id);
    instance.staged_rds.remove(&rule_id);
    if commit {
        instance.commit();
    }
    Response {
        ok: true,
        ..Response::default()
    }
    .with_vrf(&target)
}

async fn answer_commit(
    instances: &Instances,
    fail_commits: &AtomicUsize,
    rds: &Arc<Mutex<HashMap<String, String>>>,
    vrf: Option<&str>,
    rd: Option<&str>,
) -> Response {
    let rds = rds.lock().await.clone();
    let target = match resolve(&rds, vrf, rd) {
        Ok(target) => target,
        Err(refusal) => return *refusal,
    };
    let mut instances = instances.lock().await;
    let Some(instance) = instances.get_mut(&target) else {
        return Response::err("unknown_vrf", format!("no VRF instance named {target:?}"));
    };
    if fail_commits.load(Ordering::SeqCst) > 0 {
        fail_commits.fetch_sub(1, Ordering::SeqCst);
        return Response::err("commit_failed", "injected commit failure").with_vrf(&target);
    }
    instance.commit();
    Response {
        ok: true,
        ..Response::default()
    }
    .with_vrf(&target)
}

async fn answer_dump(
    instances: &Instances,
    rds: &Arc<Mutex<HashMap<String, String>>>,
    vrf: Option<&str>,
    rd: Option<&str>,
    all: bool,
) -> Response {
    let instances = instances.lock().await;
    if all {
        let mut rules = Vec::new();
        for (name, instance) in instances.iter() {
            rules.extend(instance.dump_rows(name));
        }
        return Response {
            ok: true,
            rules: Some(rules),
            ..Response::default()
        };
    }
    let rds = rds.lock().await.clone();
    let target = match resolve(&rds, vrf, rd) {
        Ok(target) => target,
        Err(refusal) => return *refusal,
    };
    let Some(instance) = instances.get(&target) else {
        return Response::err("unknown_vrf", format!("no VRF instance named {target:?}"));
    };
    Response {
        ok: true,
        rules: Some(instance.dump_rows(&target)),
        vrf: Some(target),
        active: Some(true),
        ..Response::default()
    }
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

/// A MAC FlowSpec rule: gobgpd's `FlowSpecMAC`, which conversion refuses as
/// unsupported. Its only identity is the address it names.
fn mac_route(mac_type: u32, address: &str) -> api::Path {
    path(
        vec![api::FlowSpecRule {
            rule: Some(api::flow_spec_rule::Rule::Mac(api::FlowSpecMac {
                r#type: mac_type,
                address: address.to_owned(),
            })),
        }],
        Vec::new(),
    )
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

/// The staged removal a batched SAFI-133 reconcile sends: it names the
/// instance it removes from, and the cycle's commit publishes it together with
/// every staged add.
fn del_rule(rule_id: u32) -> Request {
    Request::DelRule {
        rule_id,
        vrf: Some(DEFAULT_VRF.to_owned()),
        rd: None,
        force: false,
        commit: false,
    }
}

/// The committed removal a SAFI-134 withdraw sends: the recorded instance and
/// the RD that scopes the coverage, published on the spot.
fn del_vpn_rule(rule_id: u32, vrf: &str, rd: &str) -> Request {
    Request::DelRule {
        rule_id,
        vrf: Some(vrf.to_owned()),
        rd: Some(rd.to_owned()),
        force: false,
        commit: true,
    }
}

/// The staged removal a VPN replacement sends: it shares the replacement's
/// commit, so the store's same-match refusal (F080-02) never sees the old rule
/// published next to the new policy it is being replaced by (F080-30).
fn staged_del_vpn_rule(rule_id: u32, vrf: &str, rd: &str) -> Request {
    Request::DelRule {
        rule_id,
        vrf: Some(vrf.to_owned()),
        rd: Some(rd.to_owned()),
        force: false,
        commit: false,
    }
}

fn commit() -> Request {
    Request::Commit {
        vrf: Some(DEFAULT_VRF.to_owned()),
        rd: None,
    }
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
        vec![
            // The withdrawal is staged first: the store's add-time refusal
            // reads the staged set, and a same-match rule with a different
            // action list is refused while it is still staged (F080-02).
            // Staging the removal first frees the match, and the cycle's one
            // commit lands the withdrawal and the new policy together.
            del_rule(1),
            add_rule(rule_of(&route(2_000.0))),
            commit(),
        ],
        "the withdrawal is staged before the new rule, and one commit publishes both"
    );
    let published = agent.published().await;
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].actions, rule_of(&route(2_000.0)).actions);
}

// given: a rate-limited rule the adapter installed, and a replacement whose
//        rate the agent refuses (below 1 B/s, which the data plane would run
//        as discard-all)
// when: the poll cycle reconciles the replacement
// then: the withdrawal the cycle had already staged is undone, so the one
//       commit publishes the working rule instead of removing it
#[tokio::test]
async fn a_refused_replacement_restores_the_rule_it_had_staged_for_removal() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);

    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    assert_eq!(agent.published().await.len(), 1);
    agent.requests().await;

    reconciler.apply(&client, &[route(0.5)], Family::Ipv4).await;
    assert_eq!(
        agent.requests().await,
        vec![
            // the withdrawal is staged first, because the store refuses the
            // new policy while the old rule still holds the match; the refused
            // add then stages the old rule's policy back, so the commit lands
            // the removal and the restore together
            del_rule(1),
            add_rule(rule_of(&route(0.5))),
            add_rule(rule_of(&route(1_000.0))),
            commit(),
        ],
        "a refused replacement commits the working rule back, never its removal"
    );
    let published = agent.published().await;
    assert_eq!(
        published.len(),
        1,
        "the working rule still polices: {published:?}"
    );
    assert_eq!(published[0].actions, rule_of(&route(1_000.0)).actions);
    let unsatisfied = reconciler.unsatisfied_summary();
    assert_eq!(
        unsatisfied.len(),
        1,
        "the identity is reported: {unsatisfied:?}"
    );
    assert!(
        unsatisfied[0].1.contains("rate-limit"),
        "the refusal is named, not swallowed: {unsatisfied:?}"
    );

    // the next poll retries the same refused replacement and keeps the policy
    // again, so the restore is a steady state rather than a one-poll repair
    agent.requests().await;
    reconciler.apply(&client, &[route(0.5)], Family::Ipv4).await;
    let published = agent.published().await;
    assert_eq!(published.len(), 1, "{published:?}");
    assert_eq!(published[0].actions, rule_of(&route(1_000.0)).actions);
}

// given: a VPN discard rule installed in blue, and the snapshot replacing it
//        with a sub-1 rate the agent refuses
// when: the adapter replaces the rule (the withdrawal staged first, the add
//       refused)
// then: the refused add stages the old rule's policy back, so the desired
//       table keeps the discard and no later commit of this instance drops a
//       rule the snapshot still advertises; the refusal is named
#[tokio::test]
async fn a_refused_vpn_replacement_restores_the_rule_it_had_staged_for_removal() {
    let agent = vpn_agent(0);
    let route = vpn_route(1, "192.168.100.0");
    let mut reconciler = Reconciler::new(None);
    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&route)).await;
    assert_eq!(agent.published_in("blue").await.len(), 1);
    agent.requests().await;

    let replacement = vpn_route_with_rate(1, "192.168.100.0", 0.5);
    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&replacement)).await;
    assert_eq!(
        agent.requests().await,
        vec![
            staged_del_vpn_rule(1, "blue", "as2:65000:1"),
            committed_add_rule(vpn_rule_of(&replacement)),
            add_rule(vpn_rule_of(&route)),
        ],
        "a refused replacement stages the working rule back, never its removal alone"
    );
    let published = agent.published_in("blue").await;
    assert_eq!(published.len(), 1, "{published:?}");
    assert_eq!(published[0], vpn_rule_of(&route));
    let unsatisfied = reconciler.unsatisfied_summary();
    assert_eq!(unsatisfied.len(), 1, "{unsatisfied:?}");
    assert!(
        unsatisfied[0].1.contains("rate-limit"),
        "the refusal is named, not swallowed: {unsatisfied:?}"
    );

    // the next poll retries the same refused replacement and keeps the policy
    // again, so the restore is a steady state rather than a one-poll repair
    agent.requests().await;
    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&replacement)).await;
    let published = agent.published_in("blue").await;
    assert_eq!(published.len(), 1, "{published:?}");
    assert_eq!(published[0], vpn_rule_of(&route));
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
        // The replacement stages the old rule's withdrawal BEFORE the new
        // policy, so the staged working area holds the pair transiently and
        // the cycle's one commit lands both in a single flip. The commit
        // refuses a desired table that would publish the RFC 8955 §5.1
        // ambiguity (two same-match rules with different action lists), so
        // no snapshot ever holds the pair and the published set always
        // enforces exactly the advertised rule.
        for snapshot in agent.staged_snapshots().await {
            let conflicting = snapshot.iter().any(|one| {
                snapshot
                    .iter()
                    .any(|other| one.nlri_hex == other.nlri_hex && one.actions != other.actions)
            });
            assert!(
                !conflicting,
                "a commit landing now would publish the RFC 8955 §5.1 ambiguity (rate {rate}): {snapshot:?}"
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
            del_rule(1),
            add_rule(rule_of(&route(2_000.0))),
            commit(),
        ],
        "the withdrawal is staged first, and the one commit publishes the replacement over the freed slot"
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

// given: two MAC FlowSpec rules that differ only in their address, a rule that
//        fails to convert with and without its raw NLRI bytes, and a path whose
//        NLRI gobgpd only rendered as bytes
// when: each snapshot runs through a cycle
// then: every malformed rule keeps its own identity, one policy's key is the
//       same whichever shape gobgpd sent, and a bytes-only path never shares a
//       structured path's key
#[tokio::test]
async fn one_nlri_keeps_one_identity_across_its_two_shapes() {
    let agent = FakeAgent::start(0);
    let client = agent.client();

    let mut reconciler = Reconciler::new(None);
    reconciler
        .apply(
            &client,
            &[
                mac_route(1, "00:11:22:33:44:55"),
                mac_route(1, "66:77:88:99:aa:bb"),
            ],
            Family::Ipv4,
        )
        .await;
    let keys: Vec<String> = reconciler.unsatisfied.keys().cloned().collect();
    assert_eq!(
        keys.len(),
        2,
        "two MAC rules with different addresses must not share a key: {keys:?}"
    );
    assert!(
        keys.iter().any(|key| key.contains("00:11:22:33:44:55"))
            && keys.iter().any(|key| key.contains("66:77:88:99:aa:bb")),
        "each key names its own MAC address: {keys:?}"
    );

    // The structured NLRI decides the identity: attaching the raw bytes gobgpd
    // may also send must not move the key.
    let plain = malformed_component_route();
    let mut with_bytes = plain.clone();
    with_bytes.nlri_binary = hex_bytes(&nlri_of(&other_route()));
    let mut structured = Reconciler::new(None);
    structured.apply(&client, &[plain], Family::Ipv4).await;
    let mut both_shapes = Reconciler::new(None);
    both_shapes
        .apply(&client, &[with_bytes], Family::Ipv4)
        .await;
    let structured_keys: Vec<String> = structured.unsatisfied.keys().cloned().collect();
    let both_keys: Vec<String> = both_shapes.unsatisfied.keys().cloned().collect();
    assert_eq!(
        structured_keys, both_keys,
        "the same NLRI must keep one key with and without its raw bytes"
    );
    assert!(
        structured_keys
            .iter()
            .all(|key| key.starts_with("flowspec:")),
        "the structured form is the identity: {structured_keys:?}"
    );

    // A path with no structured NLRI at all falls back to its bytes, under a
    // marker that cannot collide with a structured key.
    let raw_only = api::Path {
        nlri_binary: vec![0x0e, 0x81, 0x06],
        ..api::Path::default()
    };
    let mut raw = Reconciler::new(None);
    raw.apply(&client, &[raw_only], Family::Ipv4).await;
    let raw_keys: Vec<String> = raw.unsatisfied.keys().cloned().collect();
    assert_eq!(
        raw_keys,
        vec!["raw:0e8106".to_owned()],
        "bytes-only identity"
    );
    assert!(agent.requests().await.is_empty());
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
            del_rule(1),
            add_rule(rule_of(&route(2_000.0))),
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
        AddOutcome::Installed {
            rule_id: 1,
            vrf: Some(DEFAULT_VRF.to_owned()),
        },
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

/// A SAFI-134 path for `rd` whose discard is replaced by a traffic rate: the
/// action change that used to leave the old drop enforcing.
fn vpn_route_with_rate(rd: u32, prefix: &str, rate: f32) -> api::Path {
    vpn_path(
        rd_as2(65000, rd),
        vec![prefix_rule(1, prefix, 24, 0)],
        extcom_attrs(vec![extcom(api::extended_community::Extcom::TrafficRate(
            api::TrafficRateExtended { asn: 0, rate },
        ))]),
    )
}

/// A fake agent whose RD 65000:1 maps to `blue`, the S39 layout.
fn vpn_agent(reject_adds: usize) -> FakeAgent {
    FakeAgent::start_vrf(reject_adds, MAX_RULES, &[("blue", &["as2:65000:1"])])
}

async fn poll_vpn(reconciler: &mut Reconciler, agent: &FakeAgent, paths: &[api::Path]) {
    let client = agent.client();
    reconciler
        .apply_safi(&client, paths, Family::Ipv4, convert::Safi::FlowSpecVpn)
        .await;
}

// A SAFI-134 snapshot reaches the agent as an RD-framed rule with the safi
// selector, and the install carries its commit: the mapped instance is one the
// adapter's own default-scoped cycle commit cannot publish.
#[tokio::test]
async fn a_safi_134_snapshot_is_forwarded_to_the_instance_its_rd_maps_to() {
    let agent = vpn_agent(0);
    let mut reconciler = Reconciler::new(None);
    let route = vpn_route(1, "192.168.100.0");

    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&route)).await;

    let expected = vpn_rule_of(&route);
    assert_eq!(expected.safi, Some(SAFI_FLOW_SPEC_VPN));
    assert_eq!(
        agent.requests().await,
        vec![committed_add_rule(expected.clone())],
        "the RD-framed rule is forwarded with the safi selector and its own commit"
    );
    assert_eq!(agent.published_in("blue").await, vec![expected]);
    assert!(
        agent.published().await.is_empty(),
        "a mapped VPN rule must not widen into default"
    );
}

// F1: the withdrawal of a VPN rule deletes the rule where it was installed,
// and an unrelated rule that holds the same numeric id in `default` survives.
#[tokio::test]
async fn a_withdrawn_vpn_rule_is_deleted_from_its_own_instance_and_spares_default() {
    let agent = vpn_agent(0);
    let mut reconciler = Reconciler::new(None);
    let route = vpn_route(1, "192.168.100.0");
    let unrelated = rule_of(&other_route());
    let default_id = agent.install_as_other_client(DEFAULT_VRF, &unrelated).await;
    assert_eq!(default_id, 1, "default's counter also starts at 1");

    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&route)).await;
    let installed = vpn_rule_of(&route);
    assert_eq!(agent.published_in("blue").await, vec![installed]);
    agent.requests().await;

    let mut withdrawn = route.clone();
    withdrawn.is_withdraw = true;
    poll_vpn(&mut reconciler, &agent, &[withdrawn]).await;

    assert_eq!(
        agent.requests().await,
        vec![del_vpn_rule(1, "blue", "as2:65000:1")],
        "the removal names the recorded instance and the identity's RD"
    );
    assert!(
        agent.published_in("blue").await.is_empty(),
        "the VPN rule is gone from the instance that enforced it"
    );
    assert_eq!(
        agent.published().await,
        vec![unrelated],
        "an unrelated rule holding the same id in default must survive the withdrawal"
    );
}

// F2: a changed action set on an existing VPN NLRI is a real replacement, so
// the advertised policy is the one the data plane enforces.
#[tokio::test]
async fn a_changed_vpn_action_set_replaces_the_rule_in_its_instance() {
    let agent = vpn_agent(0);
    let mut reconciler = Reconciler::new(None);
    let prefix = "192.168.100.0";

    poll_vpn(
        &mut reconciler,
        &agent,
        std::slice::from_ref(&vpn_route(1, prefix)),
    )
    .await;
    agent.requests().await;

    let replacement = vpn_route_with_rate(1, prefix, 1_000.0);
    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&replacement)).await;

    assert_eq!(
        agent.requests().await,
        vec![
            staged_del_vpn_rule(1, "blue", "as2:65000:1"),
            committed_add_rule(vpn_rule_of(&replacement)),
        ],
        "the withdrawal is staged before the new policy so the store's same-match refusal never fires, and the add's one commit publishes both together"
    );
    let published = agent.published_in("blue").await;
    assert_eq!(
        published.len(),
        1,
        "the replayed action set is gone: {published:?}"
    );
    assert_eq!(published[0].actions, vpn_rule_of(&replacement).actions);
    assert!(reconciler.unsatisfied.is_empty());
}

// F3 (remap): the RD moves to another instance, so the rule moves with it and
// exactly one instance enforces it.
#[tokio::test]
async fn a_remapped_rd_withdraws_from_the_old_instance_before_installing_again() {
    let agent = FakeAgent::start_vrf(0, MAX_RULES, &[("blue", &["as2:65000:1"]), ("green", &[])]);
    let mut reconciler = Reconciler::new(None);
    let route = vpn_route(1, "192.168.100.0");

    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&route)).await;
    assert_eq!(agent.published_in("blue").await.len(), 1);
    agent.requests().await;

    agent.remap("as2:65000:1", Some("green")).await;
    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&route)).await;

    assert_eq!(
        agent.requests().await,
        vec![
            del_vpn_rule(1, "blue", "as2:65000:1"),
            committed_add_rule(vpn_rule_of(&route)),
        ],
        "the old instance is emptied before the new one installs"
    );
    assert!(
        agent.published_in("blue").await.is_empty(),
        "the instance the RD left must stop enforcing the rule"
    );
    assert_eq!(
        agent.published_in("green").await,
        vec![vpn_rule_of(&route)],
        "exactly one instance enforces it"
    );
    assert!(reconciler.unsatisfied.is_empty());
}

// F3 (removal): an RD that no longer maps withdraws through the instance that
// enforced it, and the log and the reason say what actually happened.
#[tokio::test]
async fn an_unmapped_rd_withdraws_the_rule_and_names_the_instance_it_left() {
    let agent = vpn_agent(0);
    let mut reconciler = Reconciler::new(None);
    let route = vpn_route(1, "192.168.100.0");

    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&route)).await;
    agent.requests().await;

    agent.remap("as2:65000:1", None).await;
    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&route)).await;

    assert_eq!(
        agent.requests().await,
        vec![del_vpn_rule(1, "blue", "as2:65000:1")],
        "the rule is withdrawn through the instance recorded when it was mapped"
    );
    assert!(
        agent.published_in("blue").await.is_empty(),
        "the old VRF must not go on enforcing a policy its RD no longer imports"
    );
    let reason = reconciler
        .unsatisfied
        .get(&vpn_rule_of(&route).nlri_hex.clone().expect("a hex"))
        .expect("the RD is reported unenforced");
    assert!(
        reason.contains("blue") && reason.contains("withdrawn"),
        "the reason names the instance it left: {reason}"
    );
}

// F4: a restart must not leave a VPN rule the snapshot no longer advertises
// enforcing, and it must not touch a rule the control plane installed.
#[tokio::test]
async fn the_startup_sweep_withdraws_unadvertised_vpn_rules_and_spares_safi_133() {
    let agent = FakeAgent::start_vrf(
        0,
        MAX_RULES,
        &[("blue", &["as2:65000:1"]), ("green", &["as2:65000:9"])],
    );
    let stale = vpn_rule_of(&vpn_route(9, "198.51.100.0"));
    let ghost = agent.install_as_other_client("green", &stale).await;
    let operator = rule_of(&other_route());
    let operator_id = agent.install_as_other_client(DEFAULT_VRF, &operator).await;
    let mut reconciler = Reconciler::new(None);
    let advertised = vpn_route(1, "192.168.100.0");

    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&advertised)).await;

    assert_eq!(
        agent.requests().await,
        vec![
            del_vpn_rule(ghost, "green", "as2:65000:9"),
            committed_add_rule(vpn_rule_of(&advertised)),
        ],
        "the first poll sweeps the unadvertised VPN rule before it installs the snapshot"
    );
    assert!(agent.published_in("green").await.is_empty());
    assert_eq!(
        agent.published().await,
        vec![operator],
        "a SAFI-133 rule an operator installed at id {operator_id} stays"
    );
}

// Two route distinguishers mapped to one VRF state one policy. The first
// committed add publishes it; the agent binds the second RD into that rule, so
// the dump says the rule polices both and withdrawing one identity leaves the
// other enforced.
#[tokio::test]
async fn a_second_rd_mapped_to_one_vrf_binds_to_the_published_rule() {
    let agent = FakeAgent::start_vrf(0, MAX_RULES, &[("blue", &["as2:65000:1", "as2:65000:2"])]);
    let mut reconciler = Reconciler::new(None);
    let first = vpn_route(1, "192.168.100.0");
    let second = vpn_route(2, "192.168.100.0");

    // the first poll installs; the dump frames the rule with the first RD, so
    // the second identity's frame is absorbed into the same rule
    poll_vpn(&mut reconciler, &agent, &[first.clone(), second.clone()]).await;
    poll_vpn(&mut reconciler, &agent, &[first.clone(), second.clone()]).await;

    assert_eq!(
        agent.published_in("blue").await.len(),
        1,
        "one policy, not two"
    );
    assert!(
        reconciler.unsatisfied.is_empty(),
        "both identities report the rule enforced: {:?}",
        reconciler.unsatisfied
    );
    agent.requests().await;

    // the first identity leaves the snapshot: the rule it shares with the
    // second must stay published, minus that RD's coverage
    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&second)).await;
    assert_eq!(
        agent.requests().await,
        vec![del_vpn_rule(1, "blue", "as2:65000:1")],
        "the withdrawal drops only the leaving identity's RD"
    );
    let published = agent.published_in("blue").await;
    assert_eq!(published.len(), 1, "the shared rule stays: {published:?}");
    assert!(reconciler.unsatisfied.is_empty());

    // and when the second identity leaves too, the rule goes with it
    agent.requests().await;
    poll_vpn(&mut reconciler, &agent, &[]).await;
    assert_eq!(
        agent.requests().await,
        vec![del_vpn_rule(1, "blue", "as2:65000:2")]
    );
    assert!(agent.published_in("blue").await.is_empty());
}

// An unmappable VPN path is reported under its own identity: two rules that
// differ only in their route distinguisher must not share one key.
#[tokio::test]
async fn two_unconvertible_vpn_paths_keep_distinct_identities() {
    let agent = vpn_agent(0);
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

    poll_vpn(&mut reconciler, &agent, &[first, second]).await;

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

// A failed dump is not an unmapped RD: the adapter cannot tell what the
// instance holds, so it must neither install over the rule nor withdraw it on
// the strength of a failed read.
#[tokio::test]
async fn a_failed_dump_withdraws_nothing() {
    let agent = vpn_agent(0);
    let mut reconciler = Reconciler::new(None);
    let route = vpn_route(1, "192.168.100.0");

    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&route)).await;
    let installed = vpn_rule_of(&route);
    assert_eq!(agent.published_in("blue").await, vec![installed.clone()]);
    agent.requests().await;

    // the agent stops answering the rd-scoped dump while the rule stays live
    agent.break_dumps().await;
    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&route)).await;

    assert_eq!(
        agent.requests().await,
        vec![],
        "a read failure must not turn into a write"
    );
    assert_eq!(
        agent.published_in("blue").await,
        vec![installed],
        "the rule keeps enforcing while its instance cannot be read"
    );
    assert!(
        reconciler
            .unsatisfied
            .values()
            .any(|reason| reason.contains("could not be read")),
        "the poll reports the read failure: {:?}",
        reconciler.unsatisfied
    );

    // and the next readable poll adopts the rule again instead of replacing it
    agent.heal_dumps().await;
    agent.requests().await;
    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&route)).await;
    assert!(
        agent.requests().await.is_empty(),
        "the healed poll finds the rule unchanged"
    );
    assert!(reconciler.unsatisfied.is_empty());
}

// F080-30: a replacement has only landed when the old id is really gone. The
// withdrawal is staged with the replacement's commit, so a refusal of the
// staged withdrawal (or a dump that still lists the old id) means both
// policies enforce - the replacement must report that unenforced state and
// retry on later polls instead of logging the replacement as landed.
#[tokio::test]
async fn a_vpn_replacement_is_landed_only_when_the_old_id_is_verified_gone() {
    let agent = vpn_agent(0);
    let mut reconciler = Reconciler::new(None);
    let prefix = "192.168.100.0";

    poll_vpn(
        &mut reconciler,
        &agent,
        std::slice::from_ref(&vpn_route(1, prefix)),
    )
    .await;
    assert_eq!(agent.published_in("blue").await.len(), 1);
    agent.requests().await;

    let replacement = vpn_route_with_rate(1, prefix, 1_000.0);
    let replacement_rule = vpn_rule_of(&replacement);
    let hex = replacement_rule.nlri_hex.clone().expect("a hex");
    agent.fail_next_del();
    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&replacement)).await;

    assert_eq!(
        agent.requests().await,
        vec![
            staged_del_vpn_rule(1, "blue", "as2:65000:1"),
            committed_add_rule(replacement_rule.clone()),
        ],
        "the withdrawal is staged before the new policy and the refused staging leaves the old rule policing"
    );
    assert_eq!(
        agent.published_in("blue").await.len(),
        2,
        "the refused withdrawal leaves the old rule policing alongside the replacement"
    );
    let reason = reconciler
        .unsatisfied
        .get(&hex)
        .expect("the unlanded replacement is reported");
    assert!(
        reason.contains("still enforce"),
        "the reason names the old rule still enforcing: {reason}"
    );

    // the next poll retries the withdrawal and only then reports the
    // replacement as landed
    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&replacement)).await;
    assert_eq!(
        agent.requests().await,
        vec![del_vpn_rule(1, "blue", "as2:65000:1")],
        "the retried withdrawal names the same instance and RD"
    );
    let published = agent.published_in("blue").await;
    assert_eq!(
        published,
        vec![replacement_rule],
        "the old id is gone and only the replacement enforces"
    );
    assert!(
        reconciler.unsatisfied.is_empty(),
        "the replacement is landed after the retry: {:?}",
        reconciler.unsatisfied
    );
}

/// A SAFI-134 path whose route distinguisher cannot be read: the NLRI is a
/// VpnFlowSpec carrying no RD, so `rd_from_api` refuses it.
fn vpn_route_without_rd(prefix: &str) -> api::Path {
    api::Path {
        nlri: Some(api::Nlri {
            nlri: Some(api::nlri::Nlri::VpnFlowSpec(api::VpnFlowSpecNlri {
                rd: None,
                rules: vec![prefix_rule(1, prefix, 24, 0)],
            })),
        }),
        ..api::Path::default()
    }
}

// given: an unadvertised VPN rule, next to a readable path and one path whose
//        route distinguisher cannot be read
// when: the first poll runs
// then: the sweep stays off for the whole poll: the unadvertised rule keeps
//       enforcing and the readable path installs
#[tokio::test]
async fn an_unreadable_rd_keeps_the_startup_sweep_off() {
    let agent = vpn_agent(0);
    let stale = vpn_rule_of(&vpn_route(9, "198.51.100.0"));
    agent.install_as_other_client("blue", &stale).await;
    let mut reconciler = Reconciler::new(None);

    let advertised = vpn_route(1, "192.168.100.0");
    let unreadable = vpn_route_without_rd("203.0.113.0");
    poll_vpn(&mut reconciler, &agent, &[advertised, unreadable]).await;

    let requests = agent.requests().await;
    assert!(
        !requests.iter().any(|request| matches!(
            request,
            Request::DelRule { vrf, .. } if vrf.as_deref() == Some("blue")
        )),
        "one unreadable RD must keep the sweep off the whole poll: {requests:?}"
    );
    let published = agent.published_in("blue").await;
    assert_eq!(
        published.len(),
        2,
        "the unadvertised rule keeps enforcing and the readable path installs: {published:?}"
    );
}

// given: the startup sweep cannot withdraw an unadvertised VPN rule because
//        the store refuses the del
// when: later polls run
// then: the withdrawal is retried at the top of each poll until it lands, and
//       only a round without failures clears the sweep
#[tokio::test]
async fn a_failed_sweep_withdrawal_is_retried_until_it_lands() {
    let agent = vpn_agent(0);
    let stale = vpn_rule_of(&vpn_route(9, "198.51.100.0"));
    agent.install_as_other_client("blue", &stale).await;
    let mut reconciler = Reconciler::new(None);
    let advertised = vpn_route(1, "192.168.100.0");
    let del = del_vpn_rule(1, "blue", "as2:65000:9");

    agent.fail_next_del();
    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&advertised)).await;
    assert_eq!(
        agent.requests().await,
        vec![del.clone(), committed_add_rule(vpn_rule_of(&advertised)),],
        "the sweep attempts the withdrawal and the poll installs the advertised rule"
    );
    assert_eq!(
        agent.published_in("blue").await.len(),
        2,
        "the refused del leaves the stale rule enforcing"
    );

    agent.fail_next_del();
    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&advertised)).await;
    assert_eq!(
        agent.requests().await,
        vec![del.clone()],
        "the failed withdrawal is retried at the top of the next poll"
    );

    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&advertised)).await;
    assert_eq!(agent.requests().await, vec![del], "the retry lands");
    assert_eq!(agent.published_in("blue").await.len(), 1);

    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&advertised)).await;
    assert!(
        agent.requests().await.is_empty(),
        "a sweep that finished clean leaves later polls alone"
    );
}

// given: an adapter installed a SAFI-133 rule and then restarted, and the
//        route was withdrawn from BGP while it was down
// when: the restarted adapter's first poll runs
// then: the ownership state the previous process persisted proves the rule,
//       and the first poll sweeps it
#[tokio::test]
async fn a_restarted_adapter_sweeps_a_safi_133_rule_withdrawn_while_it_was_down() {
    let agent = FakeAgent::start(0);
    let client = agent.client();

    let mut first = Reconciler::new(None);
    let state = first.state_dir().to_path_buf();
    first.apply(&client, &[route(1_000.0)], Family::Ipv4).await;
    assert_eq!(agent.published().await.len(), 1);
    agent.requests().await;
    drop(first);

    let mut restarted = Reconciler::new(None);
    restarted.set_state_dir(&state);
    restarted.apply(&client, &[], Family::Ipv4).await;

    assert_eq!(
        agent.requests().await,
        vec![del_rule(1), commit()],
        "the restarted adapter's first poll sweeps the rule the snapshot no longer advertises"
    );
    assert!(agent.published().await.is_empty());
}

// given: a SAFI-133 rule the startup sweep staged for withdrawal while the
//        adapter was down, and the cycle's commit failing on the same poll
// when: the adapter restarts and polls again
// then: the failed publish kept both the proof and the installed entry, and
//       the next poll's stale loop re-delivers the withdrawal - the proof does
//       not outlive the rule (the loop-2 security lane's c2 edge)
#[tokio::test]
async fn a_sweep_withdrawal_survives_a_failed_commit_and_re_delivers() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut first = Reconciler::new(None);
    let state = first.state_dir().to_path_buf();
    first.apply(&client, &[route(1_000.0)], Family::Ipv4).await;
    agent.requests().await;
    drop(first);

    // the rule is withdrawn from BGP while the adapter is down; the restarted
    // adapter's startup sweep stages the removal and the commit fails
    let mut restarted = Reconciler::new(None);
    restarted.set_state_dir(&state);
    agent.fail_next_commit();
    restarted.apply(&client, &[], Family::Ipv4).await;
    agent.requests().await;

    // the proof and the installed entry both survived the failed publish
    let file = std::fs::read_to_string(state.join("installed-ipv4.json"))
        .expect("the ownership state file exists");
    let hex = rule_of(&route(1_000.0))
        .nlri_hex
        .expect("the fixture frames its NLRI");
    assert!(
        file.contains(&hex),
        "the proof survives the failed commit: {file}"
    );

    // the next poll re-delivers the withdrawal through the pending-commit
    // retry: the agent's staged removal from the failed cycle is still there,
    // so publish_before_reconcile publishes it before the reconcile runs
    restarted.apply(&client, &[], Family::Ipv4).await;
    assert_eq!(
        agent.requests().await,
        vec![commit()],
        "the pending-commit retry lands the staged withdrawal"
    );
    assert!(agent.published().await.is_empty());

    // and the ownership file no longer names the withdrawn rule: the proof
    // dropped with the publication
    let file = std::fs::read_to_string(state.join("installed-ipv4.json"))
        .expect("the ownership state file exists");
    let hex = rule_of(&route(1_000.0))
        .nlri_hex
        .expect("the fixture frames its NLRI");
    assert!(
        !file.contains(&hex),
        "the proof went with the completed withdrawal: {file}"
    );
}

// given: a rule an operator installed while no adapter ran, with no ownership
//        proof anywhere
// when: a fresh adapter's first poll runs against an empty snapshot
// then: the sweep leaves the rule published: the adapter cannot prove it
//       installed it, so it never withdraws it
#[tokio::test]
async fn the_safi_133_sweep_spares_a_rule_it_cannot_prove_it_installed() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let operator = rule_of(&other_route());
    agent.install_as_other_client(DEFAULT_VRF, &operator).await;

    let mut reconciler = Reconciler::new(None);
    reconciler.apply(&client, &[], Family::Ipv4).await;

    assert!(
        agent.requests().await.is_empty(),
        "a SAFI-133 rule without ownership proof is never swept"
    );
    assert_eq!(agent.published().await, vec![operator]);
}

// given: the adapter restarted while its rule was still advertised
// when: the restarted adapter reconciles and BGP later withdraws the route
// then: the persisted ownership proof still names the rule, and the restarted
//       adapter withdraws it
#[tokio::test]
async fn a_restarted_adapter_still_withdraws_its_own_rule_when_bgp_withdraws_it() {
    let agent = FakeAgent::start(0);
    let client = agent.client();

    let mut first = Reconciler::new(None);
    let state = first.state_dir().to_path_buf();
    first.apply(&client, &[route(1_000.0)], Family::Ipv4).await;
    agent.requests().await;
    drop(first);

    let mut restarted = Reconciler::new(None);
    restarted.set_state_dir(&state);
    restarted
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    let poll = agent.requests().await;
    assert!(
        poll.is_empty(),
        "the restarted adapter adopts the still-advertised rule from the dump: {poll:?}"
    );

    restarted.apply(&client, &[], Family::Ipv4).await;
    assert_eq!(
        agent.requests().await,
        vec![del_rule(1), commit()],
        "the persisted ownership proof lets the restarted adapter withdraw the rule"
    );
    assert!(agent.published().await.is_empty());
}

// --- the ownership proof's lifetime vs the publication (the fresh day-2 audit's
// P1): a staged SAFI-133 withdrawal used to revoke the durable proof on the
// staged del's Ok, before any publish - so a failed publish or an agent death
// in the del-to-commit window left the rule rehydrated, enforced and provable
// by nothing, and a withdrawn route kept policing forever.

// given: a rule installed and its ownership proof on disk, and the snapshot
//        withdrawing it while the agent's commit fails
// when: the adapter stages the removal and the cycle's publish fails
// then: the rule still polices and the ownership file still names it - the
//       proof outlives the failed publish
#[tokio::test]
async fn a_failed_publish_keeps_the_ownership_proof_of_a_staged_withdrawal() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);
    let state = reconciler.state_dir().to_path_buf();
    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    assert_eq!(agent.published().await.len(), 1);
    agent.requests().await;

    let hex = rule_of(&route(1_000.0))
        .nlri_hex
        .expect("the fixture frames its NLRI");
    agent.fail_next_commit();
    reconciler.apply(&client, &[], Family::Ipv4).await;

    assert_eq!(
        agent.published().await.len(),
        1,
        "a failed publish publishes nothing: the rule still polices"
    );
    assert_eq!(
        agent.requests().await,
        vec![del_rule(1), commit()],
        "the failing poll staged the withdrawal and attempted its commit"
    );
    let file = std::fs::read_to_string(state.join("installed-ipv4.json"))
        .expect("the ownership state file exists");
    assert!(
        file.contains(&hex),
        "the proof survives the failed publish: {file}"
    );
}

// given: the same staged withdrawal and the cycle's publish landing
// when: the commit publishes the removal
// then: the ownership file no longer names the rule - the proof goes with the
//       publication, which is the only moment it is safe to drop
#[tokio::test]
async fn a_landed_publish_drops_the_ownership_proof_of_a_staged_withdrawal() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);
    let state = reconciler.state_dir().to_path_buf();
    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    agent.requests().await;

    let hex = rule_of(&route(1_000.0))
        .nlri_hex
        .expect("the fixture frames its NLRI");
    reconciler.apply(&client, &[], Family::Ipv4).await;
    assert!(agent.published().await.is_empty());

    let file = std::fs::read_to_string(state.join("installed-ipv4.json"))
        .expect("the ownership state file exists");
    assert!(
        !file.contains(&hex),
        "the proof went with the publication: {file}"
    );
}

// given: the withdrawal staged, the publish failed, and the agent restarted
//        in the window - adopt_pinned rehydrates staged from the ACTIVE pins,
//        discarding the staged removal and restoring the rule
// when: the restarted adapter polls against the empty snapshot
// then: the ownership proof the failed publish preserved lets the sweep
//       re-withdraw the rehydrated rule, so the withdrawal is durable across
//       the restart instead of stranding the route
#[tokio::test]
async fn a_restart_in_the_withdraw_window_keeps_the_withdrawal_durable() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut first = Reconciler::new(None);
    let state = first.state_dir().to_path_buf();
    first.apply(&client, &[route(1_000.0)], Family::Ipv4).await;
    agent.requests().await;

    agent.fail_next_commit();
    first.apply(&client, &[], Family::Ipv4).await;
    agent.requests().await;
    drop(first);

    // the agent restart over its pins: the staged deletion is discarded and
    // the rule comes back, so the restarted adapter's sweep withdraws a rule
    // the dump really publishes
    agent.rehydrate(DEFAULT_VRF, 1, true).await;

    let mut restarted = Reconciler::new(None);
    restarted.set_state_dir(&state);
    restarted.apply(&client, &[], Family::Ipv4).await;
    assert_eq!(
        agent.requests().await,
        vec![del_rule(1), commit()],
        "the withdrawal re-completes across the restart: the proof survived the failed publish"
    );
    assert!(agent.published().await.is_empty());
}

// given: the sweep staged a withdrawal and its commit failed, and the agent
//        restarted in the window while the adapter stayed alive - the staged
//        removal is discarded and the rule comes back under its id
// when: the same adapter polls again
// then: the pending-commit retry publishes the restored rule, and the stale
//       loop - which still holds the identity the sweep recorded - re-delivers
//       the withdrawal through the corroboration; without the installed record
//       no poll of this process would name the rule again
#[tokio::test]
async fn the_sweep_recovery_survives_an_agent_restart_under_a_live_adapter() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut first = Reconciler::new(None);
    let state = first.state_dir().to_path_buf();
    first.apply(&client, &[route(1_000.0)], Family::Ipv4).await;
    agent.requests().await;
    drop(first);

    let mut restarted = Reconciler::new(None);
    restarted.set_state_dir(&state);
    agent.fail_next_commit();
    restarted.apply(&client, &[], Family::Ipv4).await;
    agent.requests().await;

    // the agent restart over its pins: adopt_pinned discards the staged
    // removal, so the retry commit restores the rule instead of landing it
    agent.rehydrate(DEFAULT_VRF, 1, true).await;

    restarted.apply(&client, &[], Family::Ipv4).await;
    assert_eq!(
        agent.requests().await,
        vec![commit(), del_rule(1), commit()],
        "the agent restart restores the rule and the stale loop re-delivers the withdrawal in the same poll"
    );
    assert!(
        agent.published().await.is_empty(),
        "the re-delivered withdrawal lands: the restored rule is gone"
    );
    let hex = rule_of(&route(1_000.0))
        .nlri_hex
        .expect("the fixture frames its NLRI");
    let file = std::fs::read_to_string(state.join("installed-ipv4.json"))
        .expect("the ownership state file exists");
    assert!(
        !file.contains(&hex),
        "the proof went with the completed withdrawal: {file}"
    );
}

// given: an installed rule whose recorded id went stale through an agent
//        restart, and a poll whose corroboration dump cannot be read
// when: the snapshot withdraws the route
// then: no del is sent and the identity stays recorded - a read failure must
//       not turn into a write (the same principle the per-path view follows);
//       a healed dump lets the next poll withdraw the id the dump publishes
#[tokio::test]
async fn a_failed_corroboration_dump_holds_the_withdrawal_until_the_dump_heals() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);
    let state = reconciler.state_dir().to_path_buf();
    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    assert_eq!(agent.published().await.len(), 1);
    agent.requests().await;

    // the agent restarts and renumbers the rule (1 -> 7): the recorded id no
    // longer names the rule, which is the state the corroboration exists for
    agent.rehydrate(DEFAULT_VRF, 7, true).await;
    agent.break_dumps().await;

    reconciler.apply(&client, &[], Family::Ipv4).await;
    let poll = agent.requests().await;
    assert!(
        !poll
            .iter()
            .any(|request| matches!(request, Request::DelRule { .. })),
        "a dump that cannot be read must not turn into a del: {poll:?}"
    );
    let hex = rule_of(&route(1_000.0))
        .nlri_hex
        .expect("the fixture frames its NLRI");
    let file = std::fs::read_to_string(state.join("installed-ipv4.json"))
        .expect("the ownership state file exists");
    assert!(
        file.contains(&hex),
        "the identity stays recorded while the withdrawal holds: {file}"
    );

    // the healed dump lets the next poll withdraw the id the dump publishes
    agent.heal_dumps().await;
    reconciler.apply(&client, &[], Family::Ipv4).await;
    assert_eq!(
        agent.requests().await,
        vec![del_rule(7), commit()],
        "the healed dump re-points the withdrawal at the id the dump publishes"
    );
    assert!(agent.published().await.is_empty());
}

// given: a staged SAFI-133 withdrawal whose agent restarts after the del was
//        answered but before the cycle commit reaches the store - adoption
//        restores the rule into the staging set, so the commit publishes the
//        rule back and answers Ok
// when: the poll's discharge runs
// then: the discharge trusts the data plane, not the commit's answer - the
//       identity and its proof survive (the rule is still enforced), and the
//       next poll's stale loop re-delivers the withdrawal instead of
//       stranding a policed route with no handle
#[tokio::test]
async fn the_discharge_holds_an_identity_the_restarted_agent_published_back() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);
    let state = reconciler.state_dir().to_path_buf();
    reconciler
        .apply(&client, &[route(1_000.0)], Family::Ipv4)
        .await;
    assert_eq!(agent.published().await.len(), 1);
    agent.requests().await;

    // the agent restart inside the del-to-commit span: adoption puts the rule
    // back into the staging set, so the cycle's commit republishes it
    agent.readopt_after_next_staged_del();
    reconciler.apply(&client, &[], Family::Ipv4).await;
    assert_eq!(
        agent.published().await.len(),
        1,
        "the restarted agent's commit republished the rule"
    );
    let hex = rule_of(&route(1_000.0))
        .nlri_hex
        .expect("the fixture frames its NLRI");
    let file = std::fs::read_to_string(state.join("installed-ipv4.json"))
        .expect("the ownership state file exists");
    assert!(
        file.contains(&hex),
        "the discharge holds the identity the data plane still enforces: {file}"
    );

    // the next poll's stale loop re-delivers the withdrawal and it lands
    reconciler.apply(&client, &[], Family::Ipv4).await;
    assert!(agent.published().await.is_empty());
    let file = std::fs::read_to_string(state.join("installed-ipv4.json"))
        .expect("the ownership state file exists");
    assert!(
        !file.contains(&hex),
        "the proof went with the completed withdrawal: {file}"
    );
}

/// The recorded-id fallback of [`Reconciler::state_for`] is what lets one
/// identity recognise the rule the dump frames with another RD. An agent
/// restart renumbers rule ids, so the id a previous poll recorded can name some
/// other rule now: reading it back would bind the identity to a policy it does
/// not enforce and leave the real rule unswept.
#[test]
fn a_stale_recorded_id_does_not_name_the_identitys_rule() {
    let identity = vpn_rule_of(&vpn_route(1, "192.168.100.0"));
    let hex = identity
        .nlri_hex
        .clone()
        .expect("a VPN rule frames its NLRI");
    let mut reconciler = Reconciler::new(None);
    reconciler.installed.insert(
        hex.clone(),
        Installed {
            vrf: "blue".to_owned(),
            rule_id: 1,
            rd: Some("as2:65000:1".to_owned()),
            own: true,
            unowned_ids: Vec::new(),
        },
    );
    let rows = |rule: RuleJson, rds: Vec<String>| {
        View::new(
            "blue".to_owned(),
            vec![DumpedRule {
                rule_id: 1,
                rule,
                vrf: "blue".to_owned(),
                rds,
                staged_by: None,
            }],
        )
    };

    // id 1 names another policy: the fallback must not claim it is this
    // identity's rule
    let other = rows(
        vpn_rule_of(&vpn_route(1, "198.51.100.0")),
        vec!["as2:65000:1".to_owned()],
    );
    assert!(
        reconciler.state_for(&hex, &other).is_none(),
        "a recorded id whose row publishes another policy is not this identity's rule"
    );

    // id 1 names the same policy body under another RD: that is this
    // identity's rule, framed with the first RD it shares
    let shared = rows(
        vpn_rule_of(&vpn_route(2, "192.168.100.0")),
        vec!["as2:65000:2".to_owned()],
    );
    let state = reconciler
        .state_for(&hex, &shared)
        .expect("the same policy body under another RD is this identity's rule");
    assert_eq!(state.rule_id, 1);
}

// given: an adapter installed a SAFI-134 rule and the agent restarted over its
//        pins, so the rule came back under another id
// when: the adapter reconciles the still-advertised route and BGP later
//       withdraws it
// then: the binding names the id the restarted agent hands out and the
//       withdrawal removes that rule
#[tokio::test]
async fn a_restarted_adapter_withdraws_the_renumbered_vpn_rule() {
    let agent = vpn_agent(0);
    let route = vpn_route(1, "192.168.100.0");
    let mut first = Reconciler::new(None);
    let state = first.state_dir().to_path_buf();
    poll_vpn(&mut first, &agent, std::slice::from_ref(&route)).await;
    assert_eq!(agent.published_in("blue").await.len(), 1);
    drop(first);
    agent.requests().await;

    // the pinned agent restarting: the rule is the same, its id is not
    agent.rehydrate("blue", 7, true).await;

    let mut restarted = Reconciler::new(None);
    restarted.set_state_dir(&state);
    poll_vpn(&mut restarted, &agent, std::slice::from_ref(&route)).await;
    assert!(
        agent.requests().await.is_empty(),
        "the rehydrated rule is adopted from the dump, not re-installed"
    );
    let hex = vpn_rule_of(&route)
        .nlri_hex
        .expect("a VPN rule frames its NLRI");
    assert_eq!(
        restarted.installed[&hex].rule_id, 7,
        "the binding names the id the restarted agent hands out"
    );

    poll_vpn(&mut restarted, &agent, &[]).await;
    assert_eq!(
        agent.requests().await,
        vec![del_vpn_rule(7, "blue", "as2:65000:1")],
        "the withdrawal names the renumbered id, not the pre-restart one"
    );
    assert!(agent.published_in("blue").await.is_empty());
}

// given: two RDs over one instance state one policy, the adapter installed it,
//        and the agent restarted so the rule is published under a new id with
//        the dump framing it with the first RD only
// when: a restarted adapter reconciles the second RO's route
// then: the duplicate the agent answers is still this adapter's own, through
//       the durable proof, so the later withdrawal deletes it
#[tokio::test]
async fn a_restarted_adapter_keeps_a_duplicate_identity_owned_through_the_proof() {
    let agent = FakeAgent::start_vrf(0, MAX_RULES, &[("blue", &["as2:65000:1", "as2:65000:2"])]);
    let first_rd = vpn_route(1, "192.168.100.0");
    let second_rd = vpn_route(2, "192.168.100.0");
    let mut first = Reconciler::new(None);
    let state = first.state_dir().to_path_buf();
    poll_vpn(&mut first, &agent, &[first_rd.clone(), second_rd.clone()]).await;
    assert_eq!(
        agent.published_in("blue").await.len(),
        1,
        "both RDs are one rule"
    );
    drop(first);
    agent.requests().await;

    agent.rehydrate("blue", 5, true).await;

    let mut restarted = Reconciler::new(None);
    restarted.set_state_dir(&state);
    poll_vpn(
        &mut restarted,
        &agent,
        &[first_rd.clone(), second_rd.clone()],
    )
    .await;
    let hex = vpn_rule_of(&second_rd)
        .nlri_hex
        .expect("a VPN rule frames its NLRI");
    assert!(
        restarted.installed[&hex].own,
        "the identity the agent answered as a duplicate is still the adapter's own"
    );

    poll_vpn(&mut restarted, &agent, &[]).await;
    // the stale set is a map iteration, so the two identities are withdrawn in
    // no set order: compare what each del named, sorted
    let mut withdrawn: Vec<(u32, Option<String>)> = agent
        .requests()
        .await
        .into_iter()
        .filter_map(|request| match request {
            Request::DelRule { rule_id, rd, .. } => Some((rule_id, rd)),
            _ => None,
        })
        .collect();
    withdrawn.sort();
    assert_eq!(
        withdrawn,
        vec![
            (5, Some("as2:65000:1".to_owned())),
            (5, Some("as2:65000:2".to_owned())),
        ],
        "both identities are withdrawn, one RD at a time"
    );
    assert!(agent.published_in("blue").await.is_empty());
}

// given: the agent restarted over a pin set that predates the RD table, so the
//        rule came back without the coverage its identity names
// when: BGP withdraws the route before the adapter's next poll re-states it
// then: the withdrawal falls back to the id-scoped del instead of failing on
//       the missing RD forever, and the rule leaves the dump
#[tokio::test]
async fn a_withdrawal_after_an_agent_restart_does_not_stop_at_a_missing_rd() {
    let agent = vpn_agent(0);
    let route = vpn_route(1, "192.168.100.0");
    let mut reconciler = Reconciler::new(None);
    poll_vpn(&mut reconciler, &agent, std::slice::from_ref(&route)).await;
    agent.requests().await;

    agent.rehydrate("blue", 1, false).await;

    poll_vpn(&mut reconciler, &agent, &[]).await;
    assert_eq!(
        agent.requests().await,
        vec![
            del_vpn_rule(1, "blue", "as2:65000:1"),
            Request::DelRule {
                rule_id: 1,
                vrf: Some("blue".to_owned()),
                rd: None,
                force: false,
                commit: true,
            },
        ],
        "the RD-scoped del is refused and the withdrawal falls back to the id"
    );
    assert!(
        agent.published_in("blue").await.is_empty(),
        "the rule must not keep policing under a coverage the agent does not hold"
    );
}

/// An operator's published SAFI-134 rule the adapter holds no ownership proof
/// for, plus the identical BGP route the peer advertises: the first poll
/// adopts the operator's rule as the identity's binding from the dump.
async fn adopt_the_operators_rule(agent: &FakeAgent, reconciler: &mut Reconciler) -> api::Path {
    let operators = vpn_rule_of(&vpn_route(1, "192.0.2.0"));
    agent.install_as_other_client("blue", &operators).await;
    let peer = vpn_route(1, "192.0.2.0");
    poll_vpn(reconciler, agent, std::slice::from_ref(&peer)).await;
    assert!(
        agent.requests().await.is_empty(),
        "the adopt poll finds the rule unchanged"
    );
    peer
}

// given: the agent publishes a rule an operator installed, and the peer
//        advertises the identical route
// when: the poll binds the identity to the operator's rule from the dump, and
//       BGP later withdraws the route
// then: the adopted binding is never withdrawn: the operator's rule is not
//       this adapter's to delete
#[tokio::test]
async fn an_adopted_identity_is_never_withdrawn_when_bgp_withdraws_the_duplicate() {
    let agent = vpn_agent(0);
    let mut reconciler = Reconciler::new(None);
    let peer = adopt_the_operators_rule(&agent, &mut reconciler).await;
    agent.requests().await;

    let mut withdrawn = peer;
    withdrawn.is_withdraw = true;
    poll_vpn(&mut reconciler, &agent, &[withdrawn]).await;

    assert!(
        agent.requests().await.is_empty(),
        "a BGP withdrawal must not delete the rule this adapter only adopted: {:?}",
        agent.requests().await
    );
}

// given: the agent publishes a rule an operator installed, and the peer
//        advertises the identical route, which it later withdraws (F080-09)
// when: the polls run
// then: the operator's rule survives the withdrawal of its duplicate and no
//       later poll touches it
#[tokio::test]
async fn the_operators_rule_survives_a_bgp_withdrawal_of_the_peers_duplicate() {
    let agent = vpn_agent(0);
    let mut reconciler = Reconciler::new(None);
    let peer = adopt_the_operators_rule(&agent, &mut reconciler).await;

    let mut withdrawn = peer.clone();
    withdrawn.is_withdraw = true;
    poll_vpn(&mut reconciler, &agent, &[withdrawn]).await;
    agent.requests().await;

    poll_vpn(&mut reconciler, &agent, &[]).await;
    assert!(
        agent.requests().await.is_empty(),
        "later polls leave the surviving rule alone: {:?}",
        agent.requests().await
    );
    assert_eq!(
        agent.published_in("blue").await,
        vec![vpn_rule_of(&peer)],
        "the operator's rule outlives the BGP withdrawal of its duplicate"
    );
}

// given: the agent publishes a rule an operator installed, and the snapshot
//        states the same NLRI with different actions
// when: the adapter replaces its own rule next to it, and later polls clean
//       up interrupted replacements
// then: the unproven rule is never deleted, neither by the replacement nor by
//       the duplicate cleanup
#[tokio::test]
async fn a_replacement_leaves_a_rule_it_cannot_prove_it_installed() {
    let agent = FakeAgent::start(0);
    let client = agent.client();
    let mut reconciler = Reconciler::new(None);
    let operators = rule_of(&route(1_000.0));
    agent.install_as_other_client(DEFAULT_VRF, &operators).await;

    reconciler
        .apply(&client, &[route(2_000.0)], Family::Ipv4)
        .await;
    let requests = agent.requests().await;
    assert!(
        !requests.iter().any(|request| matches!(
            request,
            Request::DelRule { rule_id, .. } if *rule_id == 1
        )),
        "the replacement must not delete the rule this adapter did not install: {requests:?}"
    );
    assert_eq!(
        agent.published().await.len(),
        2,
        "the replacement is installed next to the operator's rule"
    );

    agent.requests().await;
    reconciler
        .apply(&client, &[route(2_000.0)], Family::Ipv4)
        .await;
    let requests = agent.requests().await;
    assert!(
        !requests.iter().any(|request| matches!(
            request,
            Request::DelRule { rule_id, .. } if *rule_id == 1
        )),
        "the interrupted-replacement cleanup must leave the unproven rule published: {requests:?}"
    );
    assert_eq!(agent.published().await.len(), 2);
}
