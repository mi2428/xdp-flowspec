//! Poll-driven reconciliation between gobgpd's FlowSpec snapshot and the
//! agent's rule set. Rules are keyed by their canonical NLRI hex: the NLRI
//! alone decides what a rule matches, so a repeat poll leaves an unchanged
//! rule alone, different actions replace it, and a rule that disappeared from
//! the snapshot is withdrawn.
//!
//! The reconciler compares against the AGENT's published state (via dump),
//! not against its own send history: an agent restart or an operator flush
//! therefore re-installs the snapshot instead of silently enforcing nothing.
//!
//! A rule is identified by `(instance, rule_id)` and the reconciler records
//! that pair for every NLRI it satisfies. A SAFI-133 rule is reconciled in the
//! `default` instance; a SAFI-134 rule's route distinguisher decides its
//! instance, so the adapter asks the agent (`Dump { rd }`) which instance the
//! RD maps to and keeps the answer in the record. Every admin verb then names
//! that instance: a withdrawal deletes the rule where it was installed, the
//! comparison reads that instance's dump, and a remap withdraws from the old
//! instance before the new install. Without that record the adapter would
//! compare and delete rule ids in an instance its VPN rules were never written
//! to, which is how a VPN withdrawal used to remove an unrelated `default`
//! rule and how an action change used to keep enforcing the old one.
//!
//! One poll is one publication for a SAFI-133 snapshot: every change the cycle
//! makes is staged (`commit: false`) and lands with a single commit scoped to
//! the instance at the end, instead of the per-rule commit that made
//! reconciling a full table pay one flip per rule. Staging keeps the order a
//! concurrent commit stays safe under: a replacement stages the new rule
//! BEFORE it stages the old rule's removal, so a commit landing in between
//! still publishes a set that enforces an advertised rule.
//!
//! A full table is the one case that needs the opposite order: the staging set
//! cannot hold both rules, so the old rule's removal is staged first, which
//! frees the slot its replacement needs. Both land in the same commit, so that
//! gap stays inside one cycle instead of outliving the adapter.
//!
//! A SAFI-134 install carries its own commit on the add, because a rule that
//! lands in a mapped instance cannot be published by a commit scoped to
//! `default`. The replacement order is the same: the new rule goes in first,
//! then the old id is withdrawn from the same instance, so the advertised
//! policy is never absent from the data plane.
//!
//! A cycle that never committed (a failed commit, or an adapter crash between
//! staging and committing) leaves its rules staged in the agent, where a dump
//! cannot show them: re-staging one is rejected as a duplicate. The adapter
//! answers that rejection by publishing that instance's staging set before it
//! reconciles again, which is what makes the rules visible and adopts them.
//! The recovery names the instance it publishes, so it cannot publish another
//! client's half-finished staging in `default` on the way.
//!
//! A commit that fails leaves the cycle's changes staged in the agent (the
//! agent either publishes the set or leaves it untouched). Re-staging a rule
//! that is still staged would be rejected as a duplicate, so the next poll
//! retries that commit before it reconciles anything else.
//!
//! # The startup sweep
//!
//! `installed` is per-process memory, so a restart used to forget what the
//! previous process installed: a route withdrawn while the adapter was down
//! stayed enforced, because the stale set was computed from the new process's
//! empty map. The first SAFI-134 poll therefore dumps every instance and
//! withdraws the VPN rules the current snapshot does not advertise.
//!
//! Attribution is deliberately narrow: a dumped rule is swept only when it
//! names SAFI 134 and this adapter's family, because only a VPN rule carries
//! the marker an operator's SAFI-133 `flowspecctl add` never sets, so a rule
//! installed from the control plane is never touched. A VPN rule is withdrawn
//! when every route distinguisher it covers is absent from the snapshot, which
//! is exactly the "advertised while I was down, withdrawn before I came back"
//! case. Two adapters serving the same agent, family and SAFI would each
//! attribute the other's VPN rules to themselves; one adapter per
//! (agent, family)<->(SAFI-134 table) is the documented deployment shape.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use flowspec_common::proto::{rd_text, ActionJson, SAFI_FLOW_SPEC_VPN};
use flowspec_common::vrf::DEFAULT_VRF;
use flowspec_common::wire::{Family, Rd};

use crate::agent_client::{AddOutcome, AgentClient, RdState};
use crate::api;
use crate::convert::{self, ConvertedRule, Safi};

/// An old rule id a VPN replacement left enforcing because its withdrawal
/// could not be confirmed, with the instance and RD its del is scoped to.
#[derive(Clone)]
struct StaleRemoval {
    vrf: String,
    rule_id: u32,
    rd: Option<String>,
}

/// One NLRI the adapter has satisfied, in the instance that enforces it.
struct Installed {
    /// The instance the rule was installed in, as the agent resolved it: the
    /// `default` instance for a SAFI-133 rule, the RD's mapped instance for a
    /// SAFI-134 one.
    vrf: String,
    rule_id: u32,
    /// The route distinguisher the instance was resolved through, in the
    /// protocol's canonical text; None for a SAFI-133 rule. A withdrawal names
    /// it so a rule shared by several RDs loses only the withdrawn one.
    rd: Option<String>,
}

/// One NLRI as the agent publishes it. `rule_id` is the newest id (the rule
/// the last commit added); `duplicates` are older ids for the same NLRI, left
/// behind when an interrupted replacement committed the new rule but died
/// before withdrawing the old one.
struct AgentState {
    rule_id: u32,
    duplicates: Vec<u32>,
    family: Option<String>,
    actions: Vec<ActionJson>,
}

impl AgentState {
    fn publishes(&self, rule_id: u32) -> bool {
        self.rule_id == rule_id || self.duplicates.contains(&rule_id)
    }

    fn all_ids(&self) -> Vec<u32> {
        let mut ids = Vec::with_capacity(1 + self.duplicates.len());
        ids.push(self.rule_id);
        ids.extend_from_slice(&self.duplicates);
        ids
    }
}

/// What one instance publishes: the rules keyed by NLRI, and the policy each
/// rule id holds. The second map is what lets a recorded identity be
/// reconciled even when the dump frames its rule with another RD.
struct View {
    vrf: String,
    states: HashMap<String, AgentState>,
    by_id: HashMap<u32, (Option<String>, Vec<ActionJson>)>,
}

/// The state a per-RD dump left the reconciler with.
#[derive(Clone)]
enum Mapped {
    /// The RD maps to this instance.
    View(Arc<View>),
    /// The RD maps to no instance: nothing may be enforced through it.
    Unmapped,
    /// The dump failed; the adapter cannot tell, so it neither installs nor
    /// withdraws on the strength of it.
    Unknown,
}

pub struct Reconciler {
    installed: HashMap<String, Installed>,
    /// NLRI identities the adapter could not satisfy, with the reason; logged
    /// on transition so a capacity overrun stays visible without log spam.
    unsatisfied: HashMap<String, String>,
    /// Old rule ids a VPN replacement could not withdraw (their del was
    /// refused, or a dump still listed them), keyed by the NLRI hex whose
    /// replacement they belong to. Each later poll retries the removal; while
    /// one is pending the replacement is not reported as landed, because both
    /// policies enforce.
    stale_removals: HashMap<String, Vec<StaleRemoval>>,
    /// Withdrawals the startup sweep could not land, retried by the sweep's
    /// re-run at the top of every poll until one round has none; non-empty
    /// keeps `swept` unset.
    pending_stale: Vec<StaleRemoval>,
    /// Where redirect actions are applied; None refuses redirect rules.
    redirect_ifindex: Option<u32>,
    /// Instances whose staged set a cycle left unpublished (a failed commit or
    /// a crash between staging and committing). The next poll publishes each
    /// before it stages anything new, because an add of an already-staged rule
    /// is rejected as a duplicate.
    pending_commits: BTreeSet<String>,
    /// Instances that hold a rule this adapter staged in a cycle that never
    /// committed: the dump cannot show it, so publishing is the only way to
    /// adopt it.
    orphaned_stages: BTreeSet<String>,
    /// Whether the one-shot startup sweep has run.
    swept: bool,
}

impl Reconciler {
    pub fn new(redirect_ifindex: Option<u32>) -> Self {
        Self {
            installed: HashMap::new(),
            unsatisfied: HashMap::new(),
            stale_removals: HashMap::new(),
            pending_stale: Vec::new(),
            redirect_ifindex,
            pending_commits: BTreeSet::new(),
            orphaned_stages: BTreeSet::new(),
            swept: false,
        }
    }

    /// Fill the ifindex of every redirect action, or refuse the rule when no
    /// egress interface is configured (the agent rejects a redirect without
    /// one, so skipping here keeps the refusal visible in the adapter log).
    fn resolve_redirects(&self, converted: &mut ConvertedRule) -> bool {
        let has_redirect = converted
            .rule
            .actions
            .iter()
            .any(|action| action.kind == "redirect");
        if !has_redirect {
            return true;
        }
        match self.redirect_ifindex {
            Some(ifindex) => {
                for action in &mut converted.rule.actions {
                    if action.kind == "redirect" {
                        action.ifindex = Some(ifindex);
                    }
                }
                true
            }
            None => {
                tracing::warn!(
                    nlri_hex = %converted.nlri_hex,
                    "skipping a redirect rule: --redirect-ifindex is not configured"
                );
                false
            }
        }
    }

    /// The `default` instance's published rules, keyed by NLRI hex. A dump
    /// failure reads as "nothing known", which makes the next poll re-install
    /// the whole snapshot (the self-healing direction for an agent restart).
    async fn default_view(agent: &AgentClient) -> Mapped {
        match agent.dump().await {
            Ok(rules) => Mapped::View(Arc::new(View::new(DEFAULT_VRF.to_owned(), rules))),
            Err(err) => {
                tracing::warn!(
                    %err,
                    "reading the agent's rule set failed; re-installing the snapshot"
                );
                Mapped::Unknown
            }
        }
    }

    /// The instance an RD maps to and what it publishes.
    async fn rd_view(agent: &AgentClient, rd: &str) -> Mapped {
        match agent.dump_rd(rd).await {
            Ok(RdState::Mapped { vrf, rules }) => Mapped::View(Arc::new(View::new(vrf, rules))),
            Ok(RdState::Unmapped) => Mapped::Unmapped,
            Err(err) => {
                tracing::warn!(
                    %err,
                    rd,
                    "reading the agent's rule set for this RD failed; leaving its rules alone this poll"
                );
                Mapped::Unknown
            }
        }
    }

    pub async fn apply(&mut self, agent: &AgentClient, paths: &[api::Path], family: Family) {
        self.apply_safi(agent, paths, family, Safi::FlowSpec).await;
    }

    /// Reconcile a snapshot of `safi`. A SAFI-134 snapshot's paths are
    /// RD-framed, so each one is forwarded with `safi: 134` and the agent
    /// resolves the RD to the instance that enforces it.
    pub async fn apply_safi(
        &mut self,
        agent: &AgentClient,
        paths: &[api::Path],
        family: Family,
        safi: Safi,
    ) {
        if !self.publish_before_reconcile(agent).await {
            return;
        }
        if safi == Safi::FlowSpecVpn {
            // a replacement whose old id outlived its withdrawal retries
            // before this poll reconciles, so the retry is never queued
            // behind a fresh state read
            self.retry_stale_removals(agent).await;
            if !self.swept {
                self.startup_sweep(agent, paths, family).await;
            }
        }
        // one view per instance this poll addresses: `default` for SAFI-133,
        // the RD's mapped instance for a VPN rule
        let mut views: HashMap<String, Mapped> = HashMap::new();
        // whether this cycle staged a change that is not published yet
        let mut staged = false;
        if safi == Safi::FlowSpec {
            let view = Self::default_view(agent).await;
            self.withdraw_duplicates(agent, &view, None, safi, &mut staged)
                .await;
            views.insert(DEFAULT_VRF.to_owned(), view);
        }
        let mut seen = HashSet::new();
        // identities this poll reported (or tried to report) as unenforced
        let mut reported = HashSet::new();
        for path in paths {
            let mut converted = match convert_path(path, family, safi) {
                Ok(converted) => converted,
                // a withdrawal removes a rule; an NLRI that does not even
                // convert has nothing installed to withdraw and nothing to
                // report as unenforced
                Err(err) if path.is_withdraw => {
                    tracing::debug!(%err, "a withdraw path does not convert; nothing to withdraw");
                    continue;
                }
                Err(err) => {
                    let identity = nlri_identity(path);
                    self.mark_unsatisfied(&identity, &format!("{err}"));
                    reported.insert(identity);
                    continue;
                }
            };
            if !self.resolve_redirects(&mut converted) {
                self.mark_unsatisfied(
                    &converted.nlri_hex,
                    "redirect without a configured egress interface",
                );
                reported.insert(converted.nlri_hex.clone());
                continue;
            }
            let hex = converted.nlri_hex.clone();
            let rd = match safi {
                Safi::FlowSpec => None,
                Safi::FlowSpecVpn => converted.rd.map(|rd| rd_text(&rd)),
            };
            if path.is_withdraw {
                if let Err(err) = self.withdraw_identity(agent, &hex, &mut staged).await {
                    tracing::warn!(nlri_hex = %hex, %err, "withdrawing a flowspec rule failed");
                }
                continue;
            }
            // gobgpd can hold several paths for one NLRI (multi-path): they
            // would collapse to one rule, so only the first is installed and
            // diverging actions are reported instead of flip-flopping.
            if !seen.insert(hex.clone()) {
                tracing::warn!(
                    nlri_hex = %hex,
                    "ignoring a second path for an already-handled FlowSpec NLRI"
                );
                continue;
            }
            let view = match self.view_of(agent, &mut views, rd.as_deref()).await {
                Mapped::View(view) => view,
                Mapped::Unmapped => {
                    let withdrawn = self.withdraw_rd(agent, rd.as_deref(), &mut staged).await;
                    self.mark_unsatisfied(
                        &hex,
                        &format!(
                            "route distinguisher {} maps to no VRF; {}",
                            rd.as_deref().unwrap_or("-"),
                            withdrawn
                        ),
                    );
                    reported.insert(hex.clone());
                    continue;
                }
                Mapped::Unknown => {
                    // The dump failed: the adapter cannot tell what that
                    // instance holds, so it must not install over it or delete
                    // anything on the strength of a failed read.
                    self.mark_unsatisfied(
                        &hex,
                        "the agent's rule set for this rule's instance could not be read; leaving it alone this poll",
                    );
                    reported.insert(hex.clone());
                    continue;
                }
            };
            if let Some(recorded) = self.installed.get(&hex) {
                if Some(recorded.vrf.as_str()) != Some(view.vrf.as_str()) {
                    // the RD was remapped: the old instance still enforces the
                    // rule, and no later step would ever learn that
                    tracing::warn!(
                        nlri_hex = %hex,
                        old_vrf = %recorded.vrf,
                        new_vrf = %view.vrf,
                        rd = rd.as_deref().unwrap_or("-"),
                        "the rule moved instances; withdrawing it from the instance that enforced it before re-installing"
                    );
                    if let Err(err) = self.withdraw_identity(agent, &hex, &mut staged).await {
                        tracing::warn!(nlri_hex = %hex, %err, "withdrawing the rule from its old instance failed");
                        self.mark_unsatisfied(&hex, &err);
                        reported.insert(hex);
                        continue;
                    }
                }
            }
            let state = self.state_for(&hex, &view);
            let mapped = Mapped::View(Arc::clone(&view));
            let Some(state) = state else {
                // the agent holds nothing for this NLRI (fresh install, agent
                // restart, operator flush): install from the snapshot
                self.install(agent, converted, &mapped, rd.as_deref(), &mut staged)
                    .await;
                continue;
            };
            if state.family == converted.rule.family && state.actions == converted.rule.actions {
                self.record(&hex, &view.vrf, state.rule_id, rd.as_deref());
                // an old id whose withdrawal is still pending means the
                // replacement has not landed, whatever the newest rule's
                // policy says
                if !self.stale_removals.contains_key(&hex) {
                    self.mark_satisfied(&hex);
                }
                continue;
            }
            let old_ids = state.all_ids();
            self.replace(
                agent,
                converted,
                &mapped,
                rd.as_deref(),
                &old_ids,
                &mut staged,
            )
            .await;
        }
        let stale: Vec<String> = self
            .installed
            .keys()
            .filter(|key| !seen.contains(*key))
            .cloned()
            .collect();
        for key in stale {
            if let Err(err) = self.withdraw_identity(agent, &key, &mut staged).await {
                tracing::warn!(nlri_hex = %key, %err, "withdrawing a flowspec rule failed");
            }
        }
        // drop reasons for rules that left the snapshot, so a poison rule
        // that an operator fixed or withdrew stops being reported
        self.unsatisfied
            .retain(|key, _| seen.contains(key) || reported.contains(key));
        if staged {
            self.publish(agent, &mut staged).await;
        }
    }

    /// The view for one identity's instance, fetched at most once per poll.
    async fn view_of(
        &mut self,
        agent: &AgentClient,
        views: &mut HashMap<String, Mapped>,
        rd: Option<&str>,
    ) -> Mapped {
        let key = rd.unwrap_or(DEFAULT_VRF);
        if let Entry::Vacant(vacant) = views.entry(key.to_owned()) {
            let mapped = match rd {
                Some(rd) => Self::rd_view(agent, rd).await,
                None => Self::default_view(agent).await,
            };
            vacant.insert(mapped);
        }
        views.get(key).cloned().expect("the view was just inserted")
    }

    /// The policy the instance currently enforces for this identity: the
    /// dump's own row for the NLRI, or — when the dump frames the rule with
    /// another RD — the rule the identity is recorded against, so a changed
    /// action set is still a replacement.
    fn state_for(&self, hex: &str, view: &View) -> Option<AgentState> {
        if let Some(state) = view.states.get(hex) {
            return Some(AgentState {
                rule_id: state.rule_id,
                duplicates: state.duplicates.clone(),
                family: state.family.clone(),
                actions: state.actions.clone(),
            });
        }
        let recorded = self.installed.get(hex)?;
        let (family, actions) = view.by_id.get(&recorded.rule_id)?;
        Some(AgentState {
            rule_id: recorded.rule_id,
            duplicates: Vec::new(),
            family: family.clone(),
            actions: actions.clone(),
        })
    }

    fn record(&mut self, nlri_hex: &str, vrf: &str, rule_id: u32, rd: Option<&str>) {
        self.installed.insert(
            nlri_hex.to_owned(),
            Installed {
                vrf: vrf.to_owned(),
                rule_id,
                rd: rd.map(str::to_owned),
            },
        );
    }

    /// Publish what an earlier cycle left staged, instance by instance.
    /// Returns false when an instance still refuses, and this poll then stages
    /// nothing — every add would be rejected as a duplicate of a rule that is
    /// already staged.
    async fn publish_before_reconcile(&mut self, agent: &AgentClient) -> bool {
        if self.pending_commits.is_empty() && self.orphaned_stages.is_empty() {
            return true;
        }
        let mut instances: BTreeSet<String> = self.pending_commits.clone();
        instances.extend(self.orphaned_stages.iter().cloned());
        let mut failed = BTreeSet::new();
        for vrf in instances {
            match agent.commit_in(&vrf).await {
                Ok(()) => tracing::info!(
                    vrf,
                    "published the staged rules an earlier cycle left behind"
                ),
                Err(err) => {
                    tracing::error!(
                        vrf,
                        %err,
                        "the agent still refuses to publish the staged rules of this instance; skipping this poll"
                    );
                    failed.insert(vrf);
                }
            }
        }
        self.pending_commits = failed.clone();
        self.orphaned_stages.retain(|vrf| failed.contains(vrf));
        failed.is_empty()
    }

    /// Publish the cycle's staged changes in `default`. A failure keeps them
    /// staged and arms the next poll's retry: an abandoned staged add would be
    /// rejected as a duplicate on every later install.
    async fn publish(&mut self, agent: &AgentClient, staged: &mut bool) {
        match agent.commit_in(DEFAULT_VRF).await {
            Ok(()) => {
                *staged = false;
                // a successful commit publishes the whole staging set, so the
                // retry armed by an earlier failure is spent too
                self.pending_commits.remove(DEFAULT_VRF);
                self.orphaned_stages.remove(DEFAULT_VRF);
            }
            Err(err) => {
                self.pending_commits.insert(DEFAULT_VRF.to_owned());
                tracing::error!(
                    %err,
                    "publishing the staged rules failed; the next poll retries the commit"
                );
            }
        }
    }

    async fn publish_if_staged(&mut self, agent: &AgentClient, staged: &mut bool) {
        if *staged {
            self.publish(agent, staged).await;
        }
    }

    /// An interrupted replacement leaves one NLRI published under two ids
    /// (the new rule committed, the old withdrawal not yet). Keep the newest
    /// rule and stage the rest for removal, so the capacity-limited shared
    /// table does not fill with orphans.
    async fn withdraw_duplicates(
        &mut self,
        agent: &AgentClient,
        view: &Mapped,
        rd: Option<&str>,
        safi: Safi,
        staged: &mut bool,
    ) {
        let Mapped::View(view) = view else {
            return;
        };
        for (hex, state) in &view.states {
            if state.duplicates.is_empty() {
                continue;
            }
            for rule_id in &state.duplicates {
                let commit = safi == Safi::FlowSpecVpn;
                match agent.del_rule_in(&view.vrf, *rule_id, rd, commit).await {
                    Ok(()) => {
                        if !commit {
                            *staged = true;
                        }
                        tracing::info!(
                            nlri_hex = %hex,
                            vrf = %view.vrf,
                            rule_id,
                            "withdrew a duplicate flowspec rule left by an interrupted replacement"
                        );
                    }
                    Err(err) => tracing::warn!(
                        nlri_hex = %hex,
                        vrf = %view.vrf,
                        rule_id,
                        %err,
                        "withdrawing a duplicate flowspec rule failed; the next poll retries"
                    ),
                }
            }
            if let Some(entry) = self.installed.get_mut(hex) {
                entry.rule_id = state.rule_id;
                entry.vrf = view.vrf.clone();
            }
        }
    }

    /// Retry the old-id withdrawals a VPN replacement could not confirm: each
    /// is re-sent with its own commit, and one all-instances dump decides
    /// whether the id is really gone. A hex whose removals are all confirmed
    /// has its replacement reported as landed at last.
    async fn retry_stale_removals(&mut self, agent: &AgentClient) {
        if self.stale_removals.is_empty() {
            return;
        }
        let hexes: Vec<String> = self.stale_removals.keys().cloned().collect();
        for hex in hexes {
            let removals = self
                .stale_removals
                .get(&hex)
                .cloned()
                .expect("the key was just read");
            let mut pending: Vec<StaleRemoval> = Vec::new();
            for removal in &removals {
                match agent
                    .del_rule_in(&removal.vrf, removal.rule_id, removal.rd.as_deref(), true)
                    .await
                {
                    Ok(()) => {}
                    Err(err) => {
                        tracing::warn!(
                            nlri_hex = %hex,
                            vrf = %removal.vrf,
                            rule_id = removal.rule_id,
                            %err,
                            "the retried vpn withdrawal failed; the next poll retries again"
                        );
                        pending.push(removal.clone());
                    }
                }
            }
            if !pending.is_empty() {
                self.stale_removals.insert(hex, pending);
                continue;
            }
            // every del was accepted, but acceptance is not proof: the ids
            // have to be gone from a dump before the success is claimed
            match agent.dump_all().await {
                Ok(rows) => {
                    let still_there: Vec<StaleRemoval> = removals
                        .iter()
                        .filter(|removal| {
                            rows.iter()
                                .any(|row| row.rule_id == removal.rule_id && row.vrf == removal.vrf)
                        })
                        .cloned()
                        .collect();
                    if still_there.is_empty() {
                        self.stale_removals.remove(&hex);
                        tracing::info!(
                            nlri_hex = %hex,
                            "the replaced vpn flowspec rule's old ids are withdrawn; the replacement is landed"
                        );
                        self.mark_satisfied(&hex);
                    } else {
                        self.stale_removals.insert(hex, still_there);
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        nlri_hex = %hex,
                        %err,
                        "the retried vpn withdrawal could not be verified; the next poll retries"
                    );
                    self.stale_removals.insert(hex, removals);
                }
            }
        }
    }

    /// The first SAFI-134 poll of a process: withdraw the VPN rules the
    /// snapshot no longer advertises. See the module docs for the attribution
    /// rule.
    ///
    /// A withdrawal the store refuses is recorded in `pending_stale`, and the
    /// sweep re-runs at the top of every later poll while that set is
    /// non-empty, so each refused withdrawal is retried against a fresh dump
    /// and snapshot. `swept` is set only by a round that had no failures: a
    /// sweep that could not finish stays active instead of leaving the stale
    /// rule enforced (F080-34).
    async fn startup_sweep(&mut self, agent: &AgentClient, paths: &[api::Path], family: Family) {
        let Some(advertised) = advertised_rds(paths) else {
            tracing::warn!(
                "a SAFI-134 path carries no readable route distinguisher; skipping the startup sweep this poll"
            );
            return;
        };
        let rows = match agent.dump_all().await {
            Ok(rows) => rows,
            Err(err) => {
                tracing::warn!(
                    %err,
                    "the all-instances dump failed; the startup sweep retries on the next poll"
                );
                return;
            }
        };
        let family_name = convert::family_name(family);
        let mut swept = 0usize;
        let mut pending_stale = Vec::new();
        for row in rows {
            if row.rule.safi != Some(SAFI_FLOW_SPEC_VPN)
                || row.rule.family.as_deref() != Some(family_name)
            {
                continue;
            }
            for rd in &row.rds {
                if advertised.contains(rd) {
                    continue;
                }
                match agent
                    .del_rule_in(&row.vrf, row.rule_id, Some(rd), true)
                    .await
                {
                    Ok(()) => {
                        swept += 1;
                        tracing::info!(
                            vrf = %row.vrf,
                            rule_id = row.rule_id,
                            rd,
                            "withdrew a VPN rule the snapshot no longer advertises (startup sweep)"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            vrf = %row.vrf,
                            rule_id = row.rule_id,
                            rd,
                            %err,
                            "the startup sweep could not withdraw a stale VPN rule; the next poll retries"
                        );
                        pending_stale.push(StaleRemoval {
                            vrf: row.vrf.clone(),
                            rule_id: row.rule_id,
                            rd: Some(rd.clone()),
                        });
                    }
                }
            }
        }
        self.pending_stale = pending_stale;
        self.swept = self.pending_stale.is_empty();
        tracing::info!(
            withdrawn = swept,
            pending = self.pending_stale.len(),
            "startup sweep finished: every SAFI-134 rule the snapshot does not advertise is gone"
        );
    }

    fn mark_unsatisfied(&mut self, identity: &str, reason: &str) {
        let fresh = self
            .unsatisfied
            .get(identity)
            .map(|old| old != reason)
            .unwrap_or(true);
        if fresh {
            tracing::error!(nlri = %identity, reason, "a FlowSpec rule is NOT enforced");
        }
        self.unsatisfied
            .insert(identity.to_owned(), reason.to_owned());
    }

    /// The NLRI identities this adapter advertises but has not installed, with
    /// the reason it recorded, in identity order. The daemon publishes this as
    /// the state file flowspec-metrics serves: the log line on a transition is
    /// the only other trace of an unenforced FlowSpec.
    pub fn unsatisfied_summary(&self) -> Vec<(String, String)> {
        let mut entries: Vec<(String, String)> = self
            .unsatisfied
            .iter()
            .map(|(nlri, reason)| (nlri.clone(), reason.clone()))
            .collect();
        entries.sort();
        entries
    }

    fn mark_satisfied(&mut self, nlri_hex: &str) {
        if self.unsatisfied.remove(nlri_hex).is_some() {
            tracing::info!(nlri = %nlri_hex, "a previously unenforced FlowSpec rule is enforced again");
        }
    }

    /// A duplicate rejection means the agent still holds the rule from a cycle
    /// this adapter never committed (its own crash). Publishing that instance's
    /// staging set is the only way to see it: the next poll then adopts the
    /// rule from the dump.
    fn mark_orphaned_stage(&mut self, nlri_hex: &str, vrf: &str) {
        tracing::warn!(
            nlri_hex = %nlri_hex,
            vrf,
            "the agent already holds this rule as staged; publishing the staging set a crashed cycle left behind"
        );
        self.orphaned_stages.insert(vrf.to_owned());
        self.mark_unsatisfied(nlri_hex, "staged by a cycle that never committed");
    }

    /// A duplicate rejection means one of two things, and the dump decides
    /// which: a policy the agent publishes (a second RD mapped to one VRF, or
    /// one this adapter already installed) binds to that rule, while a rule
    /// only a crashed cycle ever staged needs the staging set published.
    fn mark_duplicate(&mut self, nlri_hex: &str, holding: u32, view: &Mapped, rd: Option<&str>) {
        let (published, vrf) = match view {
            Mapped::View(view) => (
                view.by_id.contains_key(&holding) || {
                    view.states.values().any(|state| state.publishes(holding))
                },
                view.vrf.clone(),
            ),
            Mapped::Unmapped | Mapped::Unknown => (false, DEFAULT_VRF.to_owned()),
        };
        if published {
            tracing::info!(
                nlri_hex,
                vrf = %vrf,
                rule_id = holding,
                "the agent already publishes this policy; binding the identity to that rule"
            );
            self.record(nlri_hex, &vrf, holding, rd);
            self.mark_satisfied(nlri_hex);
        } else if rd.is_some() {
            // a committed add never leaves staged state, so a VPN duplicate the
            // dump cannot see belongs to another client's staging set
            self.mark_unsatisfied(
                nlri_hex,
                &format!("rule {holding} is staged in {vrf} by another client"),
            );
        } else {
            self.mark_orphaned_stage(nlri_hex, &vrf);
        }
    }

    /// Install one rule into the instance its view names.
    async fn install(
        &mut self,
        agent: &AgentClient,
        converted: ConvertedRule,
        view: &Mapped,
        rd: Option<&str>,
        staged: &mut bool,
    ) {
        if converted.rule.safi == Some(SAFI_FLOW_SPEC_VPN) {
            self.install_vpn(agent, converted, view, rd).await;
            return;
        }
        match agent.stage_add_rule(converted.rule.clone()).await {
            Ok(AddOutcome::Installed { rule_id, vrf }) => {
                let vrf = vrf.unwrap_or_else(|| DEFAULT_VRF.to_owned());
                tracing::info!(
                    nlri_hex = %converted.nlri_hex,
                    vrf = %vrf,
                    rule_id,
                    actions = ?converted.actions,
                    "flowspec rule installed"
                );
                self.record(&converted.nlri_hex, &vrf, rule_id, rd);
                self.mark_satisfied(&converted.nlri_hex);
                *staged = true;
            }
            Ok(AddOutcome::TableFull) => {
                // the per-rule commit published every rule that fit at the
                // moment the table filled; publishing here keeps that
                // recovery visible mid-cycle instead of holding the staged
                // rules until the cycle's end
                tracing::warn!(
                    nlri_hex = %converted.nlri_hex,
                    "the rule table is full; publishing the rules staged before it"
                );
                self.mark_unsatisfied(&converted.nlri_hex, "the rule table is full");
                self.publish_if_staged(agent, staged).await;
            }
            Ok(AddOutcome::Duplicate(holding)) => {
                self.mark_duplicate(&converted.nlri_hex, holding, view, rd)
            }
            Err(err) => {
                tracing::warn!(
                    nlri_hex = %converted.nlri_hex,
                    %err,
                    "installing a flowspec rule failed"
                );
                self.mark_unsatisfied(&converted.nlri_hex, &format!("{err}"));
            }
        }
    }

    /// Install a SAFI-134 rule in the instance its RD maps to. The add carries
    /// its commit because a rule in a mapped instance is one the adapter's
    /// `default`-scoped cycle commit cannot publish; the agent answers with the
    /// instance, which is the name every later withdrawal uses.
    async fn install_vpn(
        &mut self,
        agent: &AgentClient,
        converted: ConvertedRule,
        view: &Mapped,
        rd: Option<&str>,
    ) {
        match agent.committed_add_rule(converted.rule.clone()).await {
            Ok(AddOutcome::Installed { rule_id, vrf }) => {
                let vrf = match (vrf, view) {
                    (Some(vrf), _) => vrf,
                    (None, Mapped::View(view)) => view.vrf.clone(),
                    (None, _) => {
                        self.mark_unsatisfied(
                            &converted.nlri_hex,
                            "the agent installed the rule without naming its instance, so a withdrawal cannot be scoped",
                        );
                        return;
                    }
                };
                tracing::info!(
                    nlri_hex = %converted.nlri_hex,
                    vrf = %vrf,
                    rd = rd.unwrap_or("-"),
                    rule_id,
                    actions = ?converted.actions,
                    "vpn flowspec rule installed in its mapped VRF"
                );
                self.record(&converted.nlri_hex, &vrf, rule_id, rd);
                self.mark_satisfied(&converted.nlri_hex);
            }
            Ok(AddOutcome::Duplicate(holding)) => {
                self.mark_duplicate(&converted.nlri_hex, holding, view, rd)
            }
            Ok(AddOutcome::TableFull) => {
                self.mark_unsatisfied(
                    &converted.nlri_hex,
                    "the rule table of the mapped VRF is full",
                );
            }
            Err(err) => {
                tracing::warn!(
                    nlri_hex = %converted.nlri_hex,
                    %err,
                    "installing a vpn flowspec rule failed"
                );
                self.mark_unsatisfied(&converted.nlri_hex, &format!("{err}"));
            }
        }
    }

    /// Stage a replacement the agent accepted, and keep it installed.
    fn adopt(
        &mut self,
        converted: &ConvertedRule,
        vrf: &str,
        rule_id: u32,
        rd: Option<&str>,
        staged: &mut bool,
    ) {
        tracing::info!(
            nlri_hex = %converted.nlri_hex,
            vrf,
            rule_id,
            actions = ?converted.rule.actions,
            "flowspec rule replaced"
        );
        self.record(&converted.nlri_hex, vrf, rule_id, rd);
        self.mark_satisfied(&converted.nlri_hex);
        *staged = true;
    }

    /// Stage the removal of `old_ids` (all but `keep`).
    async fn withdraw_ids(
        &mut self,
        agent: &AgentClient,
        nlri_hex: &str,
        old_ids: &[u32],
        keep: Option<u32>,
        staged: &mut bool,
    ) {
        for old_id in old_ids.iter().filter(|old_id| Some(**old_id) != keep) {
            match agent.del_rule_in(DEFAULT_VRF, *old_id, None, false).await {
                Ok(()) => *staged = true,
                Err(err) => tracing::warn!(
                    nlri_hex = %nlri_hex,
                    vrf = DEFAULT_VRF,
                    rule_id = %old_id,
                    %err,
                    "withdrawing the replaced flowspec rule failed; the next poll retries"
                ),
            }
        }
    }

    /// Replace the rule(s) the agent publishes for one NLRI with the
    /// snapshot's rule. A SAFI-133 replacement stages both mutations and lands
    /// them in the cycle's single commit; the new rule is staged first so a
    /// commit landing in between still publishes a set that enforces an
    /// advertised rule. Only a full table needs the opposite order: the
    /// staging set cannot hold both rules, so the removal goes first and frees
    /// the slot the replacement needs.
    async fn replace(
        &mut self,
        agent: &AgentClient,
        converted: ConvertedRule,
        view: &Mapped,
        rd: Option<&str>,
        old_ids: &[u32],
        staged: &mut bool,
    ) {
        if converted.rule.safi == Some(SAFI_FLOW_SPEC_VPN) {
            self.replace_vpn(agent, converted, view, rd, old_ids).await;
            return;
        }
        let hex = converted.nlri_hex.clone();
        match agent.stage_add_rule(converted.rule.clone()).await {
            Ok(AddOutcome::Installed { rule_id, vrf }) => {
                let vrf = vrf.unwrap_or_else(|| DEFAULT_VRF.to_owned());
                self.adopt(&converted, &vrf, rule_id, rd, staged);
                self.withdraw_ids(agent, &hex, old_ids, Some(rule_id), staged)
                    .await;
            }
            Ok(AddOutcome::TableFull) => {
                tracing::warn!(
                    nlri_hex = %hex,
                    "the rule table is full; withdrawing the old rule before installing its replacement"
                );
                self.withdraw_ids(agent, &hex, old_ids, None, staged).await;
                self.installed.remove(&hex);
                match agent.stage_add_rule(converted.rule.clone()).await {
                    Ok(AddOutcome::Installed { rule_id, vrf }) => {
                        let vrf = vrf.unwrap_or_else(|| DEFAULT_VRF.to_owned());
                        self.adopt(&converted, &vrf, rule_id, rd, staged);
                    }
                    Ok(AddOutcome::TableFull) => {
                        // the slot the removal freed did not take the
                        // replacement (another client took it): publish the
                        // removals so they cannot outlive the adapter as a
                        // staged deletion of an advertised rule
                        tracing::warn!(
                            nlri_hex = %hex,
                            "the rule table is still full; leaving the replacement unenforced"
                        );
                        self.mark_unsatisfied(&hex, "the rule table is full");
                        self.publish_if_staged(agent, staged).await;
                    }
                    Ok(AddOutcome::Duplicate(holding)) => {
                        self.mark_duplicate(&hex, holding, view, rd)
                    }
                    Err(err) => self.mark_unsatisfied(&hex, &format!("{err}")),
                }
            }
            Ok(AddOutcome::Duplicate(holding)) => self.mark_duplicate(&hex, holding, view, rd),
            Err(err) => {
                tracing::warn!(
                    nlri_hex = %hex,
                    %err,
                    "replacing a flowspec rule failed"
                );
                self.mark_unsatisfied(&hex, &format!("{err}"));
            }
        }
    }

    /// Replace a SAFI-134 rule in its instance: the new rule commits first, so
    /// the advertised policy is never absent, and the old id is then withdrawn
    /// from the same instance with the identity's RD. Each step carries its own
    /// commit because the instance is not the one the cycle commit publishes.
    async fn replace_vpn(
        &mut self,
        agent: &AgentClient,
        converted: ConvertedRule,
        view: &Mapped,
        rd: Option<&str>,
        old_ids: &[u32],
    ) {
        let hex = converted.nlri_hex.clone();
        let old_vrf = match view {
            Mapped::View(view) => view.vrf.clone(),
            Mapped::Unmapped | Mapped::Unknown => match self.installed.get(&hex) {
                Some(recorded) => recorded.vrf.clone(),
                None => {
                    self.mark_unsatisfied(&hex, "the rule's instance could not be resolved");
                    return;
                }
            },
        };
        match agent.committed_add_rule(converted.rule.clone()).await {
            Ok(AddOutcome::Installed { rule_id, vrf }) => {
                let vrf = vrf.unwrap_or_else(|| old_vrf.clone());
                self.record(&hex, &vrf, rule_id, rd);
                // The new policy enforces from here; the replacement has only
                // landed when every old id is gone from the instance, so each
                // withdrawal is verified against a dump before the log line
                // claims it (F080-30). An old id that survives is retried on
                // later polls, with the identity reported as unenforced until
                // then.
                let stale: Vec<u32> = old_ids
                    .iter()
                    .filter(|old_id| **old_id != rule_id)
                    .copied()
                    .collect();
                let mut leftovers: Vec<u32> = Vec::new();
                for old_id in &stale {
                    match agent.del_rule_in(&old_vrf, *old_id, rd, true).await {
                        Ok(()) => {}
                        Err(err) => {
                            tracing::warn!(
                                nlri_hex = %hex,
                                vrf = %old_vrf,
                                rule_id = *old_id,
                                %err,
                                "withdrawing the replaced vpn flowspec rule failed; the next poll retries"
                            );
                            leftovers.push(*old_id);
                        }
                    }
                }
                match agent.dump_vrf(&old_vrf).await {
                    Ok(rows) => {
                        for old_id in &stale {
                            if rows.iter().any(|row| row.rule_id == *old_id)
                                && !leftovers.contains(old_id)
                            {
                                tracing::warn!(
                                    nlri_hex = %hex,
                                    vrf = %old_vrf,
                                    rule_id = *old_id,
                                    "the agent answered the withdrawal but its dump still lists the rule; the next poll retries"
                                );
                                leftovers.push(*old_id);
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            nlri_hex = %hex,
                            vrf = %old_vrf,
                            %err,
                            "the replacement's withdrawals could not be verified against a dump; the next poll retries"
                        );
                        // nothing is confirmed gone, so every old id is
                        // retried; a del of an already-gone rule is a
                        // withdrawal all the same
                        leftovers = stale;
                    }
                }
                if leftovers.is_empty() {
                    tracing::info!(
                        nlri_hex = %hex,
                        vrf = %vrf,
                        rule_id,
                        actions = ?converted.actions,
                        "vpn flowspec rule replaced"
                    );
                    self.mark_satisfied(&hex);
                    self.stale_removals.remove(&hex);
                } else {
                    self.stale_removals.insert(
                        hex.clone(),
                        leftovers
                            .iter()
                            .map(|rule_id| StaleRemoval {
                                vrf: old_vrf.clone(),
                                rule_id: *rule_id,
                                rd: rd.map(str::to_owned),
                            })
                            .collect(),
                    );
                    self.mark_unsatisfied(
                        &hex,
                        &format!(
                            "the replaced vpn rule's old id(s) {} still enforce in {old_vrf} alongside the replacement; their withdrawal is retried on a later poll",
                            leftovers
                                .iter()
                                .map(u32::to_string)
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    );
                }
            }
            Ok(AddOutcome::Duplicate(holding)) => self.mark_duplicate(&hex, holding, view, rd),
            Ok(AddOutcome::TableFull) => {
                tracing::warn!(
                    nlri_hex = %hex,
                    vrf = %old_vrf,
                    "the mapped VRF's rule table is full; withdrawing the old rule first"
                );
                for old_id in old_ids {
                    let _ = agent.del_rule_in(&old_vrf, *old_id, rd, true).await;
                }
                self.installed.remove(&hex);
                match agent.committed_add_rule(converted.rule.clone()).await {
                    Ok(AddOutcome::Installed { rule_id, vrf }) => {
                        let vrf = vrf.unwrap_or_else(|| old_vrf.clone());
                        self.record(&hex, &vrf, rule_id, rd);
                        self.mark_satisfied(&hex);
                    }
                    Ok(AddOutcome::TableFull) => {
                        self.mark_unsatisfied(&hex, "the rule table of the mapped VRF is full")
                    }
                    Ok(AddOutcome::Duplicate(holding)) => {
                        self.mark_duplicate(&hex, holding, view, rd)
                    }
                    Err(err) => self.mark_unsatisfied(&hex, &format!("{err}")),
                }
            }
            Err(err) => {
                tracing::warn!(
                    nlri_hex = %hex,
                    %err,
                    "replacing a vpn flowspec rule failed"
                );
                self.mark_unsatisfied(&hex, &format!("{err}"));
            }
        }
    }

    /// Withdraw the rule installed for `nlri_hex`, in the instance (and through
    /// the RD) it was installed in. A SAFI-133 removal is staged, so the
    /// cycle's commit publishes it together with everything else; a SAFI-134
    /// removal carries its own commit because its instance has no cycle commit.
    async fn withdraw_identity(
        &mut self,
        agent: &AgentClient,
        nlri_hex: &str,
        staged: &mut bool,
    ) -> Result<(), String> {
        let Some(recorded) = self.installed.get(nlri_hex) else {
            // the adapter never installed it (or the state was reset): the
            // agent's view governs, and an unknown id is a withdrawal already
            return Ok(());
        };
        let vrf = recorded.vrf.clone();
        let rule_id = recorded.rule_id;
        let rd = recorded.rd.clone();
        let commit = rd.is_some();
        match agent
            .del_rule_in(&vrf, rule_id, rd.as_deref(), commit)
            .await
        {
            Ok(()) => {
                self.installed.remove(nlri_hex);
                if commit {
                    tracing::info!(
                        nlri_hex,
                        vrf = %vrf,
                        rule_id,
                        rd = rd.as_deref().unwrap_or("-"),
                        "vpn flowspec rule withdrawn from the instance that enforced it"
                    );
                } else {
                    *staged = true;
                    tracing::info!(nlri_hex, vrf = %vrf, rule_id, "flowspec rule withdrawn");
                }
                Ok(())
            }
            Err(err) => Err(format!("{err}")),
        }
    }

    /// Withdraw every recorded identity installed through `rd`, through the
    /// instances that enforced them, and say what happened in one phrase the
    /// caller puts in the unsatisfied reason.
    async fn withdraw_rd(
        &mut self,
        agent: &AgentClient,
        rd: Option<&str>,
        staged: &mut bool,
    ) -> String {
        let Some(rd) = rd else {
            return "no rule to withdraw".to_owned();
        };
        let identities: Vec<String> = self
            .installed
            .iter()
            .filter(|(_, entry)| entry.rd.as_deref() == Some(rd))
            .map(|(hex, _)| hex.clone())
            .collect();
        if identities.is_empty() {
            return "nothing was installed through it".to_owned();
        }
        let mut withdrawn_from: BTreeSet<String> = BTreeSet::new();
        let mut failed: Vec<String> = Vec::new();
        for hex in identities {
            let vrf = self
                .installed
                .get(&hex)
                .map(|entry| entry.vrf.clone())
                .unwrap_or_default();
            match self.withdraw_identity(agent, &hex, staged).await {
                Ok(()) => {
                    withdrawn_from.insert(vrf.clone());
                    tracing::error!(
                        nlri_hex = %hex,
                        vrf = %vrf,
                        rd,
                        "route distinguisher is no longer mapped: the rule was withdrawn from the instance that enforced it, so it is not enforced anywhere"
                    );
                }
                Err(err) => failed.push(format!("{vrf}: {err}")),
            }
        }
        let mut outcome = String::new();
        if !withdrawn_from.is_empty() {
            outcome.push_str(&format!(
                "withdrawn from {}",
                withdrawn_from
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !failed.is_empty() {
            if !outcome.is_empty() {
                outcome.push_str("; ");
            }
            outcome.push_str(&format!("still enforced ({})", failed.join("; ")));
        }
        outcome
    }
}

impl View {
    fn new(vrf: String, rules: Vec<flowspec_common::proto::DumpedRule>) -> Self {
        let mut states: HashMap<String, AgentState> = HashMap::new();
        let mut by_id: HashMap<u32, (Option<String>, Vec<ActionJson>)> = HashMap::new();
        for dumped in rules {
            by_id.insert(
                dumped.rule_id,
                (dumped.rule.family.clone(), dumped.rule.actions.clone()),
            );
            let Some(hex) = dumped.rule.nlri_hex.clone() else {
                continue;
            };
            let state = AgentState {
                rule_id: dumped.rule_id,
                duplicates: Vec::new(),
                family: dumped.rule.family.clone(),
                actions: dumped.rule.actions,
            };
            match states.entry(hex) {
                Entry::Occupied(mut occupied) => {
                    let current = occupied.get_mut();
                    if state.rule_id > current.rule_id {
                        current.duplicates.push(current.rule_id);
                        current.rule_id = state.rule_id;
                        current.family = state.family;
                        current.actions = state.actions;
                    } else {
                        current.duplicates.push(state.rule_id);
                    }
                }
                Entry::Vacant(vacant) => {
                    vacant.insert(state);
                }
            }
        }
        Self { vrf, states, by_id }
    }
}

/// Every route distinguisher the snapshot advertises, in the protocol's
/// canonical text. `None` when a path's RD cannot be read: the sweep then has
/// no honest notion of "advertised" and stays off for this poll.
fn advertised_rds(paths: &[api::Path]) -> Option<HashSet<String>> {
    let mut out = HashSet::new();
    for path in paths {
        let rd = vpn_rd(path)?;
        out.insert(rd_text(&rd));
    }
    Some(out)
}

fn vpn_rd(path: &api::Path) -> Option<Rd> {
    let api::nlri::Nlri::VpnFlowSpec(vpn) =
        path.nlri.as_ref().and_then(|nlri| nlri.nlri.as_ref())?
    else {
        return None;
    };
    convert::rd_from_api(vpn.rd.as_ref()).ok()
}

/// The converted form of one path, per the snapshot's SAFI.
fn convert_path(
    path: &api::Path,
    family: Family,
    safi: Safi,
) -> Result<ConvertedRule, convert::ConvertError> {
    match safi {
        Safi::FlowSpec => convert::rule_from_path(path, family),
        Safi::FlowSpecVpn => {
            convert::vpn_rule_from_path(path, family).map(|vpn| vpn.into_rule(family))
        }
    }
}

/// Identity of a path's NLRI for log and unsatisfied bookkeeping. The
/// structured NLRI decides whenever gobgpd sent one, so one policy keeps one
/// log identity whether or not the path also carries the raw bytes — the
/// `nlri_binary` shortcut that used to win over this form gave a policy whose
/// rule could not be rendered two different keys depending on which shape
/// gobgpd filled in (0.7.0 adapter F8). Conversion can fail before an NLRI hex
/// exists, so two different malformed rules must still keep distinct keys
/// instead of sharing one: the MAC rules render their own address, and a path
/// with no structured NLRI at all falls back to its raw bytes under a `raw:`
/// marker rather than colliding with a structured key. A VPN path is keyed by
/// its RD as well, because two unmapped rules that differ only in their route
/// distinguisher are two different rules.
fn nlri_identity(path: &api::Path) -> String {
    match path.nlri.as_ref().and_then(|nlri| nlri.nlri.as_ref()) {
        Some(api::nlri::Nlri::FlowSpec(flow_spec)) => {
            format!("flowspec:{}", component_identity(&flow_spec.rules))
        }
        Some(api::nlri::Nlri::VpnFlowSpec(vpn)) => {
            let rd = match convert::rd_from_api(vpn.rd.as_ref()) {
                Ok(rd) => rd.to_string(),
                Err(_) => "<no-rd>".to_owned(),
            };
            format!("vpnflowspec:{rd};{}", component_identity(&vpn.rules))
        }
        Some(api::nlri::Nlri::Prefix(prefix)) => {
            format!("prefix:{}/{}", prefix.prefix, prefix.prefix_len)
        }
        // A path whose NLRI gobgpd only rendered as bytes: the raw form is
        // the only identity left, and it is the only case that uses it.
        None if !path.nlri_binary.is_empty() => {
            let raw: String = path
                .nlri_binary
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            format!("raw:{raw}")
        }
        _ => "<no-flowspec-nlri>".to_owned(),
    }
}

fn component_identity(rules: &[api::FlowSpecRule]) -> String {
    let mut identity = String::new();
    for rule in rules {
        match &rule.rule {
            Some(api::flow_spec_rule::Rule::IpPrefix(prefix)) => identity.push_str(&format!(
                "prefix:{}:{}/{}@{};",
                prefix.r#type, prefix.prefix, prefix.prefix_len, prefix.offset
            )),
            Some(api::flow_spec_rule::Rule::Component(component)) => {
                identity.push_str(&format!("component:{}:", component.r#type));
                for item in &component.items {
                    identity.push_str(&format!("{:x}={:x},", item.op, item.value));
                }
                identity.push(';');
            }
            // MAC rules carry their whole identity in the address string
            // (api FlowSpecMAC): rendering a bare "mac;" made two different
            // MAC rules share one key, so one malformed route could clear the
            // other's unsatisfied reason.
            Some(api::flow_spec_rule::Rule::Mac(mac)) => {
                identity.push_str(&format!("mac:{}:{};", mac.r#type, mac.address))
            }
            None => identity.push_str("empty-rule;"),
        }
    }
    identity
}

#[cfg(test)]
mod tests;
