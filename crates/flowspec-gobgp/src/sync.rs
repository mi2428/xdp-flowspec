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
//! concurrent commit stays safe under: a replacement stages the old rule's
//! removal BEFORE it stages the new rule, because the store refuses an add
//! whose match a still-staged rule holds with a different action list - the
//! removal frees the match, so the refusal never fires and the single commit
//! lands the withdrawal and the new policy together.
//!
//! A full table is the one case that needs the opposite order: the staging set
//! cannot hold both rules, so there the removal is what stages first for the
//! slot's sake too - but both orders stage the removal before the add, and
//! both land in the same commit, so the gap stays inside one cycle instead of
//! outliving the adapter.
//!
//! A SAFI-134 install carries its own commit on the add, because a rule that
//! lands in a mapped instance cannot be published by a commit scoped to
//! `default`. The replacement order is the same as SAFI-133's: the old id is
//! withdrawn from the instance first, then the new rule is added in its own
//! commit, so the advertised policy is never absent from the data plane.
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
//! empty map. The first poll of every SAFI therefore dumps every instance and
//! withdraws the rules of the snapshot's own family the snapshot does not
//! advertise.
//!
//! Attribution is deliberately narrow. A SAFI-134 row is swept only when it
//! names SAFI 134 and this adapter's family, because only a VPN rule carries
//! the marker an operator's SAFI-133 `flowspecctl add` never sets; a VPN rule
//! is withdrawn when every route distinguisher it covers is absent from the
//! snapshot, which is exactly the "advertised while I was down, withdrawn
//! before I came back" case. A SAFI-133 rule states the same shape whoever
//! installed it, so the dump alone cannot tell an operator's add from a rule
//! a previous adapter process installed: the sweep touches it only when the
//! adapter's ownership state proves the identity.
//!
//! The ownership state is a per-family file the adapter maintains next to the
//! agent's socket (`/run/flowspec/installed-<family>.json`), one record per
//! installed rule: the instance, the family and the NLRI identity. It is
//! written through a temporary file and renamed, like the unenforced-state
//! file, and read once per process at the first poll. The records are
//! identity-level on purpose: an agent restart renumbers rule ids, but the
//! identity survives. A lost or unreadable file degrades to "nothing is
//! provably ours" — the fail-safe direction, since a missing proof can only
//! stop a withdrawal, never cause one. Two adapters serving the same agent,
//! family and SAFI would each attribute the other's rules to themselves; one
//! adapter per (agent, family)<->(SAFI table) is the documented deployment
//! shape, and the per-family file keeps the v4 and v6 adapters apart.
//!
//! A rule the adapter cannot prove it installed is never withdrawn by any
//! path: the sweep skips it, and a rule the dump publishes that the snapshot
//! also advertises is only adopted — bound for comparison, never deleted when
//! the snapshot later drops it, so a BGP withdrawal of a peer's duplicate
//! cannot delete an operator's `flowspecctl add`. The same rule protects
//! replacements and the interrupted-replacement cleanup: an old id the
//! adapter did not install stays published next to the new rule.
//!
//! The sweep is honest about failure: a withdrawal the store refuses lands in
//! a pending-stale set the sweep re-attempts at the top of every later poll
//! against a fresh dump and snapshot, and the sweep clears only after a round
//! without failures.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use flowspec_common::proto::{rd_text, ActionJson, RuleJson, SAFI_FLOW_SPEC_VPN};
use flowspec_common::vrf::DEFAULT_VRF;
use flowspec_common::wire::{Family, Rd, RD_LEN};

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
    /// Whether the adapter can prove it installed this rule: it staged the
    /// add itself, or the ownership state file names the identity. A rule the
    /// dump merely publishes (an operator's `flowspecctl add`, a duplicate of
    /// a BGP route) is only adopted — compared against, never withdrawn.
    own: bool,
    /// Rule ids under this identity the adapter did not install (a holding
    /// rule a duplicate binding adopted, an unproven dump row a replacement
    /// left). Kept published, and carried onto later bindings so no cleanup
    /// finishes what a replacement was not allowed to start.
    unowned_ids: Vec<u32>,
}

/// One rule this adapter installed, as the ownership state file records it:
/// the proof a restarted process needs before it may withdraw a SAFI-133
/// rule. Identity-level on purpose — an agent restart renumbers rule ids,
/// but the (instance, family, NLRI) identity survives.
#[derive(Clone, PartialEq, Eq, Hash)]
struct OwnedProof {
    vrf: String,
    family: String,
    nlri_hex: String,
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

/// What one dump row says about a rule id: the fields a recorded identity is
/// compared against, plus the NLRI the row publishes. The NLRI is what lets the
/// recorded-id fallback prove the id still names the same policy after an agent
/// restart renumbered it (`state_for`).
struct RuleFacts {
    nlri_hex: Option<String>,
    family: Option<String>,
    actions: Vec<ActionJson>,
    /// The SAFI selector the dump carried: a restored VPN rule must re-stage
    /// under SAFI 134 or its add routes to the default instance and the
    /// mapped instance's staging set keeps the withdrawal.
    safi: Option<u16>,
}

/// What one instance publishes: the rules keyed by NLRI, and the policy each
/// rule id holds. The second map is what lets a recorded identity be
/// reconciled even when the dump frames its rule with another RD.
struct View {
    vrf: String,
    states: HashMap<String, AgentState>,
    by_id: HashMap<u32, RuleFacts>,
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

/// The directory the ownership state file lives in: `/run/flowspec` next to
/// the agent socket in production, a per-test sandbox under the unit tests.
fn default_state_dir() -> PathBuf {
    if cfg!(test) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "flowspec-gobgp-state-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    } else {
        PathBuf::from("/run/flowspec")
    }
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
    /// Where the ownership state file lives.
    state_dir: PathBuf,
    /// The ownership proofs loaded from the state file, Some once the first
    /// poll's family is known. A rule whose identity is not in here is not
    /// provably this adapter's, whatever the dump publishes.
    ownership: Option<HashSet<OwnedProof>>,
    /// The family the ownership state was loaded for; None until the first
    /// poll.
    ownership_family: Option<&'static str>,
    /// The ownership state changed this poll and is written back at its end.
    ownership_dirty: bool,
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
    /// Withdrawals staged but not yet published, as (vrf, nlri hex) pairs. The
    /// ownership proof for each stays alive until the cycle's commit lands: a
    /// failed publish or an agent death in the staging window must leave the
    /// rehydrated rule provable, or a withdrawn route keeps policing with no
    /// way to name it (the fresh day-2 audit's P1).
    pending_withdraw: Vec<(String, String)>,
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
            state_dir: default_state_dir(),
            ownership: None,
            ownership_family: None,
            ownership_dirty: false,
            redirect_ifindex,
            pending_commits: BTreeSet::new(),
            orphaned_stages: BTreeSet::new(),
            pending_withdraw: Vec::new(),
            swept: false,
        }
    }

    /// The directory the ownership state file lives in: a restarted
    /// reconciler loads the file the previous process wrote.
    #[cfg(test)]
    fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Point the ownership state at `dir`.
    #[cfg(test)]
    fn set_state_dir(&mut self, dir: &Path) {
        self.state_dir = dir.to_owned();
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
        // XXX: the paths consumed here are the BGP speaker's output: RFC 8955
        // §6 validation (originator and more-specific checks) is gobgpd's job,
        // and this loop installs whatever the daemon's table already accepted,
        // so enable flowspec validation in gobgpd.
        if !self.publish_before_reconcile(agent).await {
            return;
        }
        let family_name = convert::family_name(family);
        if self.ownership.is_none() {
            self.ownership = Some(load_ownership(&ownership_path(
                &self.state_dir,
                family_name,
            )));
            self.ownership_family = Some(family_name);
        }
        // one view per instance this poll addresses: `default` for SAFI-133,
        // the RD's mapped instance for a VPN rule
        let mut views: HashMap<String, Mapped> = HashMap::new();
        // whether this cycle staged a change that is not published yet
        let mut staged = false;
        if safi == Safi::FlowSpecVpn {
            // a replacement whose old id outlived its withdrawal retries
            // before this poll reconciles, so the retry is never queued
            // behind a fresh state read
            self.retry_stale_removals(agent).await;
        }
        if !self.swept {
            self.startup_sweep(agent, paths, family, safi, &mut staged)
                .await;
        }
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
                // the dump publishes the rule but cannot say who installed it:
                // the ownership state decides whether the identity is this
                // adapter's own (a previous process's proof), or the recorded
                // binding still names the dump's rule as this adapter's own,
                // or the rule is only adopted
                let previous = self.installed.get(&hex);
                let own = self.proves(&view.vrf, &hex)
                    || previous.is_some_and(|entry| entry.own && entry.rule_id == state.rule_id);
                let unowned = previous
                    .map(|entry| entry.unowned_ids.clone())
                    .unwrap_or_default();
                let first_own_bind = own && previous.is_none_or(|entry| !entry.own);
                self.record(&hex, &view.vrf, state.rule_id, rd.as_deref(), own, unowned);
                // A restart renumbers ids and clears the process-local records,
                // so the first satisfied poll after one re-binds the identity
                // from the durable proof without any wire exchange. The
                // transition is what a withdrawal that follows a restart
                // depends on, and it is otherwise invisible: say it once, so
                // an operator (and the QA harness) can tell a re-bound identity
                // from a silently adopted one.
                if first_own_bind {
                    tracing::info!(
                        nlri_hex = %hex,
                        vrf = %view.vrf,
                        rule_id = state.rule_id,
                        "the dump already publishes the snapshot's policy; the identity is bound as this adapter's own from the ownership state"
                    );
                }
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
            .filter(|key| {
                !seen.contains(*key)
                    // a withdrawal this poll already staged (an is_withdraw
                    // path or an earlier stale hit) must not re-del: the
                    // cycle's commit lands it and the discharge below cleans
                    // the identity up
                    && !self
                        .pending_withdraw
                        .iter()
                        .any(|(_, hex)| hex == *key)
            })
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
        // The cycle's commit landed: the rules it withdrew left the desired
        // table and the data plane together, so now - and only now - their
        // ownership proofs may go. A failed publish keeps both the proofs and
        // the installed entries, so the next poll's stale loop re-delivers
        // instead of forgetting the withdrawal.
        if !staged {
            // The cycle's commit answered Ok, but an Ok from an agent that
            // restarted inside the del-to-commit window publishes the adopted
            // pins instead of the staged removals: the withdrawal the pending
            // list describes may be back in the data plane. The discharge
            // therefore trusts the data plane, not the commit's answer - the
            // same verify-after-acceptance idiom retry_stale_removals runs.
            // One dump per withdrawing poll; a read failure holds every entry
            // (the records and the proofs stay, and the next poll's stale loop
            // re-delivers - the same principle the corroboration's hold
            // follows).
            let pending = std::mem::take(&mut self.pending_withdraw);
            if !pending.is_empty() {
                match agent.dump_vrf(DEFAULT_VRF).await {
                    Ok(rows) => {
                        for (vrf, hex) in pending {
                            if rows
                                .iter()
                                .any(|row| row.rule.nlri_hex.as_deref() == Some(hex.as_str()))
                            {
                                // the rule the commit was meant to withdraw is
                                // still enforced: keep the identity and its
                                // proof so the next poll's stale loop
                                // re-delivers the withdrawal
                                tracing::warn!(
                                    nlri_hex = %hex,
                                    "the withdrawn flowspec rule is still enforced after the cycle commit; holding the identity for the next poll"
                                );
                                continue;
                            }
                            self.installed.remove(&hex);
                            self.disprove(&vrf, &hex);
                            tracing::info!(
                                nlri_hex = %hex,
                                "flowspec rule withdrawal landed after the cycle commit"
                            );
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            count = pending.len(),
                            %err,
                            "reading the instance to verify the landed withdrawals failed; holding the identities for the next poll"
                        );
                    }
                }
            }
        }
        self.pending_withdraw.clear();
        if self.ownership_dirty {
            self.ownership_dirty = false;
            let path = ownership_path(&self.state_dir, family_name);
            match save_ownership(
                &path,
                self.ownership
                    .as_ref()
                    .expect("loaded at the top of the poll"),
            ) {
                Ok(()) => {}
                Err(err) => {
                    self.ownership_dirty = true;
                    tracing::warn!(
                        path = %path.display(),
                        %err,
                        "cannot write the ownership state; a restarted adapter cannot prove it installed this poll's rules until it is written"
                    );
                }
            }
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
    ///
    /// The recorded id is process-local: rule ids are handed out in published
    /// slot order, so an agent restart makes the id a previous poll bound name
    /// some other rule. The fallback therefore only counts when the row at
    /// that id publishes the same policy body. Without the check a stale id was
    /// read as this identity's rule, the identity was re-recorded against it,
    /// and the real rule was never adopted, re-framed or withdrawn (it kept
    /// policing while every poll reported the identity as satisfied).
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
        let facts = view.by_id.get(&recorded.rule_id)?;
        let published = facts.nlri_hex.as_deref()?;
        // Two RDs over one instance state one policy, and the dump frames that
        // rule with the first RD only, so one identity's own row is another's
        // "same body, different RD". A SAFI-133 identity has no RD frame to
        // strip: its own row carries its exact NLRI.
        let corroborated = match recorded.rd {
            Some(_) => same_policy_body(hex, published),
            None => published == hex,
        };
        if !corroborated {
            tracing::info!(
                nlri_hex = %hex,
                vrf = %view.vrf,
                recorded_rule_id = recorded.rule_id,
                published_nlri = %published,
                "the recorded rule id no longer names this identity's policy (an agent restart renumbers rule ids); treating the identity as unenforced"
            );
            return None;
        }
        Some(AgentState {
            rule_id: recorded.rule_id,
            duplicates: Vec::new(),
            family: facts.family.clone(),
            actions: facts.actions.clone(),
        })
    }

    fn record(
        &mut self,
        nlri_hex: &str,
        vrf: &str,
        rule_id: u32,
        rd: Option<&str>,
        own: bool,
        unowned_ids: Vec<u32>,
    ) {
        if own {
            self.prove(vrf, nlri_hex);
        }
        self.installed.insert(
            nlri_hex.to_owned(),
            Installed {
                vrf: vrf.to_owned(),
                rule_id,
                rd: rd.map(str::to_owned),
                own,
                unowned_ids,
            },
        );
    }

    /// Whether the ownership state proves this adapter installed the rule for
    /// the identity, or the recorded binding already names the dump's rule as
    /// this adapter's own.
    fn proves(&self, vrf: &str, nlri_hex: &str) -> bool {
        match (&self.ownership, self.ownership_family) {
            (Some(proofs), Some(family)) => proofs.contains(&OwnedProof {
                vrf: vrf.to_owned(),
                family: family.to_owned(),
                nlri_hex: nlri_hex.to_owned(),
            }),
            _ => false,
        }
    }

    fn prove(&mut self, vrf: &str, nlri_hex: &str) {
        if let (Some(proofs), Some(family)) = (&mut self.ownership, self.ownership_family) {
            if proofs.insert(OwnedProof {
                vrf: vrf.to_owned(),
                family: family.to_owned(),
                nlri_hex: nlri_hex.to_owned(),
            }) {
                self.ownership_dirty = true;
            }
        }
    }

    fn disprove(&mut self, vrf: &str, nlri_hex: &str) {
        if let (Some(proofs), Some(family)) = (&mut self.ownership, self.ownership_family) {
            if proofs.remove(&OwnedProof {
                vrf: vrf.to_owned(),
                family: family.to_owned(),
                nlri_hex: nlri_hex.to_owned(),
            }) {
                self.ownership_dirty = true;
            }
        }
    }

    /// Whether a recorded own binding already names this rule: the agent
    /// re-used one of this adapter's rules (a second RD bound into it), so
    /// the re-used rule is provably ours even though the identity is new.
    fn owns_rule(&self, vrf: &str, rule_id: u32) -> bool {
        self.installed
            .values()
            .any(|entry| entry.own && entry.vrf == vrf && entry.rule_id == rule_id)
    }

    /// The old ids under this identity the adapter must not delete: the ones
    /// a previous binding adopted, or — when nothing is recorded and the
    /// ownership state does not prove the identity — every id the dump
    /// publishes. A replacement stages its new rule and leaves these
    /// published; the ids ride along on the new binding so no later cleanup
    /// finishes what the replacement was not allowed to start.
    fn unowned_among(&self, nlri_hex: &str, vrf: &str, old_ids: &[u32]) -> Vec<u32> {
        match self.installed.get(nlri_hex) {
            Some(entry) if entry.own => entry
                .unowned_ids
                .iter()
                .copied()
                .filter(|id| old_ids.contains(id))
                .collect(),
            _ if self.proves(vrf, nlri_hex) => Vec::new(),
            _ => old_ids.to_vec(),
        }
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
        // XXX: the agent's staging set is shared between control clients and
        // only the staged discard is scoped: this commit publishes every
        // staged rule of the instance, whoever staged it, so one client's
        // commit can land another client's staged work; point one adapter per
        // family at one agent and let it own that instance's staging.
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
            // an identity the adapter only adopted keeps every dump-mate: a
            // second id under its NLRI is as unproven as the binding itself
            let adopted = self.installed.get(hex).is_some_and(|entry| !entry.own);
            let unowned: Vec<u32> = self
                .installed
                .get(hex)
                .map(|entry| entry.unowned_ids.clone())
                .unwrap_or_default();
            for rule_id in &state.duplicates {
                if adopted || unowned.contains(rule_id) {
                    tracing::info!(
                        nlri_hex = %hex,
                        vrf = %view.vrf,
                        rule_id,
                        "leaving a duplicate flowspec rule this adapter cannot prove it installed"
                    );
                    continue;
                }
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

    /// The first poll of a process: withdraw the rules of the snapshot's own
    /// family that the snapshot no longer advertises. Family-aware: a
    /// SAFI-134 snapshot sweeps VPN rules through their route distinguishers;
    /// a SAFI-133 snapshot sweeps plain FlowSpec rules, but only rules the
    /// ownership state proves this adapter installed, because an operator's
    /// `flowspecctl add` states the same shape a BGP route does and the dump
    /// cannot tell them apart. See the module docs for the attribution rule.
    ///
    /// A withdrawal the store refuses is recorded in `pending_stale`, and the
    /// sweep re-runs at the top of every later poll while that set is
    /// non-empty, so each refused withdrawal is retried against a fresh dump
    /// and snapshot. `swept` is set only by a round that had no failures: a
    /// sweep that could not finish stays active instead of leaving the stale
    /// rule enforced (F080-34).
    async fn startup_sweep(
        &mut self,
        agent: &AgentClient,
        paths: &[api::Path],
        family: Family,
        safi: Safi,
        staged: &mut bool,
    ) {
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
        let vpn = safi == Safi::FlowSpecVpn;
        let family_name = convert::family_name(family);
        let advertised_rds = if vpn {
            match advertised_rds(paths) {
                Some(rds) => rds,
                None => {
                    tracing::warn!(
                        "a SAFI-134 path carries no readable route distinguisher; skipping the startup sweep this poll"
                    );
                    return;
                }
            }
        } else {
            HashSet::new()
        };
        let advertised_nlris = if vpn {
            HashSet::new()
        } else {
            advertised_nlris(paths, family)
        };
        let mut swept = 0usize;
        let mut pending_stale = Vec::new();
        for row in rows {
            if (row.rule.safi == Some(SAFI_FLOW_SPEC_VPN)) != vpn
                || row.rule.family.as_deref() != Some(family_name)
            {
                continue;
            }
            for rd in &row.rds {
                if advertised_rds.contains(rd) {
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
            if vpn {
                continue;
            }
            // a SAFI-133 row: the sweep withdraws it only when the ownership
            // state proves this adapter installed it
            let Some(hex) = row.rule.nlri_hex.as_deref() else {
                continue;
            };
            if advertised_nlris.contains(hex) {
                continue;
            }
            if !self.proves(&row.vrf, hex) {
                tracing::info!(
                    vrf = %row.vrf,
                    rule_id = row.rule_id,
                    "the startup sweep leaves a SAFI-133 rule this adapter cannot prove it installed"
                );
                continue;
            }
            match agent.del_rule_in(&row.vrf, row.rule_id, None, false).await {
                Ok(()) => {
                    swept += 1;
                    *staged = true;
                    // The removal is staged, not published: the identity stays
                    // installed and provable until the cycle's commit lands.
                    // Recording the installed entry is what makes the failed
                    // publish recoverable - without it a failed commit drops
                    // the pending list and leaves the proof outliving the
                    // rule, which would let a later poll prove an identity
                    // this adapter no longer holds and delete an operator's
                    // re-stated rule (the loop-2 security lane's c2 edge).
                    self.installed.insert(
                        hex.to_owned(),
                        Installed {
                            vrf: row.vrf.clone(),
                            rule_id: row.rule_id,
                            rd: None,
                            own: true,
                            unowned_ids: Vec::new(),
                        },
                    );
                    self.pending_withdraw
                        .push((row.vrf.clone(), hex.to_owned()));
                    tracing::info!(
                        vrf = %row.vrf,
                        rule_id = row.rule_id,
                        "withdrew a FlowSpec rule the snapshot no longer advertises (startup sweep)"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        vrf = %row.vrf,
                        rule_id = row.rule_id,
                        %err,
                        "the startup sweep could not withdraw a stale FlowSpec rule; the next poll retries"
                    );
                    pending_stale.push(StaleRemoval {
                        vrf: row.vrf.clone(),
                        rule_id: row.rule_id,
                        rd: None,
                    });
                }
            }
        }
        self.pending_stale = pending_stale;
        self.swept = self.pending_stale.is_empty();
        tracing::info!(
            withdrawn = swept,
            pending = self.pending_stale.len(),
            "startup sweep finished: every rule of the snapshot's family that the snapshot does not advertise is gone or pending"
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
            // the holding rule is this adapter's own when the durable ownership
            // proof names the identity, or when the recorded binding already
            // names the holding id: an agent restart renumbers rule ids, so the
            // id alone cannot say whose rule it is (F080-09). Without the proof
            // a restarted process adopted its own rehydrated rule for
            // comparison only, and the withdrawal left it policing.
            let existing = self.installed.get(nlri_hex);
            let own = self.proves(&vrf, nlri_hex)
                || existing.is_some_and(|prev| prev.own && prev.rule_id == holding);
            let mut unowned = match existing {
                Some(prev) => prev.unowned_ids.clone(),
                None => Vec::new(),
            };
            if !own && !unowned.contains(&holding) {
                unowned.push(holding);
            }
            if own {
                tracing::info!(
                    nlri_hex,
                    vrf = %vrf,
                    rule_id = holding,
                    "the agent already publishes this policy under this adapter's own rule; keeping the binding"
                );
            } else {
                tracing::info!(
                    nlri_hex,
                    vrf = %vrf,
                    rule_id = holding,
                    "the agent already publishes this policy; binding the identity to that rule for comparison only, so no withdrawal of this adapter will delete it"
                );
            }
            self.record(nlri_hex, &vrf, holding, rd, own, unowned);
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
                self.record(&converted.nlri_hex, &vrf, rule_id, rd, true, Vec::new());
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
                // a fresh add answers with a new id; an id the dump already
                // holds is one the agent re-used — an RD bound into a rule
                // this adapter did not install, unless a recorded binding
                // already names that rule as this adapter's own, or the
                // durable proof says this adapter installed the identity (the
                // id is then whatever the restarted agent renumbered it to)
                let view_holds = matches!(view, Mapped::View(v) if v.by_id.contains_key(&rule_id));
                let proven = self.proves(&vrf, &converted.nlri_hex);
                let (own, unowned) = if self.owns_rule(&vrf, rule_id) {
                    (true, Vec::new())
                } else {
                    match self.installed.get(&converted.nlri_hex) {
                        Some(prev) if prev.own && prev.rule_id == rule_id => {
                            (true, prev.unowned_ids.clone())
                        }
                        Some(prev) => {
                            let mut unowned = prev.unowned_ids.clone();
                            if !proven && view_holds && !unowned.contains(&rule_id) {
                                unowned.push(rule_id);
                            }
                            (proven, unowned)
                        }
                        None if view_holds && proven => (true, Vec::new()),
                        None if view_holds => (false, vec![rule_id]),
                        None => (true, Vec::new()),
                    }
                };
                self.record(&converted.nlri_hex, &vrf, rule_id, rd, own, unowned);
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
        unowned_ids: Vec<u32>,
        staged: &mut bool,
    ) {
        tracing::info!(
            nlri_hex = %converted.nlri_hex,
            vrf,
            rule_id,
            actions = ?converted.rule.actions,
            "flowspec rule replaced"
        );
        self.record(&converted.nlri_hex, vrf, rule_id, rd, true, unowned_ids);
        self.mark_satisfied(&converted.nlri_hex);
        *staged = true;
    }

    /// Stage the removal of `old_ids` (all but `keep`), skipping the ids the
    /// adapter must not delete. Returns the ids whose withdrawal is now staged:
    /// a refused replacement has to stage their policy back before the cycle's
    /// commit publishes the removals.
    async fn withdraw_ids(
        &mut self,
        agent: &AgentClient,
        nlri_hex: &str,
        old_ids: &[u32],
        keep: Option<u32>,
        unowned: &[u32],
        staged: &mut bool,
    ) -> Vec<u32> {
        let mut withdrawn: Vec<u32> = Vec::new();
        for old_id in old_ids.iter().filter(|old_id| Some(**old_id) != keep) {
            if unowned.contains(old_id) {
                tracing::info!(
                    nlri_hex = %nlri_hex,
                    rule_id = %old_id,
                    "leaving a rule this adapter did not install published next to its replacement"
                );
                continue;
            }
            match agent.del_rule_in(DEFAULT_VRF, *old_id, None, false).await {
                Ok(()) => {
                    *staged = true;
                    withdrawn.push(*old_id);
                }
                Err(err) => tracing::warn!(
                    nlri_hex = %nlri_hex,
                    vrf = DEFAULT_VRF,
                    rule_id = %old_id,
                    %err,
                    "withdrawing the replaced flowspec rule failed; the next poll retries"
                ),
            }
        }
        withdrawn
    }

    /// Stage the policy a refused replacement had already staged for removal
    /// back, so the cycle's commit keeps it published.
    ///
    /// The withdrawal has to be staged before the new rule (F080-02: the store
    /// refuses an add whose match the staged old rule still holds with another
    /// action list), so an add the agent refuses would otherwise leave the
    /// removal as the cycle's only change: the commit then publishes exactly
    /// that, and the previously working policy is gone while the traffic it
    /// policed passes unthrottled. The store has no unstage request, so the
    /// restore re-adds what the dump says each withdrawn id enforced. The add
    /// takes a fresh id, and it lands beside the withdrawal in the same
    /// commit, so the data plane never drops the policy. Returns whether a
    /// restore landed, which is the caller's staging flag to raise.
    async fn restore_withdrawn(
        &mut self,
        agent: &AgentClient,
        nlri_hex: &str,
        view: &Mapped,
        withdrawn: &[u32],
        rd: Option<&str>,
        unowned: &[u32],
    ) -> bool {
        let Mapped::View(mapped) = view else {
            tracing::warn!(
                nlri_hex,
                "the instance's rule set could not be read, so the withdrawal a refused replacement staged cannot be undone"
            );
            return false;
        };
        let mut restored = false;
        let mut done: HashSet<u32> = HashSet::new();
        for old_id in withdrawn.iter().filter(|old_id| done.insert(**old_id)) {
            let Some(facts) = mapped.by_id.get(old_id) else {
                tracing::warn!(
                    nlri_hex,
                    rule_id = %old_id,
                    "the dump no longer names the rule a refused replacement staged for removal, so its policy cannot be restored"
                );
                continue;
            };
            // The dump states the rule in the raw-NLRI shape the adapter
            // installs, so re-staging those fields is the removal's exact
            // inverse (the agent normalizes both shapes into one entry).
            let rule = RuleJson {
                components: Vec::new(),
                actions: facts.actions.clone(),
                nlri_hex: Some(
                    facts
                        .nlri_hex
                        .clone()
                        .unwrap_or_else(|| nlri_hex.to_owned()),
                ),
                family: facts.family.clone(),
                safi: facts.safi,
            };
            match agent.stage_add_rule(rule).await {
                Ok(AddOutcome::Installed { rule_id, vrf }) => {
                    let vrf = vrf.unwrap_or_else(|| DEFAULT_VRF.to_owned());
                    tracing::info!(
                        nlri_hex,
                        vrf = %vrf,
                        rule_id,
                        withdrawn_rule_id = %old_id,
                        actions = ?facts.actions,
                        "restored the working flowspec rule a refused replacement had staged for removal"
                    );
                    restored = true;
                    self.record(nlri_hex, &vrf, rule_id, rd, true, unowned.to_vec());
                }
                // an identical policy already held means the traffic keeps
                // the same enforcement, so the identity binds to that rule
                Ok(AddOutcome::Duplicate(holding)) => {
                    self.mark_duplicate(nlri_hex, holding, view, rd)
                }
                Ok(AddOutcome::TableFull) => tracing::error!(
                    nlri_hex,
                    rule_id = %old_id,
                    "the rule table is full; the working flowspec rule a refused replacement staged for removal could not be restored"
                ),
                Err(err) => tracing::error!(
                    nlri_hex,
                    rule_id = %old_id,
                    %err,
                    "restoring the working flowspec rule a refused replacement staged for removal failed"
                ),
            }
        }
        restored
    }

    /// Replace the rule(s) the agent publishes for one NLRI with the
    /// snapshot's rule. A SAFI-133 replacement stages both mutations and lands
    /// them in the cycle's single commit. The withdrawal is staged first (the
    /// store refuses the new policy while the old one still holds the match),
    /// so an add the agent refuses stages the removed policy back before the
    /// commit: the cycle then publishes the working rule, never its absence.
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
        // The withdrawal goes first: the store's add-time refusal reads the
        // staged set, and a same-match rule with a different action list is
        // refused while it is still staged (F080-02). Staging the removal
        // first frees the match (the store does not hold a rule staged for
        // removal), so the replacement stages over it and the cycle's one
        // commit lands the withdrawal and the new policy together. The same
        // order is what makes a refused add cost nothing but a retry: the
        // ids this staged are restaged from the dump below, so the commit
        // publishes the working policy again instead of only its removal.
        let unowned = self.unowned_among(&hex, DEFAULT_VRF, old_ids);
        let mut withdrawn = self
            .withdraw_ids(agent, &hex, old_ids, None, &unowned, staged)
            .await;
        match agent.stage_add_rule(converted.rule.clone()).await {
            Ok(AddOutcome::Installed { rule_id, vrf }) => {
                let vrf = vrf.unwrap_or_else(|| DEFAULT_VRF.to_owned());
                self.adopt(&converted, &vrf, rule_id, rd, unowned.clone(), staged);
            }
            Ok(AddOutcome::TableFull) => {
                tracing::warn!(
                    nlri_hex = %hex,
                    "the rule table is full; withdrawing the old rule before installing its replacement"
                );
                withdrawn.extend(
                    self.withdraw_ids(agent, &hex, old_ids, None, &unowned, staged)
                        .await,
                );
                self.installed.remove(&hex);
                match agent.stage_add_rule(converted.rule.clone()).await {
                    Ok(AddOutcome::Installed { rule_id, vrf }) => {
                        let vrf = vrf.unwrap_or_else(|| DEFAULT_VRF.to_owned());
                        self.adopt(&converted, &vrf, rule_id, rd, unowned.clone(), staged);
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
                    Err(err) => {
                        tracing::warn!(
                            nlri_hex = %hex,
                            %err,
                            "replacing a flowspec rule failed"
                        );
                        let restored = self
                            .restore_withdrawn(agent, &hex, view, &withdrawn, rd, &unowned)
                            .await;
                        *staged = *staged || restored;
                        self.mark_unsatisfied(&hex, &format!("{err}"));
                    }
                }
            }
            Ok(AddOutcome::Duplicate(holding)) => self.mark_duplicate(&hex, holding, view, rd),
            Err(err) => {
                tracing::warn!(
                    nlri_hex = %hex,
                    %err,
                    "replacing a flowspec rule failed"
                );
                let restored = self
                    .restore_withdrawn(agent, &hex, view, &withdrawn, rd, &unowned)
                    .await;
                *staged = *staged || restored;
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
        // The withdrawal is staged BEFORE the new policy: the store refuses
        // an add whose match a published rule already holds with a different
        // action list (F080-02), so a replacement add that lands while the old
        // rule is still published is refused every poll and never recovers
        // (the F080-30 collapse). The staged removals and the add share the
        // instance's staging set, so the add's one commit publishes them
        // together; if the add is refused, the removals stay staged-only and
        // the old policy keeps enforcing until a later poll retries. A rule
        // this adapter did not install is never staged for removal: when it
        // holds the same traffic with a different action list, the replacement
        // stays refused and the identity reports unsatisfied - deleting a
        // foreign rule is the operator's step, not the adapter's.
        let unowned = self.unowned_among(&hex, &old_vrf, old_ids);
        let verifiable: Vec<u32> = old_ids
            .iter()
            .copied()
            .filter(|old_id| !unowned.contains(old_id))
            .collect();
        let mut staged_removals: Vec<u32> = Vec::new();
        let mut unstageable: Vec<u32> = Vec::new();
        for old_id in &verifiable {
            match agent.del_rule_in(&old_vrf, *old_id, rd, false).await {
                Ok(()) => staged_removals.push(*old_id),
                Err(err) => {
                    tracing::warn!(
                        nlri_hex = %hex,
                        vrf = %old_vrf,
                        rule_id = *old_id,
                        %err,
                        "staging the replaced vpn rule's withdrawal failed; the old rule keeps enforcing beside whatever the replacement publishes"
                    );
                    unstageable.push(*old_id);
                }
            }
        }
        for old_id in &unowned {
            tracing::info!(
                nlri_hex = %hex,
                vrf = %old_vrf,
                rule_id = *old_id,
                "leaving a rule this adapter did not install published next to its vpn replacement"
            );
        }
        match agent.committed_add_rule(converted.rule.clone()).await {
            Ok(AddOutcome::Installed { rule_id, vrf }) => {
                let vrf = vrf.unwrap_or_else(|| old_vrf.clone());
                // The replacement has only landed when every staged removal is
                // gone from the instance, so each one is verified against a
                // dump before the log line claims it (F080-30). An id that
                // survives is retried on later polls, with the identity
                // reported as unenforced until then. An id the add reused
                // (the withdrawal freed its slot) names the new rule, not a
                // leftover. Ids the adapter must not delete are left published
                // instead: they are not the adapter's to remove.
                self.record(&hex, &vrf, rule_id, rd, true, unowned.clone());
                let survivors: Vec<u32> = staged_removals
                    .iter()
                    .copied()
                    .filter(|old_id| *old_id != rule_id)
                    .collect();
                // An id whose staged withdrawal was refused still enforces the
                // old policy whatever the dump says (F080-30).
                let mut leftovers: Vec<u32> = unstageable.clone();
                match agent.dump_vrf(&old_vrf).await {
                    Ok(rows) => {
                        for old_id in &survivors {
                            if rows.iter().any(|row| row.rule_id == *old_id) {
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
                        // nothing is confirmed gone, so every staged removal
                        // is retried alongside the ids whose staging was
                        // refused; a del of an already-gone rule is a
                        // withdrawal all the same
                        leftovers = survivors;
                        leftovers.extend_from_slice(&unstageable);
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
                        self.record(&hex, &vrf, rule_id, rd, true, Vec::new());
                        self.mark_satisfied(&hex);
                    }
                    Ok(AddOutcome::TableFull) => {
                        self.mark_unsatisfied(&hex, "the rule table of the mapped VRF is full")
                    }
                    Ok(AddOutcome::Duplicate(holding)) => {
                        self.mark_duplicate(&hex, holding, view, rd)
                    }
                    Err(err) => {
                        // The retry's pre-withdrawal removed the old rules
                        // with a committed del, so they are gone from the data
                        // plane; staging the old policies back is what keeps
                        // the next commit from publishing their absence.
                        let restored = self
                            .restore_withdrawn(agent, &hex, view, old_ids, rd, &[])
                            .await;
                        if !restored {
                            tracing::error!(
                                nlri_hex = %hex,
                                vrf = %old_vrf,
                                "the table-full retry was refused and the old rules it removed could not be restaged; the next commit of this instance publishes their absence until a restore lands"
                            );
                        }
                        self.mark_unsatisfied(&hex, &format!("{err}"));
                    }
                }
            }
            Err(err) => {
                tracing::warn!(
                    nlri_hex = %hex,
                    %err,
                    "replacing a vpn flowspec rule failed"
                );
                // The staged removals share the refused add's staging set: a
                // later commit of this instance would publish them without the
                // replacement, and the still-advertised rule would stop
                // enforcing - the SAFI-134 twin of the fail-open 729c9f2
                // closed for SAFI-133. The restore stages the old policy
                // back, so the desired table keeps the rule whatever the next
                // commit publishes.
                let restored = self
                    .restore_withdrawn(agent, &hex, view, &staged_removals, rd, &unowned)
                    .await;
                if !restored && !staged_removals.is_empty() {
                    tracing::error!(
                        nlri_hex = %hex,
                        vrf = %old_vrf,
                        "the replacement was refused and its staged withdrawals could not be undone; a commit of this instance before a successful restore would drop a still-advertised rule"
                    );
                }
                self.mark_unsatisfied(&hex, &format!("{err}"));
            }
        }
    }

    /// Withdraw the rule installed for `nlri_hex`, in the instance (and through
    /// the RD) it was installed in. A SAFI-133 removal is staged, so the
    /// cycle's commit publishes it together with everything else; a SAFI-134
    /// removal carries its own commit because its instance has no cycle commit.
    /// A rule the adapter only adopted is never withdrawn: the binding goes,
    /// the rule stays published for whoever installed it. Returns whether a
    /// withdrawal actually reached the agent.
    async fn withdraw_identity(
        &mut self,
        agent: &AgentClient,
        nlri_hex: &str,
        staged: &mut bool,
    ) -> Result<bool, String> {
        let Some(recorded) = self.installed.get(nlri_hex) else {
            // the adapter never installed it (or the state was reset): the
            // agent's view governs, and an unknown id is a withdrawal already
            return Ok(false);
        };
        if !recorded.own {
            tracing::info!(
                nlri_hex,
                vrf = %recorded.vrf,
                rule_id = recorded.rule_id,
                "an adopted rule left the snapshot; this adapter did not install it, so it stays published"
            );
            self.installed.remove(nlri_hex);
            return Ok(false);
        }
        let vrf = recorded.vrf.clone();
        let mut rule_id = recorded.rule_id;
        let rd = recorded.rd.clone();
        let commit = rd.is_some();
        // The recorded id is process-local: an agent restart renumbers every
        // published rule from 1 in buffer-slot order, and the store's del
        // resolves by id alone - a stale id can name another identity's rule
        // and strand this identity's own. Corroborate against the dump before
        // deling: the row that currently publishes this identity's NLRI names
        // the id to withdraw, a dump that publishes no row for it means the
        // rule is not in the data plane (the withdrawal is already true), and
        // a dump that cannot be read holds the withdrawal for the next poll -
        // the same principle the per-path view follows (a read failure must
        // not turn into a write): deling the recorded id here would delete
        // whatever rule the renumbered id now names and strand this
        // identity's own, so the identity stays recorded and the next poll
        // retries.
        match agent.dump_vrf(&vrf).await {
            Ok(rows) => {
                match rows.iter().find(|row| {
                    match row.rule.nlri_hex.as_deref() {
                        Some(row_hex) => {
                            row_hex == nlri_hex
                                // two RDs over one instance state one policy,
                                // and the dump frames it with the first RD
                                // only: the second RD's identity recognises
                                // its row by the body after the frame (the
                                // same comparison state_for uses)
                                || (recorded.rd.is_some()
                                    && (same_policy_body(nlri_hex, row_hex)
                                        // a coverage-less rehydration re-encodes
                                        // the rule SAFI-133-shaped: the row is
                                        // [len][body] and its body is the
                                        // recorded framed identity's body
                                        || (nlri_hex.len()
                                            > VPN_FRAME_PREFIX_HEX
                                            && row_hex.len() >= 2
                                            && row_hex[2..]
                                                == nlri_hex[VPN_FRAME_PREFIX_HEX..])))
                        }
                        None => false,
                    }
                }) {
                    Some(row) => {
                        if row.rule_id != rule_id {
                            tracing::info!(
                                nlri_hex,
                                vrf = %vrf,
                                recorded_rule_id = rule_id,
                                current_rule_id = row.rule_id,
                                "the recorded rule id no longer names this identity's policy; the withdrawal targets the id the dump publishes"
                            );
                            rule_id = row.rule_id;
                            if let Some(entry) = self.installed.get_mut(nlri_hex) {
                                entry.rule_id = row.rule_id;
                            }
                        }
                    }
                    None => {
                        // the data plane holds no rule for this identity: the
                        // withdrawal is already true wherever it matters, so the
                        // record and the proof can go without a del
                        tracing::info!(
                            nlri_hex,
                            vrf = %vrf,
                            "the dump publishes no rule for this identity; the withdrawal is already true"
                        );
                        self.installed.remove(nlri_hex);
                        self.disprove(&vrf, nlri_hex);
                        return Ok(false);
                    }
                }
            }
            Err(err) => {
                tracing::warn!(
                    nlri_hex,
                    vrf = %vrf,
                    %err,
                    "reading the instance to corroborate the recorded rule id failed; holding the withdrawal for the next poll"
                );
                return Err(err.to_string());
            }
        }
        let mut outcome = agent
            .del_rule_in(&vrf, rule_id, rd.as_deref(), commit)
            .await;
        if outcome.is_err() && rd.is_some() && self.coverage_lost(agent, &vrf, rule_id).await {
            // The rule is published without any route distinguisher, which no
            // retry of the RD-scoped del can change: a restart that could not
            // rehydrate the coverage (a pin set written before the RD table)
            // leaves the id as the only handle. Naming the RD forever is how
            // such a rule kept policing after the route was gone.
            tracing::warn!(
                nlri_hex,
                vrf = %vrf,
                rule_id,
                rd = rd.as_deref().unwrap_or("-"),
                "the published rule carries no route distinguisher coverage; withdrawing it by id so it cannot keep policing"
            );
            outcome = agent.del_rule_in(&vrf, rule_id, None, true).await;
        }
        match outcome {
            Ok(()) => {
                if commit {
                    // the del was committed: the rule left the data plane and
                    // the desired table in one step, so the proof goes with it
                    self.installed.remove(nlri_hex);
                    self.disprove(&vrf, nlri_hex);
                    tracing::info!(
                        nlri_hex,
                        vrf = %vrf,
                        rule_id,
                        rd = rd.as_deref().unwrap_or("-"),
                        "vpn flowspec rule withdrawn from the instance that enforced it"
                    );
                } else {
                    // the removal is staged, not published: the rule still
                    // enforces from the ACTIVE generation and stays installed
                    // and provable until the cycle's commit lands. Revoking the
                    // proof here would strand it if the commit failed or the
                    // agent restarted before the publish - a withdrawn route
                    // would keep policing with no way to name it (the fresh
                    // day-2 audit's P1). The proof is dropped when the publish
                    // lands (the pending_withdraw discharge at the poll end).
                    self.pending_withdraw
                        .push((vrf.to_owned(), nlri_hex.to_owned()));
                    *staged = true;
                    tracing::info!(nlri_hex, vrf = %vrf, rule_id, "flowspec rule withdrawal staged; the ownership proof stays until the commit lands");
                }
                Ok(true)
            }
            Err(err) => Err(format!("{err}")),
        }
    }

    /// Whether the instance publishes `rule_id` without any route distinguisher
    /// coverage: the shape a restart rehydrates from a pin set written before the
    /// RD table existed. Such a rule can never be named by an RD again, so the
    /// withdrawal falls back to its id.
    async fn coverage_lost(&self, agent: &AgentClient, vrf: &str, rule_id: u32) -> bool {
        match agent.dump_vrf(vrf).await {
            Ok(rows) => rows
                .iter()
                .find(|row| row.rule_id == rule_id)
                .is_some_and(|row| row.rds.is_empty()),
            Err(err) => {
                tracing::warn!(
                    vrf,
                    rule_id,
                    %err,
                    "reading the instance before falling back to an id-scoped withdrawal failed; keeping the RD-scoped one"
                );
                false
            }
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
                Ok(true) => {
                    withdrawn_from.insert(vrf.clone());
                    tracing::error!(
                        nlri_hex = %hex,
                        vrf = %vrf,
                        rd,
                        "route distinguisher is no longer mapped: the rule was withdrawn from the instance that enforced it, so it is not enforced anywhere"
                    );
                }
                Ok(false) => {
                    tracing::info!(
                        nlri_hex = %hex,
                        vrf = %vrf,
                        rd,
                        "route distinguisher is no longer mapped: the rule it covered was only adopted, so it stays published for whoever installed it"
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
        let mut by_id: HashMap<u32, RuleFacts> = HashMap::new();
        for dumped in rules {
            by_id.insert(
                dumped.rule_id,
                RuleFacts {
                    nlri_hex: dumped.rule.nlri_hex.clone(),
                    family: dumped.rule.family.clone(),
                    actions: dumped.rule.actions.clone(),
                    safi: dumped.rule.safi,
                },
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

/// The NLRI frame's length octet plus its route distinguisher, counted in the
/// hex text both the adapter and the agent's dump carry (`[len][RD][body]`):
/// the policy body starts here.
const VPN_FRAME_PREFIX_HEX: usize = 2 + 2 * RD_LEN;

/// Whether two SAFI-134 NLRI identities publish the same policy body under
/// different route distinguishers. Two RDs mapped to one instance and stating
/// one policy are one rule, and the dump frames it with the first RD, so this
/// is how one identity recognises its own rule in the other's row.
fn same_policy_body(left: &str, right: &str) -> bool {
    left.len() == right.len()
        && left.len() > VPN_FRAME_PREFIX_HEX
        && left[VPN_FRAME_PREFIX_HEX..] == right[VPN_FRAME_PREFIX_HEX..]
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

/// The NLRI identities the snapshot advertises, converted the way the
/// reconciler itself converts paths: a path that does not convert is not
/// advertised, matching the per-poll stale computation's notion of `seen`.
fn advertised_nlris(paths: &[api::Path], family: Family) -> HashSet<String> {
    paths
        .iter()
        .filter(|path| !path.is_withdraw)
        .filter_map(|path| {
            convert::rule_from_path(path, family)
                .ok()
                .map(|converted| converted.nlri_hex)
        })
        .collect()
}

/// The ownership state file for one family, next to the agent's socket.
fn ownership_path(state_dir: &Path, family: &str) -> PathBuf {
    state_dir.join(format!("installed-{family}.json"))
}

/// Read the ownership state. A missing file is the fresh-install case; an
/// unreadable or malformed one degrades to "nothing is provably ours" — the
/// fail-safe direction, since a missing proof can only stop a withdrawal,
/// never cause one.
fn load_ownership(path: &Path) -> HashSet<OwnedProof> {
    match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(value) => value
                .get("rules")
                .and_then(|rules| rules.as_array())
                .map(|rules| {
                    rules
                        .iter()
                        .filter_map(|rule| {
                            Some(OwnedProof {
                                vrf: rule.get("vrf")?.as_str()?.to_owned(),
                                family: rule.get("family")?.as_str()?.to_owned(),
                                nlri_hex: rule.get("nlri_hex")?.as_str()?.to_owned(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default(),
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    %err,
                    "the ownership state is unreadable; no rule is provably ours until it is re-installed"
                );
                HashSet::new()
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => HashSet::new(),
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                %err,
                "the ownership state cannot be read; no rule is provably ours until it is re-installed"
            );
            HashSet::new()
        }
    }
}

/// Write the ownership state through a temporary file and rename, so a crash
/// mid-write cannot leave a half-read proof behind.
fn save_ownership(path: &Path, proofs: &HashSet<OwnedProof>) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let rules: Vec<serde_json::Value> = proofs
        .iter()
        .map(|proof| {
            serde_json::json!({
                "vrf": proof.vrf,
                "family": proof.family,
                "nlri_hex": proof.nlri_hex,
            })
        })
        .collect();
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_vec(&serde_json::json!({ "rules": rules }))?;
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, path)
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
