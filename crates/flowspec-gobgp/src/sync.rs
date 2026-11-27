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
//! One poll is one publication. Every change the cycle makes is staged
//! (`commit: false`) and lands with a single standalone commit at the end,
//! instead of the per-rule commit that made reconciling a full table pay one
//! flip per rule. Staging keeps the order a concurrent commit stays safe under:
//! a replacement stages the new rule BEFORE it stages the old rule's removal,
//! so a commit landing in between still publishes a set that enforces an
//! advertised rule.
//!
//! A full table is the one case that needs the opposite order: the staging set
//! cannot hold both rules, so the old rule's removal is staged first, which
//! frees the slot its replacement needs. Both land in the same commit, so that
//! gap stays inside one cycle instead of outliving the adapter.
//!
//! A cycle that never committed (a failed commit, or an adapter crash between
//! staging and committing) leaves its rules staged in the agent, where a dump
//! cannot show them: re-staging one is rejected as a duplicate. The adapter
//! answers that rejection by publishing the staging set before it reconciles
//! again, which is what makes the rules visible and adopts them.
//!
//! A commit that fails leaves the cycle's changes staged in the agent (the
//! agent either publishes the set or leaves it untouched). Re-staging a rule
//! that is still staged would be rejected as a duplicate, so the next poll
//! retries that commit before it reconciles anything else.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use flowspec_common::proto::{ActionJson, SAFI_FLOW_SPEC_VPN};
use flowspec_common::wire::Family;

use crate::agent_client::{AddOutcome, AgentClient};
use crate::api;
use crate::convert::{self, ConvertedRule, Safi};

struct Installed {
    rule_id: u32,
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

pub struct Reconciler {
    installed: HashMap<String, Installed>,
    /// NLRI identities the adapter could not satisfy, with the reason; logged
    /// on transition so a capacity overrun stays visible without log spam.
    unsatisfied: HashMap<String, String>,
    /// Where redirect actions are applied; None refuses redirect rules.
    redirect_ifindex: Option<u32>,
    /// A commit left changes staged: the next poll publishes them before it
    /// stages anything new, because an add of an already-staged rule is
    /// rejected as a duplicate.
    pending_commit: bool,
    /// The agent holds a rule this adapter staged in a cycle that never
    /// committed (an adapter crash between staging and the commit). The
    /// dump cannot show staged rules, so the next poll publishes the staging
    /// set and reconciles against what that publication made visible.
    orphaned_stage: bool,
}

impl Reconciler {
    pub fn new(redirect_ifindex: Option<u32>) -> Self {
        Self {
            installed: HashMap::new(),
            unsatisfied: HashMap::new(),
            redirect_ifindex,
            pending_commit: false,
            orphaned_stage: false,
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

    /// The agent's published rules, keyed by NLRI hex. A dump failure reads
    /// as "nothing known", which makes the next poll re-install the whole
    /// snapshot (the self-healing direction for an agent restart).
    async fn agent_state(&self, agent: &AgentClient) -> HashMap<String, AgentState> {
        match agent.dump().await {
            Ok(rules) => {
                let mut states: HashMap<String, AgentState> = HashMap::new();
                for dumped in rules {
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
                states
            }
            Err(err) => {
                tracing::warn!(
                    %err,
                    "reading the agent's rule set failed; re-installing the snapshot"
                );
                HashMap::new()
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
        // whether this cycle staged a change that is not published yet
        let mut staged = false;
        let mut actual = self.agent_state(agent).await;
        // the agent's view governs: entries whose rule id the dump no longer
        // publishes (restart, operator flush) are forgotten here, so the poll
        // below re-installs them instead of deleting a stranger's rule. Two
        // identities may name one id (two RDs mapped to one VRF state one
        // policy), so the id alone decides.
        self.installed
            .retain(|_, entry| actual.values().any(|state| state.publishes(entry.rule_id)));
        self.withdraw_duplicates(agent, &mut actual, &mut staged)
            .await;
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
            if path.is_withdraw {
                self.withdraw(agent, &converted.nlri_hex, &mut staged).await;
                continue;
            }
            // gobgpd can hold several paths for one NLRI (multi-path): they
            // would collapse to one rule, so only the first is installed and
            // diverging actions are reported instead of flip-flopping.
            if !seen.insert(converted.nlri_hex.clone()) {
                tracing::warn!(
                    nlri_hex = %converted.nlri_hex,
                    "ignoring a second path for an already-handled FlowSpec NLRI"
                );
                continue;
            }
            let Some(state) = actual.get(&converted.nlri_hex) else {
                // the agent holds nothing for this NLRI (fresh install, agent
                // restart, operator flush): install from the snapshot
                self.install(agent, converted, &actual, &mut staged).await;
                continue;
            };
            if state.family == converted.rule.family && state.actions == converted.rule.actions {
                self.installed.insert(
                    converted.nlri_hex.clone(),
                    Installed {
                        rule_id: state.rule_id,
                    },
                );
                self.mark_satisfied(&converted.nlri_hex);
                continue;
            }
            let old_ids = state.all_ids();
            self.replace(agent, converted, &old_ids, &actual, &mut staged)
                .await;
        }
        let stale: Vec<String> = self
            .installed
            .keys()
            .filter(|key| !seen.contains(*key))
            .cloned()
            .collect();
        for key in stale {
            self.withdraw(agent, &key, &mut staged).await;
        }
        // drop reasons for rules that left the snapshot, so a poison rule
        // that an operator fixed or withdrew stops being reported
        self.unsatisfied
            .retain(|key, _| seen.contains(key) || reported.contains(key));
        if staged {
            self.publish(agent, &mut staged).await;
        }
    }

    /// Publish what an earlier cycle left staged: a commit that failed, or
    /// rules this adapter staged in a cycle that crashed before its commit.
    /// Returns false when the agent still refuses, and this poll then stages
    /// nothing — every add would be rejected as a duplicate of a rule that is
    /// already staged.
    async fn publish_before_reconcile(&mut self, agent: &AgentClient) -> bool {
        if !self.pending_commit && !self.orphaned_stage {
            return true;
        }
        match agent.commit().await {
            Ok(()) => {
                self.pending_commit = false;
                self.orphaned_stage = false;
                tracing::info!("published the staged rules an earlier cycle left behind");
                true
            }
            Err(err) => {
                self.pending_commit = true;
                tracing::error!(
                    %err,
                    "the agent still refuses to publish the staged rules; skipping this poll"
                );
                false
            }
        }
    }

    /// Publish the cycle's staged changes. A failure keeps them staged and
    /// arms the next poll's retry: an abandoned staged add would be rejected
    /// as a duplicate on every later install.
    async fn publish(&mut self, agent: &AgentClient, staged: &mut bool) {
        match agent.commit().await {
            Ok(()) => {
                *staged = false;
                // a successful commit publishes the whole staging set, so the
                // retry armed by an earlier failure is spent too
                self.pending_commit = false;
                self.orphaned_stage = false;
            }
            Err(err) => {
                self.pending_commit = true;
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
        actual: &mut HashMap<String, AgentState>,
        staged: &mut bool,
    ) {
        for (hex, state) in actual.iter_mut() {
            if state.duplicates.is_empty() {
                continue;
            }
            for rule_id in std::mem::take(&mut state.duplicates) {
                match agent.del_rule(rule_id, false).await {
                    Ok(()) => {
                        *staged = true;
                        tracing::info!(
                            nlri_hex = %hex,
                            rule_id,
                            "withdrew a duplicate flowspec rule left by an interrupted replacement"
                        );
                    }
                    Err(err) => tracing::warn!(
                        nlri_hex = %hex,
                        rule_id,
                        %err,
                        "withdrawing a duplicate flowspec rule failed; the next poll retries"
                    ),
                }
            }
            if let Some(entry) = self.installed.get_mut(hex) {
                entry.rule_id = state.rule_id;
            }
        }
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

    fn mark_satisfied(&mut self, nlri_hex: &str) {
        if self.unsatisfied.remove(nlri_hex).is_some() {
            tracing::info!(nlri = %nlri_hex, "a previously unenforced FlowSpec rule is enforced again");
        }
    }

    /// A duplicate rejection means the agent still holds the rule from a cycle
    /// this adapter never committed (its own crash). Publishing the staging
    /// set is the only way to see it: the next poll then adopts the rule from
    /// the dump.
    fn mark_orphaned_stage(&mut self, nlri_hex: &str) {
        tracing::warn!(
            nlri_hex = %nlri_hex,
            "the agent already holds this rule as staged; publishing the staging set a crashed cycle left behind"
        );
        self.orphaned_stage = true;
        self.mark_unsatisfied(nlri_hex, "staged by a cycle that never committed");
    }

    /// A duplicate rejection means one of two things, and the id the agent
    /// answers with decides which: a policy the agent still publishes (a second
    /// RD mapped to one VRF) binds to that rule, while a rule only a crashed
    /// cycle ever staged needs the staging set published.
    fn mark_duplicate(
        &mut self,
        nlri_hex: &str,
        holding: u32,
        actual: &HashMap<String, AgentState>,
    ) {
        if actual.values().any(|state| state.publishes(holding)) {
            tracing::info!(
                nlri_hex,
                rule_id = holding,
                "the agent already publishes this policy; binding the second identity to that rule"
            );
            self.installed
                .insert(nlri_hex.to_owned(), Installed { rule_id: holding });
            self.mark_satisfied(nlri_hex);
        } else {
            self.mark_orphaned_stage(nlri_hex);
        }
    }

    async fn install(
        &mut self,
        agent: &AgentClient,
        converted: ConvertedRule,
        actual: &HashMap<String, AgentState>,
        staged: &mut bool,
    ) {
        // A SAFI-134 rule resolves to the VRF its route distinguisher maps to,
        // an instance this client's default-scoped cycle commit cannot publish
        // and whose snapshot the default-scoped dump cannot return. The
        // design's install path therefore carries the commit on the add
        // itself, and the duplicate a later poll answers (the same policy is
        // already published in the mapped instance) binds to that rule.
        if converted.rule.safi == Some(SAFI_FLOW_SPEC_VPN) {
            match agent.committed_add_rule(converted.rule.clone()).await {
                Ok(AddOutcome::Installed(rule_id)) => {
                    tracing::info!(
                        nlri_hex = %converted.nlri_hex,
                        rule_id,
                        actions = ?converted.actions,
                        "vpn flowspec rule installed in its mapped VRF"
                    );
                    self.installed
                        .insert(converted.nlri_hex.clone(), Installed { rule_id });
                    self.mark_satisfied(&converted.nlri_hex);
                }
                Ok(AddOutcome::Duplicate(holding)) => {
                    // a committed add never leaves staged state (a failed
                    // commit rolls back on the agent), so a duplicate is a
                    // policy the agent already publishes in the mapped instance
                    self.installed
                        .insert(converted.nlri_hex.clone(), Installed { rule_id: holding });
                    self.mark_satisfied(&converted.nlri_hex);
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
            return;
        }
        match agent.stage_add_rule(converted.rule.clone()).await {
            Ok(AddOutcome::Installed(rule_id)) => {
                tracing::info!(
                    nlri_hex = %converted.nlri_hex,
                    rule_id,
                    actions = ?converted.actions,
                    "flowspec rule installed"
                );
                self.installed
                    .insert(converted.nlri_hex.clone(), Installed { rule_id });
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
                self.mark_duplicate(&converted.nlri_hex, holding, actual)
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

    /// Stage a replacement the agent accepted, and keep it installed.
    fn adopt(&mut self, converted: &ConvertedRule, rule_id: u32, staged: &mut bool) {
        tracing::info!(
            nlri_hex = %converted.nlri_hex,
            rule_id,
            actions = ?converted.rule.actions,
            "flowspec rule replaced"
        );
        self.installed
            .insert(converted.nlri_hex.clone(), Installed { rule_id });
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
            match agent.del_rule(*old_id, false).await {
                Ok(()) => *staged = true,
                Err(err) => tracing::warn!(
                    nlri_hex = %nlri_hex,
                    rule_id = %old_id,
                    %err,
                    "withdrawing the replaced flowspec rule failed; the next poll retries"
                ),
            }
        }
    }

    /// Replace the rule(s) the agent publishes for one NLRI with the
    /// snapshot's rule. Both mutations are staged and land in the cycle's
    /// single commit; the new rule is staged first so a commit landing in
    /// between still publishes a set that enforces an advertised rule. Only a
    /// full table needs the opposite order: the staging set cannot hold both
    /// rules, so the removal goes first and frees the slot the replacement
    /// needs.
    async fn replace(
        &mut self,
        agent: &AgentClient,
        converted: ConvertedRule,
        old_ids: &[u32],
        actual: &HashMap<String, AgentState>,
        staged: &mut bool,
    ) {
        let hex = converted.nlri_hex.clone();
        match agent.stage_add_rule(converted.rule.clone()).await {
            Ok(AddOutcome::Installed(rule_id)) => {
                self.adopt(&converted, rule_id, staged);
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
                    Ok(AddOutcome::Installed(rule_id)) => self.adopt(&converted, rule_id, staged),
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
                        self.mark_duplicate(&hex, holding, actual)
                    }
                    Err(err) => self.mark_unsatisfied(&hex, &format!("{err}")),
                }
            }
            Ok(AddOutcome::Duplicate(holding)) => self.mark_duplicate(&hex, holding, actual),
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

    /// Stage the removal of the rule installed for `nlri_hex`; the cycle's
    /// commit publishes it. A route gone from the snapshot is one any
    /// client's commit may publish as a deletion, so staging it is safe.
    async fn withdraw(&mut self, agent: &AgentClient, nlri_hex: &str, staged: &mut bool) {
        let Some(rule_id) = self.installed.get(nlri_hex).map(|entry| entry.rule_id) else {
            // the adapter never installed it (or the state was reset): the
            // agent's view governs, and an unknown id is a withdrawal already
            return;
        };
        if self
            .installed
            .iter()
            .any(|(other, entry)| other != nlri_hex && entry.rule_id == rule_id)
        {
            // another identity states the same policy (two RDs, one VRF):
            // withdrawing the rule would take it away from that one too
            self.installed.remove(nlri_hex);
            return;
        }
        match agent.del_rule(rule_id, false).await {
            Ok(()) => {
                self.installed.remove(nlri_hex);
                *staged = true;
                tracing::info!(nlri_hex, rule_id, "flowspec rule withdrawn");
            }
            Err(err) => {
                tracing::warn!(nlri_hex, rule_id, %err, "withdrawing a flowspec rule failed");
            }
        }
    }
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

/// Identity of a path's NLRI for log and unsatisfied bookkeeping. Conversion
/// can fail before an NLRI hex exists, so fall back to the raw bytes gobgpd
/// sent or a compact rendering of the structured rule: two different
/// malformed rules then keep distinct keys instead of sharing one. A VPN path
/// is keyed by its RD as well, because two unmapped rules that differ only in
/// their route distinguisher are two different rules.
fn nlri_identity(path: &api::Path) -> String {
    if !path.nlri_binary.is_empty() {
        return path
            .nlri_binary
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
    }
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
            Some(api::flow_spec_rule::Rule::Mac(_)) => identity.push_str("mac;"),
            None => identity.push_str("empty-rule;"),
        }
    }
    identity
}

#[cfg(test)]
mod tests;
