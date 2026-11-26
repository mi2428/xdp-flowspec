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
//! A replacement never stages a deletion. The agent's staging set is shared by
//! every control client and a commit publishes it wholesale, so the new rule
//! is committed FIRST and the old one withdrawn with its own committed flip:
//! any commit landing in between still publishes a set that enforces the
//! advertised rule. Only a full table reverses the order (withdraw, then
//! install), and that withdrawal is committed too, so no staged deletion can
//! outlive the adapter.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use flowspec_common::proto::ActionJson;
use flowspec_common::wire::{Family, FsAction};

use crate::agent_client::{AddOutcome, AgentClient};
use crate::api;
use crate::convert::{self, ConvertedRule};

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
}

impl Reconciler {
    pub fn new(redirect_ifindex: Option<u32>) -> Self {
        Self {
            installed: HashMap::new(),
            unsatisfied: HashMap::new(),
            redirect_ifindex,
        }
    }

    /// Fill the ifindex of every redirect action, or refuse the rule when no
    /// egress interface is configured (the agent rejects a redirect without
    /// one, so skipping here keeps the refusal visible in the adapter log).
    fn resolve_redirects(&self, converted: &mut ConvertedRule) -> bool {
        let has_redirect = converted
            .actions
            .iter()
            .any(|action| matches!(action, FsAction::Redirect(_)));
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
        let mut actual = self.agent_state(agent).await;
        // the agent's view governs: entries whose (nlri, id) pair is gone
        // from the dump (restart, operator flush) are forgotten here, so the
        // poll below re-installs them instead of deleting a stranger's rule
        self.installed.retain(|hex, entry| {
            actual
                .get(hex)
                .is_some_and(|state| state.publishes(entry.rule_id))
        });
        self.withdraw_duplicates(agent, &mut actual).await;
        let mut seen = HashSet::new();
        // identities this poll reported (or tried to report) as unenforced
        let mut reported = HashSet::new();
        for path in paths {
            let mut converted = match convert::rule_from_path(path, family) {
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
                self.withdraw(agent, &converted.nlri_hex).await;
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
                self.install(agent, converted).await;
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
            self.replace(agent, converted, &old_ids).await;
        }
        let stale: Vec<String> = self
            .installed
            .keys()
            .filter(|key| !seen.contains(*key))
            .cloned()
            .collect();
        for key in stale {
            self.withdraw(agent, &key).await;
        }
        // drop reasons for rules that left the snapshot, so a poison rule
        // that an operator fixed or withdrew stops being reported
        self.unsatisfied
            .retain(|key, _| seen.contains(key) || reported.contains(key));
    }

    /// An interrupted replacement leaves one NLRI published under two ids
    /// (the new rule committed, the old withdrawal not yet). Keep the newest
    /// rule and withdraw the rest, so the capacity-limited shared table does
    /// not fill with orphans.
    async fn withdraw_duplicates(
        &mut self,
        agent: &AgentClient,
        actual: &mut HashMap<String, AgentState>,
    ) {
        for (hex, state) in actual.iter_mut() {
            if state.duplicates.is_empty() {
                continue;
            }
            for rule_id in std::mem::take(&mut state.duplicates) {
                match agent.del_rule(rule_id, true).await {
                    Ok(()) => tracing::info!(
                        nlri_hex = %hex,
                        rule_id,
                        "withdrew a duplicate flowspec rule left by an interrupted replacement"
                    ),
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

    async fn install(&mut self, agent: &AgentClient, converted: ConvertedRule) {
        match agent.add_rule(converted.rule.clone()).await {
            Ok(rule_id) => {
                tracing::info!(
                    nlri_hex = %converted.nlri_hex,
                    rule_id,
                    actions = ?converted.actions,
                    "flowspec rule installed"
                );
                self.installed
                    .insert(converted.nlri_hex.clone(), Installed { rule_id });
                self.mark_satisfied(&converted.nlri_hex);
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

    /// Replace the rule(s) the agent publishes for one NLRI with the
    /// snapshot's rule. The new rule is committed first and the old ids are
    /// withdrawn afterwards, so every intermediate published state still
    /// enforces an advertised rule: a crash between the flips leaves the rule
    /// installed twice, which the next poll collapses. Only a full table
    /// needs the opposite order — the capacity-limited table cannot hold both
    /// rules — and that withdrawal is committed as well.
    async fn replace(&mut self, agent: &AgentClient, converted: ConvertedRule, old_ids: &[u32]) {
        let hex = converted.nlri_hex.clone();
        match agent.try_add_rule(converted.rule.clone()).await {
            Ok(AddOutcome::Installed(rule_id)) => {
                tracing::info!(
                    nlri_hex = %hex,
                    rule_id,
                    actions = ?converted.actions,
                    "flowspec rule replaced"
                );
                self.installed.insert(hex.clone(), Installed { rule_id });
                self.mark_satisfied(&hex);
                for old_id in old_ids.iter().filter(|old_id| **old_id != rule_id) {
                    if let Err(err) = agent.del_rule(*old_id, true).await {
                        tracing::warn!(
                            nlri_hex = %hex,
                            rule_id = %old_id,
                            %err,
                            "withdrawing the replaced flowspec rule failed; the next poll retries"
                        );
                    }
                }
            }
            Ok(AddOutcome::TableFull) => {
                tracing::warn!(
                    nlri_hex = %hex,
                    "the rule table is full; withdrawing the old rule before installing its replacement"
                );
                for old_id in old_ids {
                    if let Err(err) = agent.del_rule(*old_id, true).await {
                        tracing::warn!(
                            nlri_hex = %hex,
                            rule_id = %old_id,
                            %err,
                            "withdrawing the old flowspec rule failed"
                        );
                    }
                }
                self.installed.remove(&hex);
                self.install(agent, converted).await;
            }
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

    /// Withdraw the rule installed for `nlri_hex`. The removal is committed
    /// right away: a staged deletion would be invisible to the reconciler and
    /// the next commit by any client would publish it.
    async fn withdraw(&mut self, agent: &AgentClient, nlri_hex: &str) {
        let Some(rule_id) = self.installed.get(nlri_hex).map(|entry| entry.rule_id) else {
            // the adapter never installed it (or the state was reset): the
            // agent's view governs, and an unknown id is a withdrawal already
            return;
        };
        match agent.del_rule(rule_id, true).await {
            Ok(()) => {
                self.installed.remove(nlri_hex);
                tracing::info!(nlri_hex, rule_id, "flowspec rule withdrawn");
            }
            Err(err) => {
                tracing::warn!(nlri_hex, rule_id, %err, "withdrawing a flowspec rule failed");
            }
        }
    }
}

/// Identity of a path's NLRI for log and unsatisfied bookkeeping. Conversion
/// can fail before an NLRI hex exists, so fall back to the raw bytes gobgpd
/// sent or a compact rendering of the structured rule: two different
/// malformed rules then keep distinct keys instead of sharing one.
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
            let mut identity = String::from("flowspec:");
            for rule in &flow_spec.rules {
                match &rule.rule {
                    Some(api::flow_spec_rule::Rule::IpPrefix(prefix)) => {
                        identity.push_str(&format!(
                            "prefix:{}:{}/{}@{};",
                            prefix.r#type, prefix.prefix, prefix.prefix_len, prefix.offset
                        ))
                    }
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
        Some(api::nlri::Nlri::Prefix(prefix)) => {
            format!("prefix:{}/{}", prefix.prefix, prefix.prefix_len)
        }
        _ => "<no-flowspec-nlri>".to_owned(),
    }
}

#[cfg(test)]
mod tests;
