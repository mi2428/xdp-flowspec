//! The staged/published rule store.
//!
//! `staged` is the desired rule table since daemon start; `commit` publishes
//! it wholesale (REDIR entries → inactive RULES buffer → ACTIVE flip) and the
//! next commit waits [`COMMIT_GRACE`] before it rewrites the retired buffer,
//! because a packet may still be walking it.
//!
//! Rule ids are `u32` and are never recycled (`flush` keeps the counter, so a
//! withdrawn rule keeps the id its clients may still name). A daemon that
//! installs more than `u32::MAX - 1` rules over its lifetime answers
//! `rule_id_exhausted` and has to be restarted; at 1000 adds/s that is about
//! 50 days, and the id space is a protocol-wide limit (`rule_id` is a `u32`
//! in the shared request/dump types).
//!
//! Statistics: STATS/TOKENS are slot-indexed PerCpuArrays shared by both rule
//! buffers, so the global row is cumulative since daemon start while a
//! per-rule row belongs to a slot. `commit` moves a published rule's per-CPU
//! rows to the slot it takes in the new layout, so a higher-precedence insert
//! that shifts later rules down does not restart their counters or re-grant
//! their rate-limit buckets. Only a slot whose new occupant has no published
//! state is reset: a rule's entry is immutable under its id and ids are never
//! reused, so a fresh id (or one that left and re-entered the set) starts
//! from zero while every carried-over rule keeps its rows.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use flowspec_common::fib::{
    rule_precedence, FsRuleEntry, StatsKind, ACTION_REDIRECT, CONTAIN_ROW_CANDIDATES,
    CONTAIN_ROW_CAPPED, CONTAIN_ROW_FALLBACKS, CONTAIN_STATS_ROWS, MAP_REDIR, MAX_ACTIONS,
    MAX_RULES,
};
use flowspec_common::proto::{rd_text, ContainStatsJson, DumpedRule, RuleStatsJson};
use flowspec_common::wire::{Rd, MAX_COMPONENTS};

#[cfg(test)]
use flowspec_common::proto::RuleJson;

use crate::contain::{publish_order, warn_containment_limits, ContainPlan, SlotKey};
use crate::convert::{invalid, InvalidRule, PreparedRule};

#[cfg(test)]
use crate::convert::prepare_rule;
use crate::dump::rule_json;
use crate::redirect_table::RedirectTable;

/// A packet may still be reading the retired rule buffer right after the
/// ACTIVE flip; the next commit must wait this long before overwriting it.
pub(crate) const COMMIT_GRACE: Duration = Duration::from_millis(200);

/// The store re-checks the grace after each sleep and refuses to overwrite
/// the retired buffer when the clock did not move. A monotonic clock needs a
/// single sleep; two re-checks leave room for coarse clock resolution while
/// keeping the critical section bounded.
const MAX_GRACE_RECHECKS: usize = 2;

/// One published rule's STATS/TOKENS rows relocating across a commit: `from`
/// is the slot it occupies in the outgoing set, `to` the slot it takes in the
/// set being published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SlotMove {
    pub(crate) from: usize,
    pub(crate) to: usize,
}

pub(crate) trait FibBackend: Send {
    fn active_index(&mut self) -> Result<u32>;
    fn write_rules(&mut self, buffer: u32, entries: &[FsRuleEntry]) -> Result<()>;
    fn flip_active(&mut self, buffer: u32) -> Result<()>;
    /// Program the REDIR entries the published rule set resolves to
    /// (REDIR map key = redirect id, value = egress ifindex).
    fn write_redirects(&mut self, entries: &[(u32, u32)]) -> Result<()>;
    /// Write the route distinguisher coverage of the rules `write_rules` just
    /// put into `buffer` into that generation's half of the pinned slot table.
    ///
    /// The coverage is userspace-only state (the RD decides nothing on the data
    /// plane, and an [`FsRuleEntry`] has no room for it), so the pin is the one
    /// place a restarted process can find out which VPNs a rule it adopts
    /// polices. It travels with the generation, like the rules: the store calls
    /// this while `buffer` is still retired, so an interrupted commit leaves the
    /// ACTIVE half's coverage next to the ACTIVE half's rules.
    fn write_rule_rds(&mut self, buffer: u32, rds: &[Vec<Rd>]) -> Result<()>;
    /// The RD coverage of the ACTIVE generation's first `count` slots, in slot
    /// order: what the last commit wrote, read back before the store adopts the
    /// pinned image. A slot the pins carry no coverage for reads as empty, which
    /// is also the shape of a pin set written before the table existed.
    fn read_rule_rds(&mut self, count: usize) -> Result<Vec<Vec<Rd>>>;
    /// Write the containment tables of `buffer`'s generation: each family's
    /// prefix trie (the keys the trie holds and this plan lacks are removed
    /// first), the bucket rows, and the boundaries row. The store calls this
    /// while `buffer` is still retired, next to the rule write it belongs to.
    fn write_containment(&mut self, buffer: u32, plan: &ContainPlan) -> Result<()>;
    /// The containment walk's counters, summed over CPUs: rows
    /// [`CONTAIN_ROW_CAPPED`] and neighbours.
    fn read_contain_stats(&mut self) -> Result<[u64; CONTAIN_STATS_ROWS as usize]>;
    /// Drop REDIR entries that no published rule references anymore.
    fn remove_redirects(&mut self, ids: &[u32]) -> Result<()>;
    /// Move each rule's per-CPU STATS/TOKENS rows to the slot it takes in
    /// the set being published. The store calls this before the ACTIVE flip,
    /// while the rows still hold the outgoing set's state.
    fn migrate_rule_state(&mut self, moves: &[SlotMove]) -> Result<()>;
    /// Reset the STATS/TOKENS rows of `slots`, whose new occupant has no
    /// published state to carry over (a fresh rule id). Slots of a rule that
    /// kept its slot or was migrated must not be touched: their counters and
    /// token buckets stay meaningful.
    fn zero_rule_state(&mut self, slots: &[usize]) -> Result<()>;
    fn read_stats(&mut self, slot: usize) -> Result<[u64; StatsKind::COUNT]>;
    /// The data plane's counter row for packets that matched no rule.
    fn read_global_stats(&mut self) -> Result<[u64; StatsKind::COUNT]>;
}

pub(crate) trait Clock: Send + Sync {
    fn now(&self) -> Instant;
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

pub(crate) struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move { tokio::time::sleep(duration).await })
    }
}

/// Monotonic record of the last ACTIVE flip, readable without the store
/// lock: the server waits out the retired-buffer grace before it takes the
/// mutex, so a commit can no longer block every other request for 200ms.
pub(crate) struct GraceGate<C: Clock> {
    clock: Arc<C>,
    epoch: Instant,
    /// Nanoseconds since `epoch` of the last flip; [`NEVER_FLIPPED`] before
    /// the first one.
    flipped_at: AtomicU64,
}

const NEVER_FLIPPED: u64 = u64::MAX;

impl<C: Clock> GraceGate<C> {
    fn new(clock: Arc<C>) -> Self {
        let epoch = clock.now();
        Self {
            clock,
            epoch,
            flipped_at: AtomicU64::new(NEVER_FLIPPED),
        }
    }

    /// Time left before the retired buffer may be rewritten (None: no flip
    /// yet, or the grace has already elapsed).
    pub(crate) fn remaining(&self) -> Option<Duration> {
        let flipped = self.flipped_at.load(Ordering::Acquire);
        if flipped == NEVER_FLIPPED {
            return None;
        }
        let elapsed = Duration::from_nanos(self.elapsed_ns().saturating_sub(flipped));
        (elapsed < COMMIT_GRACE).then(|| COMMIT_GRACE - elapsed)
    }

    pub(crate) async fn wait(&self, duration: Duration) {
        self.clock.sleep(duration).await;
    }

    fn mark_flip(&self) {
        self.flipped_at
            .store(self.elapsed_ns().min(NEVER_FLIPPED - 1), Ordering::Release);
    }

    fn elapsed_ns(&self) -> u64 {
        let elapsed = self.clock.now().saturating_duration_since(self.epoch);
        u64::try_from(elapsed.as_nanos()).unwrap_or(NEVER_FLIPPED - 1)
    }
}

#[derive(Debug)]
pub(crate) enum StoreError {
    InvalidRule(InvalidRule),
    /// The policy the rule states is already held by this instance, under the
    /// carried rule id (a second RD mapped to the same VRF states it again).
    Duplicate(u32),
    /// The instance already holds a rule matching byte-identical traffic with
    /// a different action list, under the carried rule id.
    ///
    /// RFC 8955 §5.1 orders a packet's matching rules independently of the
    /// order they were installed, and two rules with the same components have
    /// no precedence between them: the published order falls back to the slot
    /// id, so the action a packet gets would depend on which add arrived
    /// first. The store refuses the second rule instead of publishing that.
    ConflictingAction(u32),
    TableFull,
    IdExhausted,
    UnknownRule(u32),
    /// The rule exists but does not enforce this route distinguisher, so an
    /// RD-scoped withdrawal names no coverage it removes. Distinct from
    /// [`StoreError::UnknownRule`] on purpose: a del that answers this must
    /// stay a retryable failure, because calling it a withdrawal (the way an
    /// unknown rule is) would log a VPN rule as withdrawn while it keeps
    /// policing (F080-29).
    RdNotBound {
        rule_id: u32,
        rd: Rd,
    },
    /// The rule still enforces these route distinguishers, which the VRF table
    /// maps to this instance: deleting it would take down a policy the
    /// operator's table still imports, so the caller has to say which RD it
    /// means or pass `force`.
    RdInUse(Vec<Rd>),
    Backend(anyhow::Error),
}

impl StoreError {
    pub(crate) const fn code(&self) -> &'static str {
        match self {
            Self::InvalidRule(_) | Self::Duplicate(_) => "invalid_rule",
            Self::ConflictingAction(_) => "conflicting_action",
            Self::TableFull => "rule_table_full",
            Self::IdExhausted => "rule_id_exhausted",
            Self::UnknownRule(_) => "unknown_rule",
            Self::RdNotBound { .. } => "rd_not_bound",
            Self::RdInUse(_) => "rd_in_use",
            Self::Backend(_) => "commit_failed",
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRule(err) => write!(formatter, "{err}"),
            Self::Duplicate(rule_id) => write!(
                formatter,
                "the rule duplicates rule {rule_id} (same family, components and actions)"
            ),
            Self::ConflictingAction(rule_id) => write!(
                formatter,
                "the rule matches the same traffic as rule {rule_id} (same family and components) with a different action list, so which action wins would depend on arrival order"
            ),
            Self::TableFull => write!(formatter, "the rule table already holds {MAX_RULES} rules"),
            Self::IdExhausted => formatter.write_str("the rule id space is exhausted"),
            Self::UnknownRule(rule_id) => write!(formatter, "no staged rule with id {rule_id}"),
            Self::RdNotBound { rule_id, rd } => write!(
                formatter,
                "rule {rule_id} does not enforce route distinguisher {rd}"
            ),
            Self::RdInUse(rds) => write!(
                formatter,
                "the rule still enforces route distinguisher(s) {}, which the VRF table still maps: delete one RD at a time, or pass force to drop them all",
                rds.iter()
                    .map(|rd| rd.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::Backend(err) => write!(formatter, "{err}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<anyhow::Error> for StoreError {
    fn from(err: anyhow::Error) -> Self {
        Self::Backend(err)
    }
}

/// Why the startup reconcile refused the rule set the pinned maps hold: the
/// maps do not carry what a commit of this agent writes, so the store cannot
/// prove that the walk it is about to attach sees those rules.
///
/// A refusal is deliberate: the alternative is an agent that reports itself up
/// while the data plane polices nothing, which is the failure an in-place
/// upgrade over a partially pinned map set used to produce.
#[derive(Debug)]
pub(crate) enum ReconcileError {
    /// A published slot that is not a rule entry this agent wrote.
    Corrupt { slot: usize, what: &'static str },
    /// A redirect action whose id the REDIR map does not hold: the data plane
    /// would redirect that traffic nowhere.
    UnresolvedRedirect { slot: usize, redirect_id: u32 },
    /// The pinned RD table could not be read. Adopting the rules without their
    /// coverage would hand the store a VPN rule whose dump does not frame it and
    /// whose RD a `del` cannot name, so the startup refuses instead of serving a
    /// half-known image.
    Pin(anyhow::Error),
}

impl fmt::Display for ReconcileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Corrupt { slot, what } => write!(
                formatter,
                "the published rule in slot {slot} is not an entry this agent writes: {what}"
            ),
            Self::UnresolvedRedirect { slot, redirect_id } => write!(
                formatter,
                "the published rule in slot {slot} redirects to id {redirect_id}, which the {MAP_REDIR} map does not hold"
            ),
            Self::Pin(err) => write!(formatter, "the pinned RD coverage cannot be read: {err}"),
        }
    }
}

impl std::error::Error for ReconcileError {}

/// One stats reply: the per-rule rows, the data plane's no-match row, and the
/// containment walk's routing counters.
pub(crate) struct StatsSnapshot {
    pub(crate) per_rule: Vec<RuleStatsJson>,
    pub(crate) global: RuleStatsJson,
    pub(crate) contain: ContainStatsJson,
}

/// What a commit published: the rule count and the ids it had to leave
/// unpublished (a pending redirect with no table entry). The caller turns the
/// ids into the reply's `skipped` list so a client can tell a published add
/// from one that is only staged.
#[derive(Debug)]
pub(crate) struct CommitOutcome {
    pub(crate) published: usize,
    pub(crate) skipped: Vec<u32>,
}

#[derive(Clone, Debug)]
struct StagedRule {
    id: u32,
    entry: FsRuleEntry,
    /// The route distinguishers a SAFI-134 rule enforces, in binding order.
    /// They stay in userspace: they decide nothing on the data plane (the
    /// instance already scopes the rule) and the entry never carries them.
    /// Two RDs mapped to one instance and stating the same policy are one
    /// rule, so this is a set: a dump prints all of them and a del naming one
    /// drops only that RD's coverage.
    rds: Vec<Rd>,
    /// Explicit (REDIR id, ifindex) resolutions from the JSON API.
    redirects: Vec<(u32, u32)>,
    /// Redirect ids without an explicit ifindex; each resolves through the
    /// operator's route-target table at commit.
    pending_redirects: Vec<u32>,
    /// The control connection that staged this rule, so a discard can be
    /// scoped to the client that staged it. `None` for a rule the startup
    /// reconcile adopted from the pinned maps (no connection staged it).
    staged_by: Option<u64>,
}

/// Rollback point over the staged set, taken before a mutation. The server
/// restores it when the commit that was meant to publish the mutation fails:
/// a commit that returns an error published nothing, so the data plane and
/// the staged set must not drift apart.
///
/// The handle carries no copy of the rules. The store records the inverse of
/// each staging mutation as it applies it, so a request copies only its own
/// change; the previous shape copied the whole staged set on every mutating
/// request, which cost n²/2 rule copies over an n-rule fill.
pub(crate) struct StagedSnapshot {
    /// The rollback point this handle owns; see [`RuleStore::restore`].
    generation: u64,
}

/// The inverse of one staging mutation. The staged set is a `Vec` that
/// `add_rule`/`del_rule`/`flush` change in place, and a rollback point has to
/// put it back without a copy having been taken beforehand.
enum StagedUndo {
    /// `add_rule` pushed the rule with this id.
    Added { id: u32 },
    /// `del_rule` removed this rule from this position.
    Removed {
        position: usize,
        rule: Box<StagedRule>,
    },
    /// A spanning `flush` emptied a set of these rules. A scoped flush records
    /// its removals as [`StagedUndo::Removed`] instead: it leaves the rules of
    /// other connections in place.
    Flushed { rules: Vec<StagedRule> },
    /// `stage` bound a route distinguisher to a rule that already stated the
    /// policy.
    RdBound { id: u32, rd: Rd },
    /// `drop_rd` removed a route distinguisher from a shared rule's coverage.
    RdDropped { id: u32, rd: Rd, index: usize },
}

pub(crate) struct RuleStore<B: FibBackend, C: Clock> {
    backend: B,
    clock: Arc<C>,
    grace: Arc<GraceGate<C>>,
    /// The desired rule set, changed by `add_rule`/`del_rule`/`flush` and
    /// published wholesale by `commit`.
    staged: Vec<StagedRule>,
    /// Inverses of the staging mutations since the newest snapshot, oldest
    /// first. They are applied newest first, which keeps the positions
    /// `del_rule` recorded valid.
    undo: Vec<StagedUndo>,
    /// Bumped by every snapshot, restore and published commit, so a handle
    /// from an earlier request can never rewind a later one.
    undo_generation: u64,
    /// File the operator's route-target table is re-read from at every
    /// commit (None: no table configured, pending redirects stay unresolved).
    redirect_path: Option<PathBuf>,
    /// The table in effect; a commit that cannot re-read the file keeps the
    /// previous one instead of taking the data plane down with a bad edit.
    redirect_table: RedirectTable,
    /// What the data plane serves, in slot (= precedence) order.
    active: Vec<StagedRule>,
    /// The REDIR entries backing `active` (union of their redirects).
    active_redirects: Vec<(u32, u32)>,
    /// Redirect ids that dropped out of the active set and await removal at
    /// the next commit: removing them immediately could strand a packet that
    /// is still walking the just-retired buffer inside the grace window.
    pending_redirect_removals: Vec<u32>,
    committed: bool,
    next_id: u32,
}

impl<B: FibBackend, C: Clock> RuleStore<B, C> {
    pub(crate) fn new(backend: B, clock: C) -> Self {
        let clock = Arc::new(clock);
        let grace = Arc::new(GraceGate::new(Arc::clone(&clock)));
        Self {
            backend,
            clock,
            grace,
            staged: Vec::new(),
            undo: Vec::new(),
            undo_generation: 0,
            redirect_path: None,
            redirect_table: RedirectTable::empty(),
            active: Vec::new(),
            active_redirects: Vec::new(),
            pending_redirect_removals: Vec::new(),
            committed: false,
            next_id: 1,
        }
    }

    /// Take the rule set a previous process published, and the pinned maps
    /// still serve, as this process's staged and published set.
    ///
    /// The startup reconcile has already rebuilt the containment walk from
    /// these same entries (see `backend::reconcile_pinned`), so the adopted
    /// image is the one the data plane serves: `dump` lists it, `del <id>`
    /// resolves against it, and the next commit publishes it again together
    /// with whatever the operator staged, instead of replacing it with a
    /// one-rule set.
    ///
    /// The maps carry no rule id (an [`FsRuleEntry`] has none), so a rehydrated
    /// rule cannot get its original id back: ids are handed out in published
    /// slot order — which is also the slot its counters live in — and `next_id`
    /// continues after them.
    ///
    /// A SAFI-134 rule's route distinguisher coverage travels beside the rule.
    /// It is userspace-only state the entry cannot carry, so the commit writes
    /// it into the pinned RD table ([`FibBackend::write_rule_rds`]) and the
    /// adoption reads the ACTIVE generation's half back: a rehydrated VPN rule
    /// keeps framing its NLRI, keeps its `safi` marker, and a `del --rd` names
    /// the coverage it has. A pin set written before that table existed reads
    /// back empty, which leaves the rule enforcing without its RD — the state
    /// the adapter repairs by re-stating the policy at its next poll.
    ///
    /// A redirect action keeps the ifindex the `REDIR` map holds, which is the
    /// pair the data plane was already redirecting to, rather than re-resolving
    /// through the route-target table at the next commit: a restart must not
    /// move live traffic because the table file changed while the agent was
    /// down.
    ///
    /// An empty published run (a restart over pins that hold nothing) leaves
    /// the store exactly as a fresh one: there is no set to rehydrate and no
    /// commit to report.
    pub(crate) fn adopt_pinned(
        &mut self,
        entries: &[FsRuleEntry],
        redirects: &[(u32, u32)],
    ) -> Result<usize, ReconcileError> {
        debug_assert!(
            self.staged.is_empty() && self.active.is_empty(),
            "the pinned image is adopted at startup, before any rule is staged"
        );
        validate_pinned(entries, redirects)?;
        if entries.is_empty() {
            return Ok(0);
        }
        let pinned_rds = self
            .backend
            .read_rule_rds(entries.len())
            .map_err(ReconcileError::Pin)?;
        let mut adopted: Vec<StagedRule> = Vec::with_capacity(entries.len());
        let mut union: Vec<(u32, u32)> = Vec::new();
        let mut next_id = 1u32;
        let mut with_rds = 0usize;
        for (slot, entry) in entries.iter().enumerate() {
            let mut resolved: Vec<(u32, u32)> = Vec::new();
            for action in &entry.actions[..usize::from(entry.action_count)] {
                if action.kind != ACTION_REDIRECT
                    || resolved.iter().any(|(id, _)| *id == action.redirect_id)
                {
                    continue;
                }
                // validate_pinned resolved every redirect id against the same
                // table, so a miss here is a contract violation, not operator
                // input.
                let ifindex = redirects
                    .iter()
                    .find(|(id, _)| *id == action.redirect_id)
                    .map(|(_, ifindex)| *ifindex)
                    .expect("validate_pinned resolved every redirect id");
                resolved.push((action.redirect_id, ifindex));
            }
            union.extend(resolved.iter().copied());
            let rds = pinned_rds.get(slot).cloned().unwrap_or_default();
            if !rds.is_empty() {
                with_rds += 1;
            }
            adopted.push(StagedRule {
                id: next_id,
                entry: *entry,
                rds,
                redirects: resolved,
                pending_redirects: Vec::new(),
                staged_by: None,
            });
            // the published run is at most MAX_RULES long, so this cannot
            // overflow (MAX_RULES = 16384)
            next_id += 1;
        }
        union.sort_unstable();
        union.dedup();
        let rules = adopted.len();
        self.staged = adopted.clone();
        self.active = adopted;
        self.active_redirects = union;
        self.committed = true;
        self.next_id = next_id;
        self.pending_redirect_removals.clear();
        self.undo.clear();
        self.undo_generation += 1;
        tracing::warn!(
            rules,
            with_rds,
            redirects = self.active_redirects.len(),
            "reconciled the pinned rule set: the maps carry no rule ids, so ids follow the published slot order, and the pinned RD table carried the route distinguisher coverage of {with_rds} of the {rules} rule(s)"
        );
        Ok(rules)
    }

    /// Own the operator's route-target table at `path`, seeded with the
    /// parsed `initial` table. Every commit re-reads the file, so an
    /// out-of-band edit takes effect at the next commit without a restart.
    pub(crate) fn use_redirect_table(&mut self, path: PathBuf, initial: RedirectTable) {
        self.redirect_path = Some(path);
        self.redirect_table = initial;
    }

    /// Replace the table without a backing file (tests).
    #[cfg(test)]
    fn set_redirect_table(&mut self, table: RedirectTable) {
        self.redirect_table = table;
    }

    /// Stage a rule the caller validated from its JSON form.
    #[cfg(test)]
    pub(crate) fn add_rule(&mut self, rule: &RuleJson) -> Result<u32, StoreError> {
        self.stage(prepare_rule(rule).map_err(StoreError::InvalidRule)?, None)
    }

    /// Stage a rule the caller has already validated (the control server
    /// validates once, so it can route a SAFI-134 rule to the instance its
    /// route distinguisher maps to). `staged_by` is the control connection that
    /// asked, so a later discard can be scoped to it (None: staged on behalf of
    /// no connection, as the store's own tests do).
    ///
    /// A second route distinguisher bound to a rule that already states the
    /// policy keeps the rule's original attribution: the rule, and the rollback
    /// that withdraws it, belong to whoever staged it.
    pub(crate) fn stage(
        &mut self,
        prepared: PreparedRule,
        staged_by: Option<u64>,
    ) -> Result<u32, StoreError> {
        // An exact duplicate of a rule that is staged, or still published and
        // not staged for removal, can never match traffic the original does
        // not match: it would only burn one of the MAX_RULES slots. The one
        // exception is a route distinguisher: the policy is already
        // enforced in this instance, and binding the RD records that the same
        // rule polices those VPNs (so a dump shows the coverage and a del can
        // name one). That also covers the restart era (F080-29): a rehydrated
        // rule carries no RD at all, and the snapshot's re-add binds the RD
        // into the held rule, so a later del --rd finds it instead of
        // refusing a coverage the rule never carried.
        //
        // The same match with a DIFFERENT action list is refused rather than
        // staged: see [`HeldMatch::ConflictingAction`].
        if let Some(held) = self.held_match(
            &prepared.entry,
            &prepared.redirects,
            &prepared.pending_redirects,
        ) {
            let duplicate = match held {
                HeldMatch::Duplicate(duplicate) => duplicate,
                // Two rules that match the same traffic with different actions
                // have no precedence between them, so the published order
                // would decide the action by arrival. The refusal is the
                // boundary: an operator who means to change the policy
                // deletes the held rule first.
                HeldMatch::ConflictingAction(held) => {
                    return Err(StoreError::ConflictingAction(held));
                }
            };
            if let Some(rd) = prepared.rd {
                if let Some(position) = self
                    .staged
                    .iter()
                    .position(|rule| rule.id == duplicate && !rule.rds.contains(&rd))
                {
                    self.staged[position].rds.push(rd);
                    self.undo.push(StagedUndo::RdBound { id: duplicate, rd });
                    return Ok(duplicate);
                }
            }
            return Err(StoreError::Duplicate(duplicate));
        }
        if self.staged.len() >= MAX_RULES {
            return Err(StoreError::TableFull);
        }
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(StoreError::IdExhausted)?;
        self.staged.push(StagedRule {
            id,
            entry: prepared.entry,
            rds: prepared.rd.into_iter().collect(),
            redirects: prepared.redirects,
            pending_redirects: prepared.pending_redirects,
            staged_by,
        });
        self.undo.push(StagedUndo::Added { id });
        Ok(id)
    }

    pub(crate) fn del_rule(&mut self, rule_id: u32) -> Result<(), StoreError> {
        let position = self
            .staged
            .iter()
            .position(|rule| rule.id == rule_id)
            .ok_or(StoreError::UnknownRule(rule_id))?;
        let rule = Box::new(self.staged.remove(position));
        self.undo.push(StagedUndo::Removed { position, rule });
        Ok(())
    }

    /// The route distinguishers this rule enforces (None: no staged rule with
    /// that id).
    pub(crate) fn rule_rds(&self, rule_id: u32) -> Option<Vec<Rd>> {
        self.staged
            .iter()
            .find(|rule| rule.id == rule_id)
            .map(|rule| rule.rds.clone())
    }

    /// Whether the staged set holds `rule_id`. The server resolves an unscoped
    /// `del` against it: rule ids are instance-local, so the id alone does not
    /// name one instance's rule.
    pub(crate) fn holds(&self, rule_id: u32) -> bool {
        self.staged.iter().any(|rule| rule.id == rule_id)
    }

    /// Drop one route distinguisher from a rule that enforces several, so the
    /// policy stays live for the RDs that still need it. Dropping the last RD
    /// deletes the rule.
    pub(crate) fn drop_rd(&mut self, rule_id: u32, rd: Rd) -> Result<(), StoreError> {
        let position = self
            .staged
            .iter()
            .position(|rule| rule.id == rule_id)
            .ok_or(StoreError::UnknownRule(rule_id))?;
        let index = self.staged[position]
            .rds
            .iter()
            .position(|bound| *bound == rd)
            .ok_or(StoreError::RdNotBound { rule_id, rd })?;
        if self.staged[position].rds.len() == 1 {
            return self.del_rule(rule_id);
        }
        self.staged[position].rds.remove(index);
        self.undo.push(StagedUndo::RdDropped {
            id: rule_id,
            rd,
            index,
        });
        Ok(())
    }

    /// Discard staged rules: only the ones `client` staged, or every
    /// connection's when it is `None`.
    ///
    /// This is the destructive half of the staging protocol, and the only half
    /// that is scoped. A commit only publishes, and publishing is constructive:
    /// the staged set is the operator's desired table, so a commit spans it
    /// whoever staged it. A discard is what can take another client's work
    /// away, so it reaches only its own connection's rules unless the request
    /// says it spans them all (`flush --all-staged`).
    pub(crate) fn flush(&mut self, client: Option<u64>) {
        let Some(client) = client else {
            // move the set out instead of copying it: a rollback gets the same
            // rules back, allocation included
            let rules = std::mem::take(&mut self.staged);
            self.undo.push(StagedUndo::Flushed { rules });
            return;
        };
        // back to front, so the newest-first replay of these inverses
        // re-inserts each rule at the position it was taken from
        let positions: Vec<usize> = self
            .staged
            .iter()
            .enumerate()
            .filter(|(_, rule)| rule.staged_by == Some(client))
            .map(|(position, _)| position)
            .collect();
        for position in positions.into_iter().rev() {
            let rule = Box::new(self.staged.remove(position));
            self.undo.push(StagedUndo::Removed { position, rule });
        }
    }

    /// Open a rollback point on the staged set without copying it. Only the
    /// newest point counts: the inverses of a mutation a previous request
    /// applied belong to a request that already answered, so they are dropped
    /// here instead of being held alive.
    pub(crate) fn snapshot(&mut self) -> StagedSnapshot {
        self.undo.clear();
        self.undo_generation += 1;
        StagedSnapshot {
            generation: self.undo_generation,
        }
    }

    /// Rewind every staging mutation applied since `snapshot`, newest first.
    /// A handle that is not the newest rollback point is ignored: the staging
    /// it covered was published or taken over by a later request, and
    /// rewinding it now would undo that request's mutation instead. The server
    /// takes its snapshot and restores it inside one hold of the store lock,
    /// so the newest point is always the caller's own.
    pub(crate) fn restore(&mut self, snapshot: StagedSnapshot) {
        if snapshot.generation != self.undo_generation {
            return;
        }
        self.undo_generation += 1;
        while let Some(undo) = self.undo.pop() {
            self.apply_undo(undo);
        }
    }

    fn apply_undo(&mut self, undo: StagedUndo) {
        match undo {
            StagedUndo::Added { id } => {
                if let Some(position) = self.staged.iter().rposition(|rule| rule.id == id) {
                    self.staged.remove(position);
                }
            }
            StagedUndo::Removed { position, rule } => {
                debug_assert!(position <= self.staged.len());
                self.staged.insert(position, *rule);
            }
            StagedUndo::Flushed { rules } => {
                debug_assert!(self.staged.is_empty());
                self.staged = rules;
            }
            StagedUndo::RdDropped { id, rd, index } => {
                if let Some(rule) = self.staged.iter_mut().find(|rule| rule.id == id) {
                    // restore the coverage order too: the first RD frames the
                    // dumped NLRI, so a reordered rollback would re-frame a
                    // published rule
                    rule.rds.insert(index.min(rule.rds.len()), rd);
                }
            }
            StagedUndo::RdBound { id, rd } => {
                if let Some(rule) = self.staged.iter_mut().find(|rule| rule.id == id) {
                    rule.rds.retain(|bound| *bound != rd);
                }
            }
        }
    }

    pub(crate) async fn commit(&mut self) -> Result<CommitOutcome, StoreError> {
        self.refresh_redirect_table().await;
        self.wait_out_grace().await?;

        let active = self.backend.active_index()?;
        let buffer = match active {
            0 => 1,
            1 => 0,
            other => {
                return Err(StoreError::Backend(anyhow::anyhow!(
                    "the ACTIVE map holds invalid rule buffer {other}"
                )))
            }
        };

        let mut published: Vec<StagedRule> = Vec::with_capacity(self.staged.len());
        let mut skipped: Vec<u32> = Vec::new();
        for rule in &self.staged {
            let mut redirects = rule.redirects.clone();
            let mut missing = None;
            for id in &rule.pending_redirects {
                match self.redirect_table.resolve(*id) {
                    Some(ifindex) => redirects.push((*id, ifindex)),
                    None => {
                        missing = Some(*id);
                        break;
                    }
                }
            }
            if let Some(redir_id) = missing {
                // A rule whose redirect cannot resolve is not published at
                // all: publishing it without its redirect would enforce the
                // rest of the action set on traffic that was meant to leave
                // through another VRF. It stays staged and retries at the
                // next commit, so an operator who adds the missing table
                // entry publishes it without re-submitting the rule.
                tracing::warn!(
                    rule = rule.id,
                    redirect_id = redir_id,
                    "skipping a staged rule: its redirect has no explicit ifindex and no route-target table entry"
                );
                skipped.push(rule.id);
                continue;
            }
            published.push(StagedRule {
                id: rule.id,
                entry: rule.entry,
                rds: rule.rds.clone(),
                redirects,
                pending_redirects: Vec::new(),
                staged_by: rule.staged_by,
            });
        }
        published.sort_by(|left, right| {
            publish_order(
                SlotKey {
                    entry: &left.entry,
                    id: left.id,
                },
                SlotKey {
                    entry: &right.entry,
                    id: right.id,
                },
            )
        });
        let entries: Vec<FsRuleEntry> = published.iter().map(|rule| rule.entry).collect();
        let redirects = published_redirects(&published)?;

        // Slot state follows the rule, not the slot: STATS/TOKENS are
        // slot-indexed, so a commit that inserts a higher-precedence rule
        // would otherwise restart the counters and re-grant the rate-limit
        // bucket of every rule it pushes down. Identity is the rule id — ids
        // are never reused and a rule's entry is immutable under its id (a
        // re-add stages a fresh id) — so an id present in both the outgoing
        // and the new set is the same rule and its rows move with it.
        let old_slots: HashMap<u32, usize> = self
            .active
            .iter()
            .enumerate()
            .map(|(slot, rule)| (rule.id, slot))
            .collect();
        let mut moves: Vec<SlotMove> = Vec::new();
        let mut fresh_slots: Vec<usize> = Vec::new();
        for (slot, rule) in published.iter().enumerate() {
            match old_slots.get(&rule.id) {
                Some(&from) if from == slot => {}
                Some(&from) => {
                    debug_assert_eq!(
                        self.active[from].entry, rule.entry,
                        "a rule's entry is immutable under its id"
                    );
                    moves.push(SlotMove { from, to: slot });
                }
                None => fresh_slots.push(slot),
            }
        }

        // Redirect ids queued by an earlier commit left the published set at
        // least one grace window ago, so no packet can resolve them anymore.
        // They go before `write_redirects`: the old order ran this after the
        // flip, where a full REDIR map failed the write first and stranded
        // every queued id until a restart. An id that this commit re-adds must
        // survive — removing it would delete the entry `write_redirects` is
        // about to program.
        let mut stale = std::mem::take(&mut self.pending_redirect_removals);
        stale.retain(|id| !redirects.iter().any(|(new_id, _)| new_id == id));
        if let Err(err) = self.backend.remove_redirects(&stale) {
            // nothing is published yet: keep the ids queued for the next
            // commit and let the caller undo its staging
            self.pending_redirect_removals = stale;
            return Err(StoreError::Backend(err));
        }

        // The REDIR entries must exist before the new rule set goes live; a
        // packet that reads a stale one between the two map writes sees an
        // ifindex that is still valid (REDIR is not part of the double
        // buffer, but per-entry updates are atomic).
        self.backend.write_redirects(&redirects)?;
        // Writing the retired buffer touches no STATS/TOKENS row, and the
        // reset of a fresh slot stays after the flip: zeroing a slot before
        // publishing re-granted its token bucket and wiped counters that the
        // outgoing set was still updating (E6).
        // The retired buffer is about to change: a process killed from here
        // until the flip leaves the ACTIVE generation serving the previous
        // set, which the restart reconcile reads back.
        tracing::info!(
            buffer,
            rules = entries.len(),
            "commit: writing the retired rule buffer"
        );
        self.backend.write_rules(buffer, &entries)?;
        // The RD coverage belongs to the same generation as the rules just
        // written: a restart reads the ACTIVE half of both tables, so an
        // interrupted commit can never pair one set's rules with another's
        // coverage.
        let coverage: Vec<Vec<Rd>> = published.iter().map(|rule| rule.rds.clone()).collect();
        self.backend.write_rule_rds(buffer, &coverage)?;
        // The containment tables belong to the same retired generation, so the
        // first packet that pins `buffer` finds the tries, the bucket rows and
        // the family boundaries that match the slots it walks. The backend
        // removes the keys this plan no longer names before it inserts (C2).
        let plan = ContainPlan::from_slots(&entries);
        self.backend.write_containment(buffer, &plan)?;
        warn_containment_limits(&plan);
        // The new slot's counters and bucket must be the rule's own the
        // instant a packet can first match there, so the rows move before
        // the flip. A packet counted during the swap still lands in the old
        // slot: per-CPU rows are not read atomically, so at most the packets
        // in flight are left behind.
        self.backend.migrate_rule_state(&moves)?;
        self.backend.flip_active(buffer)?;

        // Publish point: the data plane now serves `published`, so the store's
        // view is finalized here, before any best-effort post-processing. A
        // failure below must never turn a published commit into an error: the
        // caller would "roll back" a rule that is live in the data plane.
        let retired_redirects = std::mem::replace(&mut self.active_redirects, redirects);
        self.active = published;
        self.committed = true;
        self.grace.mark_flip();
        // Every rollback point so far is answered by this publication: the
        // rules it published must never be rewound by a handle taken before
        // it.
        self.undo.clear();
        self.undo_generation += 1;
        // ids that just left the published set stay reachable through the
        // buffer that was ACTIVE until this flip; the next commit removes
        // them once its grace window has closed
        self.pending_redirect_removals = retired_redirects
            .iter()
            .filter(|(id, _)| !self.active_redirects.iter().any(|(new_id, _)| new_id == id))
            .map(|(id, _)| *id)
            .collect();

        // Only a slot that received a rule with no published state is reset:
        // a rule that merely moved had its rows migrated above, and a fresh
        // rule id has no state worth keeping. The reset stays after the flip
        // and best-effort — a published commit must not turn into an error —
        // so until it runs the slot holds the previous occupant's rows.
        if let Err(err) = self.backend.zero_rule_state(&fresh_slots) {
            tracing::warn!(
                %err,
                slots = fresh_slots.len(),
                "cannot reset the fresh rule slots; their previous counters and token buckets stay in place"
            );
        }

        tracing::info!(
            rules = entries.len(),
            buffer,
            redirects = self.active_redirects.len(),
            migrated = moves.len(),
            resets = fresh_slots.len(),
            "commit: published the staged rule set"
        );
        Ok(CommitOutcome {
            published: entries.len(),
            skipped,
        })
    }

    /// Re-read the operator's route-target table. A file that fails to parse
    /// keeps the previous table in effect: taking the data plane's redirect
    /// resolution down because of a bad edit would turn every later commit
    /// into a skipped-rule log stream, and the warning names the file to fix.
    ///
    /// The read runs on the blocking pool: it is a `std::fs` read of a path an
    /// operator points at an arbitrary mount, and `commit` holds this instance's
    /// `tokio::Mutex` (0.7.0 control F8). A stalled mount therefore parks one
    /// blocking thread instead of a tokio worker, so the other instances keep
    /// answering while this one's commit waits.
    async fn refresh_redirect_table(&mut self) {
        let Some(path) = self.redirect_path.clone() else {
            return;
        };
        let loaded = tokio::task::spawn_blocking({
            let path = path.clone();
            move || RedirectTable::load(&path)
        })
        .await;
        match loaded {
            Ok(Ok(table)) => self.redirect_table = table,
            Ok(Err(err)) => tracing::warn!(
                %err,
                path = %path.display(),
                "keeping the previous redirect table; fix the file for the next commit"
            ),
            // The blocking task panicked; the table file is still the previous
            // one, which is the same outcome as a failed parse.
            Err(err) => tracing::warn!(
                %err,
                path = %path.display(),
                "the redirect table read did not complete; keeping the previous table"
            ),
        }
    }

    /// Wait out the retired-buffer grace. The server already does this
    /// outside the lock, so a request served from there only sleeps the
    /// residual; the re-check keeps the store safe for direct callers.
    async fn wait_out_grace(&mut self) -> Result<(), StoreError> {
        for _ in 0..MAX_GRACE_RECHECKS {
            let Some(wait) = self.grace.remaining() else {
                return Ok(());
            };
            tracing::debug!(
                wait_ms = wait.as_millis(),
                "waiting out the retired-buffer grace"
            );
            self.clock.sleep(wait).await;
        }
        match self.grace.remaining() {
            None => Ok(()),
            Some(_) => Err(StoreError::Backend(anyhow::anyhow!(
                "the grace clock did not advance; refusing to overwrite the retired rule buffer"
            ))),
        }
    }

    /// The grace record, cloneable without holding the store lock.
    pub(crate) fn grace_gate(&self) -> Arc<GraceGate<C>> {
        Arc::clone(&self.grace)
    }

    /// Time left in the retired-buffer grace (None: safe to publish).
    pub(crate) fn grace_remaining(&self) -> Option<Duration> {
        self.grace.remaining()
    }

    pub(crate) fn dump(&self) -> (Vec<DumpedRule>, bool) {
        let rules = self.active.iter().map(dumped_rule).collect();
        (rules, self.committed)
    }

    /// The staged rules the published set does not hold yet: an add that was
    /// never committed, or one a commit left unpublished because its redirect
    /// does not resolve. `commit` is still the only writer of the data plane,
    /// so this is a view, never a second published set.
    pub(crate) fn pending(&self) -> Vec<DumpedRule> {
        let active: HashSet<u32> = self.active.iter().map(|rule| rule.id).collect();
        self.staged
            .iter()
            .filter(|rule| !active.contains(&rule.id))
            .map(staged_dump_rule)
            .collect()
    }

    pub(crate) fn stats(&mut self) -> Result<StatsSnapshot, StoreError> {
        let mut per_rule = Vec::with_capacity(self.active.len());
        let mut global = RuleStatsJson::default();
        for (slot, rule) in self.active.iter().enumerate() {
            let counts = self.backend.read_stats(slot)?;
            add_counts(&mut global, counts);
            per_rule.push(rule_stats(rule.id, counts));
        }
        add_counts(&mut global, self.backend.read_global_stats()?);
        let contain = self.backend.read_contain_stats()?;
        Ok(StatsSnapshot {
            per_rule,
            global,
            contain: ContainStatsJson {
                capped: contain[CONTAIN_ROW_CAPPED as usize],
                fallbacks: contain[CONTAIN_ROW_FALLBACKS as usize],
                candidates: contain[CONTAIN_ROW_CANDIDATES as usize],
            },
        })
    }

    /// The staged or published rule that already holds the candidate's match,
    /// if any, classified by whether it states the same policy.
    ///
    /// The staged set is consulted first, because it is the desired table: a
    /// staged add or replacement speaks for the published rule it shadows, and
    /// a rule staged for removal hides its published self.
    fn held_match(
        &self,
        entry: &FsRuleEntry,
        redirects: &[(u32, u32)],
        pending_redirects: &[u32],
    ) -> Option<HeldMatch> {
        let classify = |rule: &StagedRule| {
            if !same_match(&rule.entry, entry) {
                return None;
            }
            if rule.entry == *entry
                && same_redirects(
                    &rule.redirects,
                    redirects,
                    &rule.pending_redirects,
                    pending_redirects,
                )
            {
                Some(HeldMatch::Duplicate(rule.id))
            } else if !same_actions(&rule.entry, entry) {
                Some(HeldMatch::ConflictingAction(rule.id))
            } else {
                // the stored and the candidate entry are identical, and they
                // differ only in how their redirect ids resolve: the REDIR map
                // takes one resolution per id, so `published_redirects`
                // refuses the pair at commit if the two disagree
                None
            }
        };
        // The staged set is the desired table, and the add-time refusal reads
        // it alone: a rule that is in the active mirror but no longer staged
        // is staged for removal - its pending deletion frees the match, which
        // is what lets a replacement stage the withdrawal first, add a
        // different action list over it, and land both in one atomic commit
        // (the replacement flows' withdraw-first order).
        self.staged.iter().find_map(classify)
    }
}

/// What the stored set holds for a candidate rule's match.
enum HeldMatch {
    /// The same rule word for word: same family, components, actions and
    /// redirect resolutions.
    Duplicate(u32),
    /// The same match with a different action list, which RFC 8955 §5.1 has no
    /// way to order.
    ConflictingAction(u32),
}

/// Whether two entries match the same traffic, i.e. whether RFC 8955 §5.1 has
/// any precedence to decide between them: the same family, and components that
/// compare equal.
///
/// The comparison is the publication order's own: `rule_precedence` reads the
/// fields the data plane matches on (a prefix by its offset, length and bits,
/// a pair group by its operator and value octets), so two entries it calls
/// equal are the ones `publish_order` can only separate by slot id.
fn same_match(left: &FsRuleEntry, right: &FsRuleEntry) -> bool {
    left.family == right.family && rule_precedence(left, right) == std::cmp::Ordering::Equal
}

/// Byte equality of the action half of two entries whose match is known to be
/// equal. Actions are stored in the order the rule stated them and their order
/// decides how they apply, so a different order is a different action list.
fn same_actions(left: &FsRuleEntry, right: &FsRuleEntry) -> bool {
    let count = usize::from(left.action_count);
    left.action_count == right.action_count && left.actions[..count] == right.actions[..count]
}

/// Order-insensitive equality: two rules that resolve the same ids the same
/// way carry the same action set, whatever the JSON order was.
fn same_redirects(
    left: &[(u32, u32)],
    right: &[(u32, u32)],
    left_pending: &[u32],
    right_pending: &[u32],
) -> bool {
    let pairs = |one: &[(u32, u32)], other: &[(u32, u32)]| {
        one.len() == other.len() && one.iter().all(|entry| other.contains(entry))
    };
    let ids = |one: &[u32], other: &[u32]| {
        one.len() == other.len() && one.iter().all(|id| other.contains(id))
    };
    pairs(left, right) && ids(left_pending, right_pending)
}

#[cfg(test)]
mod tests;

/// Check that `entries` is the rule set a commit writes: one contiguous run of
/// enabled slots, each a rule whose family and counts the data plane can read,
/// with every redirect action resolved by `redirects`.
///
/// The startup reconcile publishes containment tables derived from these
/// entries and then makes them the store's image, so a single entry this agent
/// could not have written means the maps are not a state the process can
/// serve: the caller refuses to start instead of attaching a walk that plans
/// slots nobody validated.
pub(crate) fn validate_pinned(
    entries: &[FsRuleEntry],
    redirects: &[(u32, u32)],
) -> Result<(), ReconcileError> {
    if entries.len() > MAX_RULES {
        return Err(ReconcileError::Corrupt {
            slot: MAX_RULES,
            what: "the published run is longer than the rule table",
        });
    }
    for (slot, entry) in entries.iter().enumerate() {
        if entry.enabled == 0 {
            return Err(ReconcileError::Corrupt {
                slot,
                what: "a disabled slot inside the published run",
            });
        }
        if entry.family > 1 {
            return Err(ReconcileError::Corrupt {
                slot,
                what: "the family byte is neither IPv4 nor IPv6",
            });
        }
        if usize::from(entry.component_count) > MAX_COMPONENTS {
            return Err(ReconcileError::Corrupt {
                slot,
                what: "the component count exceeds the entry's slots",
            });
        }
        if usize::from(entry.action_count) > MAX_ACTIONS {
            return Err(ReconcileError::Corrupt {
                slot,
                what: "the action count exceeds the entry's slots",
            });
        }
        for action in &entry.actions[..usize::from(entry.action_count)] {
            if action.kind == ACTION_REDIRECT
                && !redirects.iter().any(|(id, _)| *id == action.redirect_id)
            {
                return Err(ReconcileError::UnresolvedRedirect {
                    slot,
                    redirect_id: action.redirect_id,
                });
            }
        }
    }
    Ok(())
}

/// Union of the published rules' redirect resolutions, one entry per id.
/// Two published rules that resolve the same id to different egress
/// interfaces would silently program one of the two while `dump` reported
/// each rule its own ifindex, so the conflict is an error instead.
fn published_redirects(published: &[StagedRule]) -> Result<Vec<(u32, u32)>, StoreError> {
    let mut out: Vec<(u32, u32)> = Vec::new();
    for rule in published {
        for (id, ifindex) in &rule.redirects {
            match out.iter().find(|(seen, _)| seen == id) {
                Some((_, existing)) if existing != ifindex => {
                    return Err(StoreError::InvalidRule(invalid(format!(
                        "redirect id {id} resolves to both {existing} and {ifindex} across published rules"
                    ))));
                }
                Some(_) => {}
                None => out.push((*id, *ifindex)),
            }
        }
    }
    Ok(out)
}

fn rule_stats(
    rule_id: u32,
    [matched, passed, sampled, dropped, marked]: [u64; StatsKind::COUNT],
) -> RuleStatsJson {
    RuleStatsJson {
        rule_id,
        matched,
        passed,
        sampled,
        dropped,
        marked,
        vrf: String::new(),
    }
}

/// One store rule in the dump shape. The store has no name of its own, so the
/// server fills `vrf` with the instance the dump was scoped to; the RD
/// coverage travels with the rule because it is the rule's own bookkeeping, in
/// the protocol's canonical text so a client can send it back verbatim.
fn dumped_rule(rule: &StagedRule) -> DumpedRule {
    DumpedRule {
        rule_id: rule.id,
        rule: rule_json(&rule.entry, &rule.redirects, &rule.rds),
        vrf: flowspec_common::vrf::DEFAULT_VRF.to_owned(),
        rds: rule.rds.iter().map(rd_text).collect(),
        staged_by: None,
    }
}

/// A staged rule as a dump row: the published shape plus the connection that
/// staged it, so an operator reading `staged:` sees whose pending work a rule
/// is and a scoped discard is predictable.
fn staged_dump_rule(rule: &StagedRule) -> DumpedRule {
    DumpedRule {
        staged_by: rule.staged_by,
        ..dumped_rule(rule)
    }
}

fn add_counts(
    global: &mut RuleStatsJson,
    [matched, passed, sampled, dropped, marked]: [u64; StatsKind::COUNT],
) {
    global.matched += matched;
    global.passed += passed;
    global.sampled += sampled;
    global.dropped += dropped;
    global.marked += marked;
}
