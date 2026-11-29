use std::sync::Arc;
use std::time::Duration;

use flowspec_common::proto::{Op, RuleJson};

use super::*;
use crate::backend::MapTokenBucket;
use crate::convert::prepare_rule;
use crate::redirect_table::RedirectTable;
use crate::test_support::{
    numeric, prefix_rule, redirect, redirect_unresolved, rule, FakeFib, Faults, ManualClock,
    FAKE_CPUS,
};

fn store() -> RuleStore<FakeFib, ManualClock> {
    RuleStore::new(FakeFib::default(), ManualClock::new())
}

#[tokio::test]
async fn add_rule_stages_without_writing_the_map() {
    let mut store = store();
    let rule_id = store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();
    assert_eq!(rule_id, 1);
    assert_eq!(store.staged.len(), 1);
    assert!(store.active.is_empty());
    assert!(store.backend.buffers.iter().all(Vec::is_empty));
    assert!(store.backend.flips.is_empty());
}

#[tokio::test]
async fn commit_publishes_the_staged_set_to_the_inactive_buffer() {
    let mut store = store();
    store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();
    store
        .add_rule(&prefix_rule("198.51.100.0", 24, 443))
        .unwrap();
    assert_eq!(store.commit().await.unwrap().published, 2);
    assert_eq!(store.backend.active, 1);
    assert_eq!(store.backend.flips, vec![1]);
    assert_eq!(store.backend.buffers[1].len(), 2);
    assert!(store.backend.buffers[0].is_empty());
    let (rules, active) = store.dump();
    assert!(active);
    assert_eq!(rules.len(), 2);
}

#[tokio::test]
async fn commit_orders_the_buffer_by_flowspec_precedence() {
    let mut store = store();
    let broad_rule = prefix_rule("10.0.0.0", 8, 25);
    let narrow_rule = prefix_rule("10.0.2.0", 24, 25);
    let broad = store.add_rule(&broad_rule).unwrap();
    let narrow = store.add_rule(&narrow_rule).unwrap();
    store.commit().await.unwrap();

    assert_eq!(
        store.active.iter().map(|rule| rule.id).collect::<Vec<_>>(),
        vec![narrow, broad]
    );
    assert_eq!(
        store.backend.buffers[1][0],
        prepare_rule(&narrow_rule).unwrap().entry
    );
    assert_eq!(
        store
            .dump()
            .0
            .iter()
            .map(|rule| rule.rule_id)
            .collect::<Vec<_>>(),
        vec![narrow, broad]
    );
}

#[tokio::test]
async fn del_rule_removes_only_the_staged_copy() {
    let mut store = store();
    let first = store.add_rule(&prefix_rule("10.0.0.0", 8, 25)).unwrap();
    store.add_rule(&prefix_rule("10.0.2.0", 24, 25)).unwrap();
    store.commit().await.unwrap();

    store.del_rule(first).unwrap();
    assert_eq!(store.staged.len(), 1);
    assert_eq!(store.active.len(), 2);
}

#[tokio::test]
async fn commit_after_del_publishes_the_remaining_rules() {
    let mut store = store();
    let first = store.add_rule(&prefix_rule("10.0.0.0", 8, 25)).unwrap();
    let second = store.add_rule(&prefix_rule("10.0.2.0", 24, 25)).unwrap();
    store.commit().await.unwrap();
    store.del_rule(first).unwrap();

    assert_eq!(store.commit().await.unwrap().published, 1);
    assert_eq!(store.backend.active, 0);
    assert_eq!(store.backend.buffers[0].len(), 1);
    assert_eq!(
        store.active.iter().map(|rule| rule.id).collect::<Vec<_>>(),
        vec![second]
    );
}

#[tokio::test]
async fn del_rule_rejects_an_unknown_id() {
    let mut store = store();
    let err = store.del_rule(7).unwrap_err();
    assert_eq!(err.code(), "unknown_rule");
}

#[tokio::test]
async fn flush_empties_the_staged_set() {
    let mut store = store();
    store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();
    store.flush(None);
    assert!(store.staged.is_empty());

    assert_eq!(store.commit().await.unwrap().published, 0);
    assert!(store.backend.buffers[1].is_empty());
    assert!(store.dump().0.is_empty());
}

/// A staged rule carries the connection that staged it, which is the scope a
/// destructive discard defaults to (control F6).
#[tokio::test]
async fn a_staged_rule_records_the_connection_that_staged_it() {
    let mut store = store();
    let staged = store
        .stage(
            prepare_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap(),
            Some(7),
        )
        .unwrap();
    let unattributed = store
        .add_rule(&prefix_rule("198.51.100.0", 24, 443))
        .unwrap();

    let pending: Vec<(u32, Option<u64>)> = store
        .pending()
        .iter()
        .map(|row| (row.rule_id, row.staged_by))
        .collect();
    assert_eq!(pending, vec![(staged, Some(7)), (unattributed, None)]);
}

#[tokio::test]
async fn a_scoped_flush_discards_only_that_connections_staging() {
    let mut store = store();
    let mine = store
        .stage(
            prepare_rule(&prefix_rule("10.0.0.0", 8, 25)).unwrap(),
            Some(1),
        )
        .unwrap();
    let theirs = store
        .stage(
            prepare_rule(&prefix_rule("10.0.2.0", 24, 25)).unwrap(),
            Some(2),
        )
        .unwrap();
    store
        .stage(
            prepare_rule(&prefix_rule("10.0.3.0", 24, 443)).unwrap(),
            Some(1),
        )
        .unwrap();

    store.flush(Some(1));
    assert_eq!(
        staged_ids(&store),
        vec![theirs],
        "only connection 1's rules go"
    );
    assert_eq!(
        store.commit().await.unwrap().published,
        1,
        "the discard cannot take the other connection's staging with it"
    );
    assert_eq!(
        store
            .dump()
            .0
            .iter()
            .map(|rule| rule.rule_id)
            .collect::<Vec<_>>(),
        vec![theirs]
    );
    assert!(mine < theirs);

    // a scoped discard with nothing of its own left is a no-op, and the
    // spanning form is what reaches the rest
    store.flush(Some(1));
    assert_eq!(staged_ids(&store), vec![theirs]);
    store.flush(None);
    assert!(store.staged.is_empty());
}

#[tokio::test]
async fn add_rule_rejects_an_invalid_rule_and_keeps_the_staged_set() {
    let mut store = store();
    store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();
    let err = store
        .add_rule(&rule(vec![numeric("mpls-label", Op::Eq, 1)]))
        .unwrap_err();
    assert_eq!(err.code(), "invalid_rule");
    assert_eq!(store.staged.len(), 1);
}

#[tokio::test]
async fn commit_waits_out_the_grace_before_rewriting_the_retired_buffer() {
    let mut store = store();
    store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();
    store.commit().await.unwrap();
    assert!(store.clock.sleeps().is_empty());

    store.clock.advance(Duration::from_millis(150));
    store.commit().await.unwrap();
    assert_eq!(store.clock.sleeps(), vec![Duration::from_millis(50)]);
    assert_eq!(store.backend.active, 0);
}

#[tokio::test]
async fn commit_past_the_grace_does_not_wait() {
    let mut store = store();
    store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();
    store.commit().await.unwrap();

    store
        .clock
        .advance(COMMIT_GRACE + Duration::from_millis(50));
    store.commit().await.unwrap();
    assert!(store.clock.sleeps().is_empty());
    assert_eq!(store.backend.active, 0);
}

#[tokio::test]
async fn stats_sum_slots_and_the_data_plane_global_row() {
    let mut store = store();
    let narrow = store.add_rule(&prefix_rule("10.0.2.0", 24, 25)).unwrap();
    let broad = store.add_rule(&prefix_rule("10.0.0.0", 8, 25)).unwrap();
    store.commit().await.unwrap();
    store.backend.set_slot_stats(0, [2, 3, 4, 5, 6]);
    store.backend.set_slot_stats(1, [7, 8, 9, 10, 11]);
    store.backend.global_stats = [0, 100, 0, 0, 0];

    let snapshot = store.stats().unwrap();
    let (per_rule, global) = (snapshot.per_rule, snapshot.global);
    assert_eq!(per_rule[0].rule_id, narrow);
    assert_eq!(per_rule[0].matched, 2);
    assert_eq!(per_rule[1].rule_id, broad);
    assert_eq!(per_rule[1].dropped, 10);
    assert_eq!(global.matched, 9);
    assert_eq!(global.passed, 111);
    assert_eq!(global.marked, 17);
}

#[tokio::test]
async fn commit_populates_the_retired_generation_with_its_containment_tables() {
    let mut store = store();
    store.add_rule(&prefix_rule("10.1.2.0", 24, 80)).unwrap();
    store.add_rule(&prefix_rule("10.0.0.0", 8, 80)).unwrap();
    store
        .add_rule(&rule(vec![numeric("dst-port", Op::Eq, 8080)]))
        .unwrap();
    store.commit().await.unwrap();

    assert_eq!(store.backend.active, 1);
    let contain = store.backend.contain[1]
        .as_ref()
        .expect("the commit wrote the retired generation's containment tables");
    assert!(
        store.backend.contain[0].is_none(),
        "the generation still serving packets is untouched"
    );
    let keys: Vec<(u8, u32)> = contain
        .v4_keys
        .iter()
        .map(|(key, bucket)| (key.len, *bucket))
        .collect();
    assert_eq!(keys, vec![(24, 0), (8, 1)]);
    assert_eq!(&contain.v4_keys[0].0.pattern[..3], &[10, 1, 2]);
    assert_eq!(contain.rows.len(), 2);
    assert_eq!(contain.rows[0].parent_plus1, 2);
    assert_eq!(contain.cfg.v4_family_start, 0);
    assert_eq!(contain.cfg.v4_family_end, 3);
    assert_eq!(contain.cfg.v4_always_start, 2);
    assert!(contain.v6_keys.is_empty());

    let wrote = store
        .backend
        .calls
        .iter()
        .position(|call| *call == "write_containment")
        .expect("the commit wrote the containment tables");
    let flipped = store
        .backend
        .calls
        .iter()
        .position(|call| *call == "flip_active")
        .expect("the commit flipped ACTIVE");
    assert!(
        wrote < flipped,
        "the tables belong to the generation, so they land before the flip"
    );
}

fn redirect_rule(addr: &str, prefix_len: u8, port: u64, id: u32, ifindex: u32) -> RuleJson {
    let mut rule = prefix_rule(addr, prefix_len, port);
    rule.actions = vec![redirect(id, ifindex)];
    rule
}

#[tokio::test]
async fn a_cross_rule_redirect_id_collision_is_rejected_at_commit() {
    let mut store = store();
    // two distinct rules resolving the same REDIR id to different egress
    // interfaces: the map can hold only one, so publishing both would make
    // dump lie about at least one of them
    store
        .add_rule(&redirect_rule("10.0.2.0", 24, 25, 5, 2))
        .unwrap();
    store
        .add_rule(&redirect_rule("10.0.3.0", 24, 25, 5, 3))
        .unwrap();
    let err = store.commit().await.unwrap_err();
    assert_eq!(err.code(), "invalid_rule");
    assert!(err.to_string().contains("resolves to both 2 and 3"));
    // nothing was published and the failed commit kept the rules staged
    assert_eq!(store.backend.active, 0);
    assert_eq!(store.dump().0.len(), 0);
}

#[tokio::test]
async fn a_redirect_readded_by_the_next_commit_survives_its_removal() {
    let mut store = store();
    let first = store
        .add_rule(&redirect_rule("10.0.0.0", 8, 25, 5, 2))
        .unwrap();
    store.commit().await.unwrap();
    assert_eq!(store.backend.redirects, vec![(5, 2)]);

    store.del_rule(first).unwrap();
    store.commit().await.unwrap();
    assert_eq!(
        store.backend.redirects,
        vec![(5, 2)],
        "the removal is deferred by one commit"
    );

    // the same id comes back pointing at a different egress interface: the
    // queued removal must not delete the entry this commit writes
    store
        .add_rule(&redirect_rule("10.0.0.0", 8, 25, 5, 3))
        .unwrap();
    store.commit().await.unwrap();
    assert_eq!(
        store.backend.redirects,
        vec![(5, 3)],
        "the re-added id keeps the ifindex the new rule resolves to"
    );
    assert!(store.backend.removed_redirects.is_empty());

    store.commit().await.unwrap();
    assert_eq!(
        store.backend.redirects,
        vec![(5, 3)],
        "a later commit keeps the entry too"
    );
}

#[tokio::test]
async fn a_dropped_redirect_is_removed_by_the_following_commit() {
    let mut store = store();
    let first = store
        .add_rule(&redirect_rule("10.0.0.0", 8, 25, 5, 2))
        .unwrap();
    store.commit().await.unwrap();
    store.del_rule(first).unwrap();
    store.commit().await.unwrap();
    assert!(store.backend.removed_redirects.is_empty());
    assert_eq!(store.backend.redirects, vec![(5, 2)]);

    store.commit().await.unwrap();
    assert_eq!(store.backend.removed_redirects, vec![5]);
    assert!(store.backend.redirects.is_empty());
}

#[tokio::test]
async fn a_queued_redirect_removal_runs_before_the_new_entries_are_written() {
    let mut store = store();
    let first = store
        .add_rule(&redirect_rule("10.0.0.0", 8, 25, 5, 2))
        .unwrap();
    store.commit().await.unwrap();
    store.del_rule(first).unwrap();
    store.commit().await.unwrap();
    store
        .add_rule(&redirect_rule("10.0.0.0", 8, 25, 6, 4))
        .unwrap();
    store.commit().await.unwrap();

    let calls = &store.backend.calls;
    let tail = &calls[calls.len() - 8..];
    assert_eq!(
        tail,
        [
            "remove_redirects",
            "write_redirects",
            "write_rules",
            "write_rule_rds",
            "write_containment",
            "migrate_rule_state",
            "flip_active",
            "zero_rule_state"
        ],
        "a full REDIR map must not strand the queued ids behind write_redirects, \
         and the slot state migrates before the flip"
    );
}

#[tokio::test]
async fn a_failing_redirect_removal_publishes_nothing_and_keeps_the_ids_queued() {
    let faults = Arc::new(Faults::default());
    let mut store = RuleStore::new(
        FakeFib::with_faults(Arc::clone(&faults)),
        ManualClock::new(),
    );
    let first = store
        .add_rule(&redirect_rule("10.0.0.0", 8, 25, 5, 2))
        .unwrap();
    store.commit().await.unwrap();
    store.del_rule(first).unwrap();
    store.commit().await.unwrap();
    assert_eq!(store.backend.redirects, vec![(5, 2)]);

    faults.fail_remove_redirects();
    let err = store.commit().await.unwrap_err();
    assert_eq!(err.code(), "commit_failed");
    assert_eq!(store.backend.flips.len(), 2, "no third flip happened");
    assert_eq!(store.backend.redirects, vec![(5, 2)]);
    let (rules, active) = store.dump();
    assert_eq!(
        rules.len(),
        0,
        "the store keeps reporting the set that is really published"
    );
    assert!(active);

    faults.clear();
    store.commit().await.unwrap();
    assert!(
        store.backend.redirects.is_empty(),
        "the queued id is retried by the next commit"
    );
    assert_eq!(store.backend.removed_redirects, vec![5]);
}

#[tokio::test]
async fn a_failing_slot_reset_does_not_report_the_published_commit_as_failed() {
    let faults = Arc::new(Faults::default());
    let mut store = RuleStore::new(
        FakeFib::with_faults(Arc::clone(&faults)),
        ManualClock::new(),
    );
    store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();
    faults.fail_zero_rule_state();

    assert_eq!(store.commit().await.unwrap().published, 1);
    let (rules, active) = store.dump();
    assert_eq!(rules.len(), 1);
    assert!(active, "the flip already published the set");
}

#[tokio::test]
async fn recommitting_an_unchanged_set_keeps_the_slot_state() {
    let mut store = store();
    store.add_rule(&prefix_rule("10.0.0.0", 8, 25)).unwrap();
    store.add_rule(&prefix_rule("10.0.2.0", 24, 25)).unwrap();
    store.commit().await.unwrap();
    assert_eq!(
        store.backend.zeroed_slots,
        vec![0, 1],
        "the first publication has no previous slot state to keep"
    );

    store.backend.zeroed_slots.clear();
    store.backend.set_slot_stats(0, [2, 3, 4, 5, 6]);
    store.backend.set_slot_stats(1, [7, 8, 9, 10, 11]);
    store.commit().await.unwrap();
    assert!(
        store.backend.zeroed_slots.is_empty(),
        "unchanged rules keep their counters and token buckets"
    );
    let per_rule = store.stats().unwrap().per_rule;
    assert_eq!(per_rule[0].matched, 2);
    assert_eq!(per_rule[1].matched, 7);
}

#[tokio::test]
async fn only_the_slot_whose_rule_changed_is_reset() {
    let mut store = store();
    let narrow = store.add_rule(&prefix_rule("10.0.2.0", 24, 25)).unwrap();
    store.add_rule(&prefix_rule("10.0.0.0", 8, 443)).unwrap();
    store.commit().await.unwrap();
    store.backend.zeroed_slots.clear();
    store.backend.set_slot_stats(0, [2, 3, 4, 5, 6]);
    store.backend.set_slot_stats(1, [7, 8, 9, 10, 11]);

    store.del_rule(narrow).unwrap();
    store.add_rule(&prefix_rule("10.0.2.0", 24, 80)).unwrap();
    store.commit().await.unwrap();

    assert_eq!(store.backend.zeroed_slots, vec![0]);
    let per_rule = store.stats().unwrap().per_rule;
    assert_eq!(per_rule[0].matched, 0, "the replaced rule starts fresh");
    assert_eq!(
        per_rule[1].matched, 7,
        "the rule that kept its slot keeps its counters"
    );
}

/// One slot's recorded rows, with a value that differs on every CPU and kind
/// so a migration that drops, duplicates or reorders one fails.
fn recorded_rows(base: u64) -> (Vec<[u64; StatsKind::COUNT]>, Vec<MapTokenBucket>) {
    let stats = (0..FAKE_CPUS)
        .map(|cpu| {
            let seed = base + cpu as u64;
            [seed, seed + 1, seed + 2, seed + 3, seed + 4]
        })
        .collect();
    let tokens = (0..FAKE_CPUS)
        .map(|cpu| MapTokenBucket {
            last_ns: base * 1_000 + cpu as u64,
            tokens: base + cpu as u64,
        })
        .collect();
    (stats, tokens)
}

#[tokio::test]
async fn a_rule_that_shifts_slot_keeps_its_counters_and_bucket() {
    let mut store = store();
    // The /32 is the most specific prefix there is, so it keeps slot 0; the
    // /20 inserted below outranks only the rules after slot 1, which pushes
    // them down as one chain (2 -> 3 -> 4) and leaves slots 0 and 1 in place.
    let pinned = store.add_rule(&prefix_rule("10.0.2.7", 32, 25)).unwrap();
    let near = store.add_rule(&prefix_rule("10.0.2.0", 24, 25)).unwrap();
    let middle = store.add_rule(&prefix_rule("10.0.0.0", 16, 25)).unwrap();
    let far = store.add_rule(&prefix_rule("10.0.0.0", 8, 25)).unwrap();
    let published = |store: &RuleStore<FakeFib, ManualClock>| -> Vec<u32> {
        store.dump().0.iter().map(|rule| rule.rule_id).collect()
    };
    store.commit().await.unwrap();
    assert_eq!(published(&store), vec![pinned, near, middle, far]);
    store.backend.zeroed_slots.clear();

    // Every rule gets its own rows, with a value that differs on every CPU:
    // a token bucket whose last_ns is set is one the data plane has used, so
    // zeroing it would re-grant the full burst and fail the assertion.
    for (slot, base) in [(0, 100), (1, 200), (2, 300), (3, 400)] {
        let (stats, tokens) = recorded_rows(base);
        store.backend.stats[slot] = stats;
        store.backend.tokens[slot] = tokens;
    }
    let recorded_stats = store.backend.stats.clone();
    let recorded_tokens = store.backend.tokens.clone();

    let inserted = store.add_rule(&prefix_rule("10.0.0.0", 20, 25)).unwrap();
    store.commit().await.unwrap();

    assert_eq!(published(&store), vec![pinned, near, inserted, middle, far]);
    assert_eq!(
        store.backend.moved,
        vec![SlotMove { from: 2, to: 3 }, SlotMove { from: 3, to: 4 }],
        "the mapping is by rule id, and a chained move keeps its direction"
    );
    assert_eq!(
        store.backend.stats[0], recorded_stats[0],
        "the untouched rule"
    );
    assert_eq!(store.backend.tokens[0], recorded_tokens[0]);
    assert_eq!(store.backend.stats[1], recorded_stats[1]);
    assert_eq!(store.backend.tokens[1], recorded_tokens[1]);
    assert_eq!(
        store.backend.stats[3], recorded_stats[2],
        "the shifted rule's per-CPU counters"
    );
    assert_eq!(store.backend.tokens[3], recorded_tokens[2]);
    assert_eq!(store.backend.stats[4], recorded_stats[3]);
    assert_eq!(store.backend.tokens[4], recorded_tokens[3]);
    assert_eq!(
        store.backend.stats[2],
        vec![[0; StatsKind::COUNT]; FAKE_CPUS],
        "the slot the new rule took starts fresh"
    );
    assert_eq!(store.backend.zeroed_slots, vec![2]);

    // The summed read the API serves is the same number the rules had before
    // the shift, and only the new rule starts at zero.
    let sum = |base: u64| (0..FAKE_CPUS as u64).map(|cpu| base + cpu).sum::<u64>();
    let per_rule = store.stats().unwrap().per_rule;
    let matched = |id: u32| {
        per_rule
            .iter()
            .find(|stats| stats.rule_id == id)
            .expect("the rule is published")
            .matched
    };
    assert_eq!(matched(pinned), sum(100));
    assert_eq!(matched(near), sum(200));
    assert_eq!(matched(middle), sum(300));
    assert_eq!(matched(far), sum(400));
    assert_eq!(matched(inserted), 0);
}

#[tokio::test]
async fn a_failing_state_migration_publishes_nothing() {
    let faults = Arc::new(Faults::default());
    let mut store = RuleStore::new(
        FakeFib::with_faults(Arc::clone(&faults)),
        ManualClock::new(),
    );
    store.add_rule(&prefix_rule("10.0.0.0", 8, 25)).unwrap();
    store.commit().await.unwrap();
    // the /32 outranks the published /8, so this commit has a slot to move
    store.add_rule(&prefix_rule("10.0.2.7", 32, 25)).unwrap();

    faults.fail_migrate_rule_state();
    assert_eq!(store.commit().await.unwrap_err().code(), "commit_failed");
    assert_eq!(store.backend.flips, vec![1], "no second flip happened");
    let (rules, active) = store.dump();
    assert_eq!(
        rules.len(),
        1,
        "the store keeps reporting the published set"
    );
    assert!(active);
}

#[tokio::test]
async fn add_rule_rejects_an_exact_duplicate_of_a_staged_rule() {
    let mut store = store();
    store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();

    let err = store
        .add_rule(&prefix_rule("192.0.2.0", 24, 25))
        .unwrap_err();
    assert_eq!(err.code(), "invalid_rule");
    assert!(err.to_string().contains("duplicates rule 1"), "{err}");
    assert_eq!(store.staged.len(), 1);
}

#[tokio::test]
async fn add_rule_rejects_a_duplicate_of_a_published_rule() {
    let mut store = store();
    store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();
    store.commit().await.unwrap();

    let err = store
        .add_rule(&prefix_rule("192.0.2.0", 24, 25))
        .unwrap_err();
    assert_eq!(err.code(), "invalid_rule");
    assert!(err.to_string().contains("duplicates rule 1"), "{err}");
}

/// Two rules with byte-identical components and different actions tie in the
/// RFC 8955 §5.1 precedence, so the published order has nothing left to
/// compare but the slot id: which action a packet gets would depend on which
/// add arrived first. The store refuses the second rule instead.
#[tokio::test]
async fn add_rule_rejects_the_same_components_with_a_different_action() {
    let mut store = store();
    store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();

    let err = store
        .add_rule(&redirect_rule("192.0.2.0", 24, 25, 5, 2))
        .unwrap_err();
    assert_eq!(err.code(), "conflicting_action");
    assert!(err.to_string().contains("rule 1"), "{err}");
    assert_eq!(store.staged.len(), 1, "the refused rule is not staged");

    // the refusal consumed no rule id and left the match open to a rule that
    // differs in a component
    let other = store.add_rule(&prefix_rule("192.0.2.0", 24, 26)).unwrap();
    assert_eq!(other, 2);
    assert_eq!(store.staged.len(), 2);
}

#[tokio::test]
async fn add_rule_rejects_a_conflicting_action_against_a_published_rule() {
    let mut store = store();
    store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();
    store.commit().await.unwrap();

    let err = store
        .add_rule(&redirect_rule("192.0.2.0", 24, 25, 5, 2))
        .unwrap_err();
    assert_eq!(err.code(), "conflicting_action");
    assert!(err.to_string().contains("rule 1"), "{err}");
    assert_eq!(store.staged.len(), 1, "the published rule stays staged");
}

#[tokio::test]
async fn add_rule_accepts_a_rule_that_differs_only_in_its_redirect_ifindex() {
    let mut store = store();
    let first = store
        .add_rule(&redirect_rule("192.0.2.0", 24, 25, 5, 2))
        .unwrap();
    store.commit().await.unwrap();
    store.del_rule(first).unwrap();

    let readded = store.add_rule(&redirect_rule("192.0.2.0", 24, 25, 5, 3));
    assert!(readded.is_ok(), "{readded:?}");
}

fn unresolved_redirect_rule(addr: &str, prefix_len: u8, port: u64, id: u32) -> RuleJson {
    let mut rule = prefix_rule(addr, prefix_len, port);
    rule.actions = vec![redirect_unresolved(id)];
    rule
}

#[tokio::test]
async fn a_table_entry_resolves_a_redirect_without_ifindex_at_commit() {
    let mut store = store();
    store.set_redirect_table(
        RedirectTable::parse(r#"[{"target-as2":{"asn":65000,"local":42},"ifindex":5}]"#).unwrap(),
    );
    let rule_id = store
        .add_rule(&unresolved_redirect_rule("192.0.2.0", 24, 25, 42))
        .unwrap();

    assert_eq!(store.commit().await.unwrap().published, 1);
    assert_eq!(store.backend.redirects, vec![(42, 5)]);
    let (rules, _) = store.dump();
    let dumped = rules
        .iter()
        .find(|dumped| dumped.rule_id == rule_id)
        .expect("the resolved rule is published");
    assert_eq!(dumped.rule.actions[0].redirect_id, Some(42));
    assert_eq!(dumped.rule.actions[0].ifindex, Some(5));
}

#[tokio::test]
async fn a_redirect_without_a_table_entry_skips_its_rule_until_the_table_covers_it() {
    let mut store = store();
    let rule_id = store
        .add_rule(&unresolved_redirect_rule("192.0.2.0", 24, 25, 42))
        .unwrap();

    // today's behaviour for an unresolvable redirect: the rule is not
    // published and the REDIR map is not touched; it stays staged so a later
    // commit picks it up once the table lists the target
    assert_eq!(store.commit().await.unwrap().published, 0);
    assert!(store.dump().0.is_empty());
    assert!(store.backend.redirects.is_empty());
    assert_eq!(staged_ids(&store), vec![rule_id]);

    store.set_redirect_table(
        RedirectTable::parse(r#"[{"target-as2":{"asn":65000,"local":42},"ifindex":5}]"#).unwrap(),
    );
    assert_eq!(store.commit().await.unwrap().published, 1);
    assert_eq!(store.backend.redirects, vec![(42, 5)]);
}

#[tokio::test]
async fn an_explicit_redirect_ifindex_publishes_without_a_table() {
    let mut store = store();
    store
        .add_rule(&redirect_rule("192.0.2.0", 24, 25, 7, 3))
        .unwrap();

    assert_eq!(store.commit().await.unwrap().published, 1);
    assert_eq!(store.backend.redirects, vec![(7, 3)]);
}

#[tokio::test]
async fn a_table_resolved_id_conflicting_with_an_explicit_pair_fails_the_commit() {
    let mut store = store();
    store.set_redirect_table(
        RedirectTable::parse(r#"[{"target-as2":{"asn":65000,"local":42},"ifindex":6}]"#).unwrap(),
    );
    store
        .add_rule(&redirect_rule("10.0.2.0", 24, 25, 42, 5))
        .unwrap();
    store
        .add_rule(&unresolved_redirect_rule("10.0.3.0", 24, 25, 42))
        .unwrap();

    let err = store.commit().await.unwrap_err();
    assert_eq!(err.code(), "invalid_rule");
    assert!(err.to_string().contains("resolves to both"), "{err}");
    // the failed commit published nothing and kept both rules staged
    assert!(store.dump().0.is_empty());
}

#[tokio::test]
async fn a_malformed_table_file_keeps_the_previous_table_at_commit() {
    let path = std::env::temp_dir().join(format!(
        "flowspec-agent-store-redirect-table-{}.json",
        std::process::id()
    ));
    std::fs::write(
        &path,
        r#"[{"target-as2":{"asn":65000,"local":42},"ifindex":5}]"#,
    )
    .unwrap();
    let mut store = store();
    store.use_redirect_table(path.clone(), RedirectTable::load(&path).unwrap());
    store
        .add_rule(&unresolved_redirect_rule("192.0.2.0", 24, 25, 42))
        .unwrap();
    store
        .add_rule(&unresolved_redirect_rule("198.51.100.0", 24, 25, 43))
        .unwrap();
    assert_eq!(store.commit().await.unwrap().published, 1);

    // a broken edit keeps the previous table in effect: 43 stays unlisted
    // and skipped while 42 keeps its entry and republishes unchanged
    std::fs::write(&path, "{not json").unwrap();
    assert_eq!(store.commit().await.unwrap().published, 1);
    assert_eq!(store.backend.redirects, vec![(42, 5)]);
    assert_eq!(store.dump().0.len(), 1);

    // the fixed file is picked up at the next commit without a restart
    std::fs::write(
        &path,
        r#"[{"target-as2":{"asn":65000,"local":42},"ifindex":5},{"target-as4":{"asn":4200000000,"local":43},"ifindex":6}]"#,
    )
    .unwrap();
    assert_eq!(store.commit().await.unwrap().published, 2);
    assert_eq!(store.dump().0.len(), 2);
    assert_eq!(store.backend.redirects, vec![(42, 5), (43, 6)]);

    let _ = std::fs::remove_file(&path);
}

fn staged_ids(store: &RuleStore<FakeFib, ManualClock>) -> Vec<u32> {
    store.staged.iter().map(|rule| rule.id).collect()
}

#[test]
fn a_snapshot_holds_only_its_rollback_point() {
    // A snapshot used to be a `Vec<StagedRule>`, so every mutating request
    // copied the whole staged set and a filled table cost n^2/2 rule copies
    // over an n-rule fill.
    assert_eq!(
        std::mem::size_of::<StagedSnapshot>(),
        std::mem::size_of::<u64>(),
        "a snapshot must not carry a copy of the staged set"
    );
}

#[tokio::test]
async fn restore_rewinds_every_staged_mutation_since_the_snapshot() {
    let mut store = store();
    let kept = store.add_rule(&prefix_rule("10.0.0.0", 8, 25)).unwrap();
    let snapshot = store.snapshot();
    store.add_rule(&prefix_rule("10.0.2.0", 24, 25)).unwrap();
    store.del_rule(kept).unwrap();
    let last = store.add_rule(&prefix_rule("10.0.3.0", 24, 443)).unwrap();
    store.flush(None);
    assert!(store.staged.is_empty());

    store.restore(snapshot);

    assert_eq!(staged_ids(&store), vec![kept], "the set as of the snapshot");
    assert_eq!(
        store.staged[0].entry,
        prepare_rule(&prefix_rule("10.0.0.0", 8, 25)).unwrap().entry
    );
    // the rolled-back mutations keep their ids spent, as they always have
    assert_eq!(
        store.add_rule(&prefix_rule("10.0.4.0", 24, 80)).unwrap(),
        last + 1
    );
}

#[tokio::test]
async fn a_scoped_flush_rollback_puts_the_discarded_rules_back_in_order() {
    let mut store = store();
    let mine = store
        .stage(
            prepare_rule(&prefix_rule("10.0.0.0", 8, 25)).unwrap(),
            Some(1),
        )
        .unwrap();
    let theirs = store
        .stage(
            prepare_rule(&prefix_rule("10.0.2.0", 24, 25)).unwrap(),
            Some(2),
        )
        .unwrap();
    let mine_again = store
        .stage(
            prepare_rule(&prefix_rule("10.0.3.0", 24, 443)).unwrap(),
            Some(1),
        )
        .unwrap();
    let snapshot = store.snapshot();

    store.flush(Some(1));
    assert_eq!(staged_ids(&store), vec![theirs]);

    // a failed commit must put the discard back where it was, both rules of
    // the discarded connection in their original positions
    store.restore(snapshot);
    assert_eq!(staged_ids(&store), vec![mine, theirs, mine_again]);
}

#[tokio::test]
async fn a_restore_does_not_revert_another_requests_staged_rule() {
    let mut store = store();
    let first = store.add_rule(&prefix_rule("192.0.2.77", 32, 25)).unwrap();
    let snapshot = store.snapshot();
    store.add_rule(&prefix_rule("192.0.2.88", 32, 25)).unwrap();

    store.restore(snapshot);

    assert_eq!(
        staged_ids(&store),
        vec![first],
        "only the failed request's own staging is rewound"
    );
    assert_eq!(store.commit().await.unwrap().published, 1);
    assert_eq!(
        store
            .dump()
            .0
            .iter()
            .map(|rule| rule.rule_id)
            .collect::<Vec<_>>(),
        vec![first]
    );
}

#[tokio::test]
async fn a_later_snapshot_owns_the_rollback_point() {
    // Every request restores its snapshot inside the same lock hold, so the
    // newest handle is always its own; an older one must never rewind a
    // request that came after it.
    let mut store = store();
    let first_snapshot = store.snapshot();
    let first = store.add_rule(&prefix_rule("192.0.2.77", 32, 25)).unwrap();
    let second_snapshot = store.snapshot();
    store.add_rule(&prefix_rule("192.0.2.88", 32, 25)).unwrap();

    store.restore(second_snapshot);
    assert_eq!(staged_ids(&store), vec![first]);

    store.restore(first_snapshot);
    assert_eq!(
        staged_ids(&store),
        vec![first],
        "a superseded handle must not rewind the request that superseded it"
    );
}

#[tokio::test]
async fn a_commit_publishes_every_rule_staged_before_it() {
    // S26's premise: two clients add and commit concurrently, and each commit
    // publishes the whole staged set, so neither client's rule is lost.
    let mut store = store();
    let first_snapshot = store.snapshot();
    let first = store.add_rule(&prefix_rule("192.0.2.77", 32, 25)).unwrap();
    let second_snapshot = store.snapshot();
    let second = store.add_rule(&prefix_rule("192.0.2.88", 32, 25)).unwrap();

    assert_eq!(store.commit().await.unwrap().published, 2);
    // a publication answers every rollback point taken before it
    store.restore(first_snapshot);
    store.restore(second_snapshot);

    assert_eq!(staged_ids(&store), vec![first, second]);
    let mut published: Vec<u32> = store.dump().0.iter().map(|rule| rule.rule_id).collect();
    published.sort_unstable();
    assert_eq!(published, vec![first, second]);
}

#[tokio::test]
async fn a_failed_commit_restores_the_staged_set_and_lets_the_rule_be_readded() {
    // The gobgp adapter re-installs a rule when it reads back a lost state; a
    // failed commit that left the rule staged would answer that retry with
    // invalid_rule instead.
    let faults = Arc::new(Faults::default());
    let mut store = RuleStore::new(
        FakeFib::with_faults(Arc::clone(&faults)),
        ManualClock::new(),
    );
    let kept = store.add_rule(&prefix_rule("10.0.0.0", 8, 25)).unwrap();
    store.commit().await.unwrap();

    let before = store.snapshot();
    store
        .add_rule(&redirect_rule("10.0.2.0", 24, 25, 5, 2))
        .unwrap();
    faults.fail_flip_active();
    assert_eq!(store.commit().await.unwrap_err().code(), "commit_failed");
    store.restore(before);
    assert_eq!(staged_ids(&store), vec![kept]);

    faults.clear();
    assert!(store
        .add_rule(&redirect_rule("10.0.2.0", 24, 25, 5, 2))
        .is_ok());
    assert_eq!(store.commit().await.unwrap().published, 2);
}

#[tokio::test]
async fn a_failed_flush_commit_puts_the_staged_rules_back() {
    let faults = Arc::new(Faults::default());
    let mut store = RuleStore::new(
        FakeFib::with_faults(Arc::clone(&faults)),
        ManualClock::new(),
    );
    let first = store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();
    let second = store
        .add_rule(&prefix_rule("198.51.100.0", 24, 443))
        .unwrap();

    let before = store.snapshot();
    store.flush(None);
    assert!(store.staged.is_empty());
    faults.fail_flip_active();
    assert_eq!(store.commit().await.unwrap_err().code(), "commit_failed");
    store.restore(before);

    // the snapshot dropped the inverses of the two adds before it, so the
    // flush rollback restores the flushed set instead of unwinding them too
    assert_eq!(staged_ids(&store), vec![first, second]);
}

#[tokio::test]
async fn a_published_commit_retires_its_rollback_point() {
    let mut store = store();
    let before = store.snapshot();
    let added = store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();
    store.commit().await.unwrap();
    assert!(
        store.undo.is_empty(),
        "a publication drops the inverses it answered"
    );

    store.restore(before);

    assert_eq!(
        staged_ids(&store),
        vec![added],
        "a published rule stays staged"
    );
    assert_eq!(store.dump().0.len(), 1);
    assert_eq!(
        store.commit().await.unwrap().published,
        1,
        "and stays published"
    );
}

/// The entries a previous process published. The rule buffers hold only the
/// entry, so a restart's read-back is exactly what the conversion produced.
fn published_entries(rules: &[RuleJson]) -> Vec<FsRuleEntry> {
    rules
        .iter()
        .map(|rule| prepare_rule(rule).unwrap().entry)
        .collect()
}

#[tokio::test]
async fn adopt_pinned_makes_the_published_set_the_staged_and_live_one() {
    // A restart over reused pins: the maps serve these entries and the store
    // has just been constructed empty. Adoption hands ids out in published
    // slot order, so dump names the live set and del resolves against it
    // instead of answering unknown_rule.
    let mut store = store();
    let entries = published_entries(&[
        prefix_rule("192.0.2.0", 24, 25),
        prefix_rule("198.51.100.0", 24, 443),
    ]);

    assert_eq!(store.adopt_pinned(&entries, &[]).unwrap(), 2);

    let (rules, active) = store.dump();
    assert!(
        active,
        "the adopted set is what the maps serve, so dump reports it live"
    );
    assert_eq!(
        rules.iter().map(|rule| rule.rule_id).collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(
        staged_ids(&store),
        vec![1, 2],
        "the adopted set is staged, so the next commit republishes it"
    );
    assert_eq!(
        store.next_id, 3,
        "a new rule continues after the adopted ids"
    );
    assert_eq!(store.active.len(), 2);
    assert_eq!(store.active_redirects, Vec::new());
}

#[tokio::test]
async fn a_commit_after_a_pinned_restart_publishes_the_adopted_set_plus_the_new_rule() {
    // The dangerous half of the restart contract: before the reconcile the new
    // process staged nothing, so the first post-restart add published a
    // one-rule set and the pinned policy vanished from the data plane.
    let mut store = store();
    let entries = published_entries(&[prefix_rule("192.0.2.0", 24, 25)]);
    store.adopt_pinned(&entries, &[]).unwrap();

    let added = store.add_rule(&prefix_rule("203.0.113.0", 24, 80)).unwrap();
    assert_eq!(added, 2);
    assert_eq!(store.commit().await.unwrap().published, 2);

    let mut published: Vec<u32> = store.dump().0.iter().map(|rule| rule.rule_id).collect();
    published.sort_unstable();
    assert_eq!(
        published,
        vec![1, 2],
        "the emergency add must not drop the reconciled set"
    );
    let buffer = usize::try_from(store.backend.active).expect("a buffer index");
    assert_eq!(store.backend.buffers[buffer].len(), 2);
}

#[tokio::test]
async fn del_rule_resolves_against_the_adopted_ids() {
    let mut store = store();
    let entries = published_entries(&[
        prefix_rule("192.0.2.0", 24, 25),
        prefix_rule("198.51.100.0", 24, 443),
    ]);
    store.adopt_pinned(&entries, &[]).unwrap();

    store.del_rule(1).unwrap();
    assert_eq!(staged_ids(&store), vec![2]);
    assert_eq!(
        store.active.len(),
        2,
        "the published set is untouched until the commit"
    );

    assert_eq!(store.commit().await.unwrap().published, 1);
    assert_eq!(
        store
            .dump()
            .0
            .iter()
            .map(|rule| rule.rule_id)
            .collect::<Vec<_>>(),
        vec![2]
    );
}

#[tokio::test]
async fn adopt_pinned_resolves_a_redirect_action_from_the_redir_image() {
    // The entry carries the redirect id; the ifindex lives only in the REDIR
    // map. A rehydrated rule that forgot this pair would program nothing at
    // its next commit and redirect its traffic nowhere.
    let mut store = store();
    let entries = published_entries(&[redirect_rule("198.51.100.0", 24, 443, 42, 9)]);

    assert_eq!(store.adopt_pinned(&entries, &[(42, 9)]).unwrap(), 1);
    let (rules, _) = store.dump();
    let action = &rules[0].rule.actions[0];
    assert_eq!(action.kind, "redirect");
    assert_eq!(action.redirect_id, Some(42));
    assert_eq!(action.ifindex, Some(9));

    assert_eq!(store.commit().await.unwrap().published, 1);
    assert_eq!(store.backend.redirects, vec![(42, 9)]);
    assert_eq!(store.active_redirects, vec![(42, 9)]);
}

#[tokio::test]
async fn adopt_pinned_refuses_an_entry_this_agent_did_not_write() {
    let mut store = store();
    let mut entries = published_entries(&[prefix_rule("192.0.2.0", 24, 25)]);
    entries[0].family = 7;

    let err = store.adopt_pinned(&entries, &[]).unwrap_err();
    assert!(
        format!("{err}").contains("neither IPv4 nor IPv6"),
        "unexpected refusal: {err}"
    );
    assert!(store.staged.is_empty() && store.active.is_empty());
    assert!(
        !store.dump().1,
        "a refused image must not report a published set"
    );
    assert_eq!(store.next_id, 1, "a refusal leaves the id space untouched");

    // a run that stops and starts again is not what a commit writes either:
    // the read-back would silently take a shorter set than the buffer holds
    entries[0].family = 0;
    entries[0].enabled = 0;
    let err = store.adopt_pinned(&entries, &[]).unwrap_err();
    assert!(
        format!("{err}").contains("disabled slot inside the published run"),
        "unexpected refusal: {err}"
    );
}

#[tokio::test]
async fn adopt_pinned_refuses_a_redirect_the_redir_map_does_not_hold() {
    let mut store = store();
    let entries = published_entries(&[redirect_rule("198.51.100.0", 24, 443, 42, 9)]);

    let err = store.adopt_pinned(&entries, &[(7, 3)]).unwrap_err();
    assert!(
        format!("{err}").contains("does not hold"),
        "unexpected refusal: {err}"
    );
    assert!(store.active.is_empty());
}

#[tokio::test]
async fn an_empty_published_run_leaves_the_store_fresh() {
    // Pins that hold no rule (a crash before the first commit) must not turn
    // into "a commit happened": dump stays inactive and ids still start at 1,
    // which is exactly what a fresh boot does.
    let mut store = store();

    assert_eq!(store.adopt_pinned(&[], &[(42, 9)]).unwrap(), 0);
    assert!(!store.dump().1);
    assert_eq!(store.next_id, 1);
    assert_eq!(
        store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap(),
        1
    );
    assert_eq!(store.commit().await.unwrap().published, 1);
}

// --- SAFI-134 RD coverage -------------------------------------------------

/// An RD-framed rule (RD 65000:<assigned>, dst 192.0.2.0/24 + ip-proto tcp),
/// the frame shape the gobgp converter produces.
fn vpn_rule(assigned: u32) -> RuleJson {
    RuleJson {
        components: Vec::new(),
        actions: Vec::new(),
        nlri_hex: Some(format!("100000fde8{assigned:08x}0118c00002038106")),
        family: Some("ipv4".to_owned()),
        safi: Some(flowspec_common::proto::SAFI_FLOW_SPEC_VPN),
    }
}

fn rd(assigned: u32) -> Rd {
    Rd::As2 {
        asn: 65000,
        assigned,
    }
}

// Two route distinguishers mapped to one instance and stating one policy are
// one rule. Binding the second RD records that the rule polices both VPNs, so
// the dump says so and a del can name one without taking the other down.
#[tokio::test]
async fn a_second_rd_binds_into_the_rule_that_already_states_the_policy() {
    let mut store = store();
    let first = store
        .stage(prepare_rule(&vpn_rule(1)).unwrap(), None)
        .unwrap();
    let second = store
        .stage(prepare_rule(&vpn_rule(2)).unwrap(), None)
        .unwrap();
    assert_eq!(first, 1);
    assert_eq!(second, 1, "the policy is already enforced in this instance");
    assert_eq!(store.rule_rds(1), Some(vec![rd(1), rd(2)]));
    assert_eq!(store.commit().await.unwrap().published, 1);

    let (rules, _) = store.dump();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].rds, vec!["as2:65000:1", "as2:65000:2"]);
    assert_eq!(
        rules[0].rule.nlri_hex.as_deref(),
        Some("100000fde8000000010118c00002038106"),
        "the frame keeps the first RD, and rds carries the coverage"
    );

    // Withdrawing one RD leaves the policy live for the other and shrinks the
    // published set only by coverage, not by a rule.
    store.drop_rd(1, rd(2)).unwrap();
    assert_eq!(store.commit().await.unwrap().published, 1);
    let (rules, _) = store.dump();
    assert_eq!(rules[0].rds, vec!["as2:65000:1"]);

    store.drop_rd(1, rd(1)).unwrap();
    assert_eq!(store.commit().await.unwrap().published, 0);
    assert!(store.dump().0.is_empty(), "the last RD takes the rule away");
}

#[tokio::test]
async fn a_rollback_undoes_an_rd_binding() {
    let mut store = store();
    store
        .stage(prepare_rule(&vpn_rule(1)).unwrap(), None)
        .unwrap();
    store.commit().await.unwrap();

    let before = store.snapshot();
    store
        .stage(prepare_rule(&vpn_rule(2)).unwrap(), None)
        .unwrap();
    assert_eq!(store.rule_rds(1), Some(vec![rd(1), rd(2)]));
    store.restore(before);
    assert_eq!(
        store.rule_rds(1),
        Some(vec![rd(1)]),
        "a failed commit must not leave a VPN bound to a rule it never published"
    );
}

#[tokio::test]
async fn a_rollback_puts_a_dropped_rd_back() {
    let mut store = store();
    store
        .stage(prepare_rule(&vpn_rule(1)).unwrap(), None)
        .unwrap();
    store
        .stage(prepare_rule(&vpn_rule(2)).unwrap(), None)
        .unwrap();
    store.commit().await.unwrap();

    let before = store.snapshot();
    store.drop_rd(1, rd(1)).unwrap();
    store.restore(before);
    assert_eq!(store.rule_rds(1), Some(vec![rd(1), rd(2)]));
}

#[tokio::test]
async fn dropping_an_rd_the_rule_does_not_cover_is_rd_not_bound() {
    let mut store = store();
    store
        .stage(prepare_rule(&vpn_rule(1)).unwrap(), None)
        .unwrap();
    let err = store.drop_rd(1, rd(9)).unwrap_err();
    assert_eq!(err.code(), "rd_not_bound", "{err}");
    assert_eq!(store.drop_rd(99, rd(1)).unwrap_err().code(), "unknown_rule");

    // a rehydrated rule whose pin carried no RD table covers no RD at all, and
    // the answer names the missing coverage instead of claiming the whole rule
    // is unknown (a fresh store: adopt_pinned insists on an empty staging set)
    let mut rehydrated = RuleStore::new(FakeFib::default(), ManualClock::new());
    let entries = published_entries(&[vpn_rule(1)]);
    rehydrated.adopt_pinned(&entries, &[]).unwrap();
    let err = rehydrated.drop_rd(1, rd(1)).unwrap_err();
    assert_eq!(err.code(), "rd_not_bound", "{err}");
}

// The RD coverage is userspace-only state the rule entry cannot carry, so a
// commit writes it into the pinned slot table and the adoption reads that half
// back. This is what keeps a rehydrated SAFI-134 rule framed, marked SAFI 134,
// and deletable by RD after an agent-only restart: without it the rule keeps
// policing under a coverage no dump row and no del can name.
#[tokio::test]
async fn a_committed_rd_coverage_survives_the_pinned_restart() {
    let mut first = store();
    first
        .stage(prepare_rule(&vpn_rule(1)).unwrap(), None)
        .unwrap();
    first
        .stage(prepare_rule(&vpn_rule(2)).unwrap(), None)
        .unwrap();
    assert_eq!(first.commit().await.unwrap().published, 1);
    let buffer = usize::try_from(first.backend.active).expect("a buffer index");
    assert_eq!(
        first.backend.rule_rds[buffer],
        vec![vec![rd(1), rd(2)]],
        "the commit pinned the published rule's coverage beside its slot"
    );

    // the restart: the same maps, a store that has adopted nothing
    let pinned_entries = first.backend.buffers[buffer].clone();
    let mut restarted = RuleStore::new(first.backend, ManualClock::new());
    assert_eq!(restarted.adopt_pinned(&pinned_entries, &[]).unwrap(), 1);

    assert_eq!(
        restarted.rule_rds(1),
        Some(vec![rd(1), rd(2)]),
        "the rehydrated rule keeps the coverage the commit pinned"
    );
    let (rules, _) = restarted.dump();
    assert_eq!(rules[0].rds, vec!["as2:65000:1", "as2:65000:2"]);
    assert_eq!(
        rules[0].rule.safi,
        Some(flowspec_common::proto::SAFI_FLOW_SPEC_VPN),
        "the row still names SAFI 134, so the startup sweep can attribute it"
    );
    assert_eq!(
        rules[0].rule.nlri_hex.as_deref(),
        Some("100000fde8000000010118c00002038106"),
        "the row is framed with the first RD again, the identity the adapter matches"
    );

    // a del --rd names the coverage the rule actually carries, so the
    // withdrawal takes one VPN down without touching the other
    restarted.drop_rd(1, rd(2)).unwrap();
    assert_eq!(restarted.commit().await.unwrap().published, 1);
    restarted.drop_rd(1, rd(1)).unwrap();
    assert_eq!(restarted.commit().await.unwrap().published, 0);
    assert!(restarted.dump().0.is_empty());
}

// The restart era of a VPN rule (F080-29): the pinned maps carry no RD, so
// the rehydrated rule enforces without its route distinguisher and the
// adapter re-states the policy at its next poll. That re-add arrives as a
// duplicate of the held rule, and it has to bind the RD into it — otherwise
// every later del --rd names a coverage the rule does not carry.
#[tokio::test]
async fn a_rehydrated_rule_binds_its_rd_when_the_snapshot_re_adds_it() {
    let mut store = store();
    let entries = published_entries(&[vpn_rule(1)]);
    store.adopt_pinned(&entries, &[]).unwrap();
    assert_eq!(
        store.rule_rds(1),
        Some(vec![]),
        "the restart gives the rule no RD"
    );

    let held = store
        .stage(prepare_rule(&vpn_rule(1)).unwrap(), None)
        .unwrap();
    assert_eq!(held, 1, "the re-add is a duplicate of the rehydrated rule");
    assert_eq!(
        store.rule_rds(1),
        Some(vec![rd(1)]),
        "the re-add binds the RD so a del --rd can name it"
    );

    store.drop_rd(1, rd(1)).unwrap();
    assert_eq!(store.commit().await.unwrap().published, 0);
    assert!(
        store.dump().0.is_empty(),
        "the withdrawal takes the rule away"
    );
}

// A rule that is staged but not published is visible as staged, which is the
// only way an operator can see the id of an add they never committed (or one a
// commit skipped).
#[tokio::test]
async fn an_unpublished_rule_is_visible_as_staged_and_leaves_the_staged_view_once_published() {
    let mut store = store();
    assert!(store.pending().is_empty());

    let id = store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();
    assert!(store.dump().0.is_empty(), "nothing is published yet");
    let pending = store.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].rule_id, id);

    store.commit().await.unwrap();
    assert!(
        store.pending().is_empty(),
        "a published rule is not pending"
    );
    assert_eq!(store.dump().0.len(), 1);
}

// The commit says which rules it left behind: a redirect with no explicit
// ifindex and no table entry stays staged, and the reply has to name it
// instead of answering a bare ok.
#[tokio::test]
async fn a_skipped_rule_is_reported_by_the_commit_and_stays_staged() {
    let mut store = store();
    let published = store.add_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();
    let skipped = store
        .add_rule(&unresolved_redirect_rule("198.51.100.0", 24, 443, 42))
        .unwrap();

    let outcome = store.commit().await.unwrap();
    assert_eq!(outcome.published, 1);
    assert_eq!(outcome.skipped, vec![skipped]);
    assert_eq!(store.dump().0.len(), 1);
    let pending: Vec<u32> = store.pending().iter().map(|row| row.rule_id).collect();
    assert_eq!(pending, vec![skipped]);
    assert!(store.dump().0.iter().all(|row| row.rule_id != skipped));
    assert!(store.dump().0.iter().any(|row| row.rule_id == published));
}
