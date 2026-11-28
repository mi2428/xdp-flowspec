use super::*;
use crate::convert::prepare_rule;
use crate::test_support::{numeric, prefix, prefix_rule, rule};
use flowspec_common::fib::component_value;
use flowspec_common::proto::{Op, RuleJson};
use flowspec_common::wire::T_DST_PORT;

fn slot_entry(rule: &RuleJson) -> FsRuleEntry {
    prepare_rule(rule).expect("the fixture rule is valid").entry
}

/// The plan of one published set, plus the (id, entry) pairs in slot order.
fn plan(rules: &[RuleJson]) -> (ContainPlan, Vec<(u32, FsRuleEntry)>) {
    let mut slots: Vec<(u32, FsRuleEntry)> = rules
        .iter()
        .enumerate()
        .map(|(index, rule)| (index as u32 + 1, slot_entry(rule)))
        .collect();
    slots.sort_by(|left, right| {
        publish_order(
            SlotKey {
                entry: &left.1,
                id: left.0,
            },
            SlotKey {
                entry: &right.1,
                id: right.0,
            },
        )
    });
    let entries: Vec<FsRuleEntry> = slots.iter().map(|(_, entry)| *entry).collect();
    (ContainPlan::from_slots(&entries), slots)
}

fn v4_key(len: u8, octets: [u8; 4]) -> PrefixKey {
    let mut pattern = [0u8; 16];
    pattern[..4].copy_from_slice(&octets);
    PrefixKey {
        len,
        pattern: masked(pattern, len),
    }
}

fn v6_key(len: u8, octets: [u8; 16]) -> PrefixKey {
    PrefixKey {
        len,
        pattern: masked(octets, len),
    }
}

fn v6_window(addr: &str, len: u8, offset: u8) -> RuleJson {
    let mut component = prefix("dst-prefix", addr, len);
    component.offset = Some(offset);
    rule(vec![component])
}

#[test]
fn bucket_ids_follow_first_appearance_in_the_published_order() {
    let (plan, slots) = plan(&[
        prefix_rule("10.1.2.0", 24, 80),
        prefix_rule("10.0.0.0", 8, 80),
        prefix_rule("0.0.0.0", 0, 80),
        prefix_rule("10.1.0.0", 16, 80),
        rule(vec![numeric("dst-port", Op::Eq, 8080)]),
    ]);
    let keys: Vec<PrefixKey> = plan.v4.buckets.iter().map(|bucket| bucket.key).collect();
    assert_eq!(
        keys,
        vec![
            v4_key(24, [10, 1, 2, 0]),
            v4_key(16, [10, 1, 0, 0]),
            v4_key(8, [10, 0, 0, 0]),
            v4_key(0, [0, 0, 0, 0]),
        ],
        "the deepest containing prefix owns the first bucket id"
    );
    assert_eq!((plan.v4.start, plan.v4.end), (0, 5));
    assert_eq!(plan.v4.always_start, 4, "the port-only rule is the suffix");
    assert_eq!(slots[4].1.components[0].typ, T_DST_PORT);
    assert!(
        plan.v4.buckets.iter().all(|bucket| bucket.row.count == 1),
        "one rule per bucket leaves one-slot runs"
    );
    assert!(plan.v6.buckets.is_empty());
    assert_eq!(
        (plan.v6.start, plan.v6.end, plan.v6.always_start),
        (0, 0, 0),
        "an absent family is the empty range"
    );
}

#[test]
fn parent_links_walk_the_containing_prefixes() {
    let (plan, _) = plan(&[
        prefix_rule("10.1.2.0", 24, 80),
        prefix_rule("10.0.0.0", 8, 80),
        prefix_rule("0.0.0.0", 0, 80),
        prefix_rule("10.1.0.0", 16, 80),
    ]);
    let links: Vec<(u32, u32)> = plan
        .v4
        .buckets
        .iter()
        .map(|bucket| (bucket.row.parent_plus1, bucket.row.depth))
        .collect();
    assert_eq!(
        links,
        vec![(2, 3), (3, 2), (4, 1), (0, 0)],
        "each bucket links to the longest proper containing prefix, plus one"
    );
}

#[test]
fn rules_sharing_a_prefix_form_one_ascending_run() {
    let (plan, slots) = plan(&[
        prefix_rule("10.1.2.0", 24, 443),
        prefix_rule("10.1.2.0", 24, 80),
        prefix_rule("10.0.0.0", 8, 80),
    ]);
    let bucket = &plan.v4.buckets[0];
    assert_eq!(bucket.key, v4_key(24, [10, 1, 2, 0]));
    assert_eq!(bucket.row.first, 0);
    assert_eq!(bucket.row.count, 2);
    assert_eq!(
        (
            component_value(&slots[0].1.components[1]),
            component_value(&slots[1].1.components[1])
        ),
        (80, 443),
        "the run is the published order, ascending"
    );
}

#[test]
fn an_ipv6_prefix_that_is_not_self_containing_stays_in_the_suffix() {
    let (plan, slots) = plan(&[
        v6_window("2001:db8:0:1::", 64, 32),
        v6_window("2001:db8::", 32, 0),
        v6_window("2001:db8:1::", 48, 0),
    ]);
    assert_eq!(plan.v6.start, 0);
    assert_eq!(plan.v6.end, 3);
    assert_eq!(
        plan.v6.always_start, 2,
        "an offset-32 pattern matches bits at that offset, not a leading prefix"
    );
    let keys: Vec<PrefixKey> = plan.v6.buckets.iter().map(|bucket| bucket.key).collect();
    assert_eq!(
        keys,
        vec![
            v6_key(
                48,
                [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            ),
            v6_key(
                32,
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            ),
        ]
    );
    assert_eq!(plan.v6.buckets[0].row.parent_plus1, 2);
    assert_eq!(slots[2].1.components[0].op, 32);
}

#[test]
fn the_two_families_share_one_bucket_id_space() {
    let mut v6 = prefix("dst-prefix", "2001:db8::", 32);
    v6.prefix_len = Some(32);
    let (plan, _) = plan(&[
        prefix_rule("10.0.0.0", 8, 80),
        rule(vec![v6]),
        rule(vec![prefix("dst-prefix", "::", 0)]),
    ]);
    assert_eq!(
        (plan.v4.start, plan.v4.end, plan.v4.always_start),
        (0, 1, 1)
    );
    assert_eq!(
        (plan.v6.start, plan.v6.end, plan.v6.always_start),
        (1, 3, 3)
    );
    assert_eq!(plan.v4.base, 0);
    assert_eq!(
        plan.v6.base, 1,
        "the IPv6 buckets follow the IPv4 ones in the shared table"
    );
    assert_eq!(plan.bucket_rows().len(), 3);
    assert_eq!(plan.v6.bucket_id(1), 2);
}

#[test]
fn padding_bits_do_not_split_one_prefix_into_two_buckets() {
    let narrow = slot_entry(&prefix_rule("10.1.16.0", 20, 80));
    let mut padded = narrow;
    // The IPv4 wire decoder keeps the peer's padding bits: bits 20..24 of a
    // /20 can be set on one encoding and clear on another.
    padded.components[0].val[2] |= 0x0f;
    assert_ne!(narrow, padded);
    let plan = ContainPlan::from_slots(&[narrow, padded]);
    assert_eq!(plan.v4.buckets.len(), 1);
    assert_eq!(plan.v4.buckets[0].key, v4_key(20, [10, 1, 16, 0]));
    assert_eq!(plan.v4.buckets[0].row.count, 2);
    assert_eq!(plan.v4.always_start, 2);
}

#[test]
fn the_stale_keys_are_the_ones_the_plan_dropped() {
    let (plan, _) = plan(&[
        prefix_rule("10.1.2.0", 24, 80),
        prefix_rule("10.0.0.0", 8, 80),
    ]);
    let existing = vec![
        v4_key(24, [10, 1, 2, 0]),
        v4_key(8, [192, 168, 0, 0]),
        v4_key(16, [172, 16, 0, 0]),
    ];
    assert_eq!(
        stale_keys(&existing, &plan.v4),
        vec![v4_key(8, [192, 168, 0, 0]), v4_key(16, [172, 16, 0, 0])],
        "a prefix the plan no longer holds must lose its trie key"
    );
}

#[test]
fn an_always_suffix_past_the_candidate_cap_is_reported() {
    let at_cap: Vec<RuleJson> = (0..MAX_CONTAIN_CANDIDATES)
        .map(|port| rule(vec![numeric("dst-port", Op::Eq, u64::from(port) + 1)]))
        .collect();
    assert_eq!(plan(&at_cap).0.suffix_overflow(), None);

    let mut past_cap = at_cap.clone();
    past_cap.push(rule(vec![numeric("dst-port", Op::Eq, 9999)]));
    assert_eq!(
        plan(&past_cap).0.suffix_overflow(),
        Some((Family::Ipv4, MAX_CONTAIN_CANDIDATES + 1))
    );
}

/// Prefixes nested one inside the next, each holding one rule: every entry is
/// a network address, so the set is a legal covering chain of 192.168.100.2.
fn nested(prefixes: &[(&str, u8)]) -> Vec<RuleJson> {
    prefixes
        .iter()
        .map(|(addr, len)| prefix_rule(addr, *len, 80))
        .collect()
}

#[test]
fn a_chain_of_eight_prefixes_fits_the_depth_cap_and_nine_does_not() {
    let eight = nested(&[
        ("128.0.0.0", 1),
        ("192.0.0.0", 4),
        ("192.0.0.0", 8),
        ("192.160.0.0", 12),
        ("192.168.0.0", 16),
        ("192.168.96.0", 20),
        ("192.168.100.0", 24),
        ("192.168.100.0", 28),
    ]);
    let (planned, _) = plan(&eight);
    assert_eq!(planned.v4.buckets.len(), 8);
    assert_eq!(planned.v4.worst_chain, MAX_CONTAIN_DEPTH);
    assert_eq!(
        planned.depth_overflow(),
        None,
        "eight containing prefixes is the cap itself"
    );
    assert_eq!(planned.v4.worst_total, 8);
    assert_eq!(planned.candidate_overflow(), None);

    let mut nine = eight;
    nine.extend(nested(&[("192.168.100.2", 32)]));
    let (planned, _) = plan(&nine);
    assert_eq!(planned.v4.worst_chain, MAX_CONTAIN_DEPTH + 1);
    assert_eq!(
        planned.depth_overflow(),
        Some((Family::Ipv4, MAX_CONTAIN_DEPTH + 1)),
        "a ninth containing prefix overflows before any rule is evaluated"
    );
    assert_eq!(
        planned.candidate_overflow(),
        None,
        "the depth is what overflows here, not the candidate count"
    );
}

#[test]
fn a_chain_plus_suffix_past_the_candidate_cap_is_reported() {
    let mut at_cap: Vec<RuleJson> = (0..60)
        .map(|port| prefix_rule("192.168.100.2", 32, port + 1))
        .collect();
    at_cap.extend((0..4).map(|port| rule(vec![numeric("dst-port", Op::Eq, 40000 + port)])));
    let (planned, _) = plan(&at_cap);
    assert_eq!(planned.v4.worst_total, MAX_CONTAIN_CANDIDATES);
    assert_eq!(
        planned.candidate_overflow(),
        None,
        "the deepest chain plus the suffix is exactly the cap"
    );
    assert_eq!(planned.suffix_overflow(), None);

    let mut past_cap = at_cap;
    past_cap.push(rule(vec![numeric("dst-port", Op::Eq, 40004)]));
    let (planned, _) = plan(&past_cap);
    assert_eq!(
        planned.candidate_overflow(),
        Some((Family::Ipv4, MAX_CONTAIN_CANDIDATES + 1)),
        "no single bucket is past the cap, but a packet inside one plans past it"
    );
    assert_eq!(
        planned.suffix_overflow(),
        None,
        "the suffix alone still fits; only the chain makes a packet overflow"
    );
}
