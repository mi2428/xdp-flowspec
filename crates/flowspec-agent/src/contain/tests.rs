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

// --- capped-walk / full-walk equivalence (F080-06) -------------------------
//
// The data plane's `plan_chain` (crates/flowspec-ebpf/src/contain.rs) records
// the packet's candidate runs and decides the overflow before the first rule is
// evaluated, and S59/S60 pin the routing counters that name the branch. What
// they do not pin is the equivalence the counter split depends on: that the
// capped walk reaches the same verdict as the full tier walk. This re-derives
// it from the published plan. The candidate sequence is the containing buckets
// deepest first followed by the family's always suffix, which is the RFC 8955
// §5.1 published order restricted to the candidate rules, so the first rule the
// capped walk matches is the first rule the tier walk matches. The 65-candidate
// shape differs only in which branch reaches that verdict: the overflow is
// whole-or-nothing, so nothing is ever evaluated twice.

use flowspec_common::eval::{rule_matches, MarkedDscp, PacketView};
use flowspec_common::wire::PROTO_UDP;

/// The S59/S60 shape's shared destination: one /32 bucket, 64 or 65 rules.
const CAP_DST: [u8; 4] = [192, 168, 100, 2];

/// One packet of the shape: UDP to the shared /32, one staging port.
fn cap_packet(port: u16) -> PacketView {
    let mut dst_addr = [0u8; 16];
    dst_addr[..4].copy_from_slice(&CAP_DST);
    PacketView {
        family: Family::Ipv4,
        dst_addr,
        protocol: PROTO_UDP,
        proto_ok: true,
        l4_ok: true,
        packet_len: 64,
        dst_port: port,
        ..PacketView::default()
    }
}

/// The rules S59/S60 stage: one per port, all sharing the /32 prefix.
fn cap_shape(count: u64) -> Vec<RuleJson> {
    (0..count)
        .map(|port| prefix_rule("192.168.100.2", 32, 33000 + port))
        .collect()
}

/// True when a bucket's prefix contains the destination. Bucket keys of one
/// family are distinct, so at most one bucket per length contains the address.
fn contains_dst(key: &PrefixKey, dst: [u8; 4]) -> bool {
    let len = usize::from(key.len);
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    u32::from_be_bytes(dst) & mask == u32::from_be_bytes(key.v4_data()) & mask
}

/// The candidate slot ids a packet plans, in walk order: each containing
/// bucket's run deepest first, then the family's always suffix.
///
/// The chain the data plane follows through `parent_plus1` is exactly the
/// containing buckets ordered by descending prefix length (that is what
/// `parent_links_walk_the_containing_prefixes` asserts above), so reading it
/// off the keys derives the same sequence `plan_chain` records into RUNS.
fn planned_candidates(planned: &ContainPlan, dst: [u8; 4]) -> Vec<u32> {
    let mut chain: Vec<&PlannedBucket> = planned
        .v4
        .buckets
        .iter()
        .filter(|bucket| contains_dst(&bucket.key, dst))
        .collect();
    chain.sort_by_key(|bucket| std::cmp::Reverse(bucket.key.len));
    let mut slots = Vec::new();
    for bucket in chain {
        slots.extend(bucket.row.first..bucket.row.first + bucket.row.count);
    }
    slots.extend(planned.v4.always_start..planned.v4.end);
    slots
}

/// The slot index of the first rule in `order` that matches `pkt`, which is
/// where the walk stops (every rule of the shape drops the packet).
fn first_match(order: &[u32], slots: &[(u32, FsRuleEntry)], pkt: &PacketView) -> Option<u32> {
    order.iter().copied().find(|slot| {
        let (_, entry) = &slots[*slot as usize];
        rule_matches(entry, pkt, MarkedDscp::default())
    })
}

#[test]
fn the_capped_walk_and_the_full_walk_agree_on_the_s59_s60_verdicts() {
    // S59 stages 64 (the cap itself) and S60 stages 65 (one past it); both
    // shapes are one /32 bucket of port-only variants of one prefix.
    for (count, overflows) in [(64u64, false), (65, true)] {
        let (planned, slots) = plan(&cap_shape(count));
        assert_eq!(
            planned.v4.buckets.len(),
            1,
            "one shared prefix is one bucket"
        );
        assert_eq!(
            planned.v4.always_start, planned.v4.end,
            "a prefix-only rule has no always suffix"
        );
        let bucket = planned.v4.buckets[0].row;
        assert_eq!(bucket.first, 0);
        assert_eq!(bucket.count, count as u32);
        assert_eq!(
            bucket.count > MAX_CONTAIN_CANDIDATES,
            overflows,
            "{count} candidates: the cap is inclusive (S59) and one past it overflows (S60)"
        );
        // The commit-time warning names the same family and total the data
        // plane would refuse, so the operator sees the fallback before it runs.
        assert_eq!(
            planned.candidate_overflow(),
            if overflows {
                Some((Family::Ipv4, count as u32))
            } else {
                None
            }
        );

        // The sequence `plan_chain` records when it fits the cap, and would
        // record had the cap been lifted: the published order itself, because
        // this shape is one run and no suffix.
        let capped = planned_candidates(&planned, CAP_DST);
        let full: Vec<u32> = (0..slots.len() as u32).collect();
        assert_eq!(
            capped, full,
            "the planned sequence is the published order: both walk the bucket's run in slot order"
        );

        // A packet at any staged port skips every earlier port's rule and stops
        // at its own, in both orders. The first, middle and last slots are the
        // skip-heavy cases (0, 32 and count-1 rules skipped before the hit).
        for port in [33000u16, 33032, 33000 + count as u16 - 1] {
            let pkt = cap_packet(port);
            let capped_hit = first_match(&capped, &slots, &pkt);
            let full_hit = first_match(&full, &slots, &pkt);
            assert_eq!(
                capped_hit, full_hit,
                "{count} candidates, port {port}: the two walks reached different rules"
            );
            // The verdict is the port's own slot, not slot 0: the ports were
            // compared rather than the first candidate matched by default.
            assert_eq!(
                capped_hit,
                Some((port - 33000) as u32),
                "{count} candidates, port {port}"
            );
        }
        // A port no staged rule names matches nothing in either order.
        let miss = cap_packet(33999);
        assert_eq!(first_match(&capped, &slots, &miss), None);
        assert_eq!(first_match(&full, &slots, &miss), None);

        // The overflow is decided before the first evaluation: past the cap the
        // capped path evaluates nothing and the tier chain runs the whole order
        // instead. The verdict equality above is therefore the fallback's, not
        // a partially-walked prefix's, and no rule is evaluated twice.
        let evaluated = if capped.len() as u32 > MAX_CONTAIN_CANDIDATES {
            0
        } else {
            capped.len() as u32
        };
        assert_eq!(evaluated > 0, !overflows);
    }
}
