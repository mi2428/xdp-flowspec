use flowspec_common::fib::component_value;
use flowspec_common::proto::{ActionJson, ComponentJson, Op, RuleJson};

use super::*;
use crate::test_support::{
    bitmask, discard, numeric, pairs, prefix, prefix_rule, redirect, redirect_unresolved, rule,
};

fn entry_of(rule: &RuleJson) -> PreparedRule {
    prepare_rule(rule).unwrap()
}

/// RD 65000:1 framing dst 192.0.2.0/24 + ip-protocol tcp (RFC 8955 §8).
const VPN_HEX: &str = "100000fde8000000010118c00002038106";

fn vpn_rule() -> RuleJson {
    RuleJson {
        components: Vec::new(),
        actions: vec![discard()],
        nlri_hex: Some(VPN_HEX.to_owned()),
        family: Some("ipv4".to_owned()),
        safi: Some(SAFI_FLOW_SPEC_VPN),
    }
}

// A SAFI-134 rule decodes its route distinguisher and the components behind
// it; the RD is the rule's VPN scope and the entry is the one a SAFI-133 rule
// with the same components produces.
#[test]
fn a_safi_134_rule_decodes_its_rd_and_the_same_entry() {
    let vpn = entry_of(&vpn_rule());
    assert_eq!(
        vpn.rd,
        Some(Rd::As2 {
            asn: 65000,
            assigned: 1
        })
    );

    let flat = RuleJson {
        components: Vec::new(),
        actions: vec![discard()],
        nlri_hex: Some("080118c00002038106".to_owned()),
        family: Some("ipv4".to_owned()),
        safi: None,
    };
    let flat = entry_of(&flat);
    assert_eq!(flat.rd, None);
    assert_eq!(flat.entry, vpn.entry, "the RD never reaches the entry");
}

// The SAFI selector is mandatory: without it the RD-framed bytes are read as
// the global table, which is the widen-the-scope failure the SAFI exists to
// prevent.
#[test]
fn an_rd_framed_nlri_is_not_a_safi_133_rule() {
    let mut global = vpn_rule();
    global.safi = None;
    let err = prepare_rule(&global).unwrap_err();
    assert!(err.to_string().contains("invalid nlri_hex"), "{err}");
}

#[test]
fn a_safi_134_rule_cannot_be_built_from_components() {
    let mut structured = prefix_rule("192.0.2.0", 24, 25);
    structured.safi = Some(SAFI_FLOW_SPEC_VPN);
    let err = prepare_rule(&structured).unwrap_err();
    assert!(
        err.to_string()
            .contains("carries its RD-scoped components as nlri_hex"),
        "{err}"
    );
}

#[test]
fn an_unknown_safi_is_rejected() {
    let mut rule = prefix_rule("192.0.2.0", 24, 25);
    rule.safi = Some(135);
    let err = prepare_rule(&rule).unwrap_err();
    assert!(err.to_string().contains("unknown safi 135"), "{err}");
}

#[test]
fn structured_rule_flattens_into_the_expected_entry() {
    let entry = entry_of(&prefix_rule("192.0.2.0", 24, 443));
    assert_eq!(entry.entry.component_count, 2);
    assert_eq!(entry.entry.components[0].typ, T_DST_PREFIX);
    assert_eq!(entry.entry.components[0].len, 24);
    assert_eq!(&entry.entry.components[0].val[..3], &[192, 0, 2]);
    assert_eq!(entry.entry.components[1].typ, T_DST_PORT);
    assert_eq!(component_value(&entry.entry.components[1]), 443);
    assert_eq!(entry.entry.components[1].op & OP_END, OP_END);
    assert_eq!(entry.entry.action_count, 1);
    assert_eq!(
        entry.entry.actions[0].kind,
        flowspec_common::fib::ACTION_RATE_BYTES
    );
}

#[test]
fn nlri_hex_and_structured_forms_build_the_same_entry() {
    let hex = RuleJson {
        components: Vec::new(),
        actions: vec![discard()],
        nlri_hex: Some("0b0118c00002038106048119".to_owned()),
        family: None,
        safi: None,
    };
    let structured = rule(vec![
        prefix("dst-prefix", "192.0.2.0", 24),
        numeric("ip-protocol", Op::Eq, 6),
        numeric("port", Op::Eq, 25),
    ]);
    assert_eq!(entry_of(&hex), entry_of(&structured));
}

#[test]
fn components_are_sorted_into_strict_type_order() {
    let unordered = rule(vec![
        numeric("dst-port", Op::Eq, 443),
        prefix("dst-prefix", "192.0.2.0", 24),
    ]);
    let ordered = rule(vec![
        prefix("dst-prefix", "192.0.2.0", 24),
        numeric("dst-port", Op::Eq, 443),
    ]);
    let entry = entry_of(&unordered);
    assert_eq!(entry, entry_of(&ordered));
    assert_eq!(entry.entry.components[0].typ, T_DST_PREFIX);
}

#[test]
fn ipv6_offset_prefix_places_the_pattern_bits() {
    let mut component = prefix("src-prefix", "::1234:5678:9a00:0", 104);
    component.offset = Some(64);
    let entry = entry_of(&rule(vec![component]));
    let prefix = entry.entry.components[0];
    assert_eq!((prefix.len, prefix.op), (104, 64));
    assert_eq!(&prefix.val[..5], &[0x12, 0x34, 0x56, 0x78, 0x9a]);
}

#[test]
fn multiple_values_in_one_component_flatten_into_a_pair_run() {
    let entry = entry_of(&rule(vec![pairs("dst-port", &[80, 443])]));
    assert_eq!(entry.entry.component_count, 2);
    assert_eq!(component_value(&entry.entry.components[0]), 80);
    assert_eq!(entry.entry.components[0].op & OP_END, 0);
    assert_eq!(component_value(&entry.entry.components[1]), 443);
    assert_eq!(entry.entry.components[1].op & OP_END, OP_END);
}

#[test]
fn accepts_the_fragment_bitmask_operand() {
    let entry = entry_of(&rule(vec![bitmask(
        "fragment",
        Op::Match,
        u64::from(FRAG_ISF),
    )]));
    assert_eq!(entry.entry.component_count, 1);
    assert_eq!(
        component_value(&entry.entry.components[0]),
        u64::from(FRAG_ISF)
    );
    assert_eq!(entry.entry.components[0].op & OP_MATCH, OP_MATCH);
}

#[test]
fn redirect_actions_carry_their_id_into_the_entry() {
    let mut with_redirect = prefix_rule("192.0.2.0", 24, 25);
    with_redirect.actions = vec![redirect(7, 42)];
    let prepared = entry_of(&with_redirect);
    assert_eq!(
        prepared.entry.actions[0].kind,
        flowspec_common::fib::ACTION_REDIRECT
    );
    assert_eq!(prepared.entry.actions[0].redirect_id, 7);
    assert_eq!(prepared.redirects, vec![(7, 42)]);
}

#[test]
fn redirects_of_one_rule_share_the_redir_map() {
    let mut two_ids = prefix_rule("192.0.2.0", 24, 25);
    two_ids.actions = vec![redirect(7, 42), redirect(8, 43)];
    let prepared = entry_of(&two_ids);
    assert_eq!(prepared.redirects, vec![(7, 42), (8, 43)]);
    // the entry keeps both actions, in JSON order
    assert_eq!(prepared.entry.action_count, 2);
    assert_eq!(prepared.entry.actions[0].redirect_id, 7);
    assert_eq!(prepared.entry.actions[1].redirect_id, 8);
}

#[test]
fn a_redirect_without_ifindex_is_pending_for_the_route_target_table() {
    let mut unresolved = prefix_rule("192.0.2.0", 24, 25);
    unresolved.actions = vec![redirect_unresolved(7)];
    let prepared = entry_of(&unresolved);
    assert!(prepared.redirects.is_empty());
    assert_eq!(prepared.pending_redirects, vec![7]);
    assert_eq!(prepared.entry.actions[0].redirect_id, 7);

    // an explicit pair is authoritative: a pending entry for the same id
    // would never be consulted, so it is dropped
    let mut mixed = prefix_rule("192.0.2.0", 24, 25);
    mixed.actions = vec![redirect_unresolved(7), redirect(7, 5)];
    let prepared = entry_of(&mixed);
    assert_eq!(prepared.redirects, vec![(7, 5)]);
    assert!(prepared.pending_redirects.is_empty());
}

#[test]
fn rejects_dscp_above_63() {
    let err = prepare_rule(&rule(vec![numeric("dscp", Op::Eq, 64)])).unwrap_err();
    assert!(err.to_string().contains("exceeds 63"), "{err}");
}

#[test]
fn rejects_an_unknown_component_type() {
    let err = prepare_rule(&rule(vec![numeric("mpls-label", Op::Eq, 1)])).unwrap_err();
    assert!(err.to_string().contains("unknown component type"), "{err}");
}

#[test]
fn rejects_fragment_mask_bits_outside_the_rfc_set() {
    let err = prepare_rule(&rule(vec![bitmask("fragment", Op::Match, 0x10)])).unwrap_err();
    assert!(err.to_string().contains("selects no bit"), "{err}");
}

#[test]
fn ipv6_fragment_mask_drops_the_df_bit_instead_of_rejecting_it() {
    let mut with_df = rule(vec![bitmask("fragment", Op::Match, 0x05)]);
    with_df.family = Some("ipv6".to_owned());
    let entry = entry_of(&with_df);
    assert_eq!(
        component_value(&entry.entry.components[0]),
        u64::from(FRAG_FF),
        "DF has no IPv6 bit; the rest of the composite mask applies"
    );
}

#[test]
fn ipv6_fragment_mask_of_only_the_df_bit_is_rejected() {
    let mut df_only = rule(vec![bitmask("fragment", Op::Match, 0x01)]);
    df_only.family = Some("ipv6".to_owned());
    let err = prepare_rule(&df_only).unwrap_err();
    assert!(err.to_string().contains("selects no bit"), "{err}");
}

#[test]
fn ipv6_fragment_mask_of_the_reserved_bits_is_rejected() {
    let mut reserved = rule(vec![bitmask("fragment", Op::Match, 0x10)]);
    reserved.family = Some("ipv6".to_owned());
    let err = prepare_rule(&reserved).unwrap_err();
    assert!(err.to_string().contains("selects no bit"), "{err}");
}

#[test]
fn ipv6_fragment_mask_keeps_every_expressible_bit() {
    let mut fragment = rule(vec![bitmask("fragment", Op::Match, 0x0e)]);
    fragment.family = Some("ipv6".to_owned());
    let entry = entry_of(&fragment);
    assert_eq!(
        component_value(&entry.entry.components[0]),
        u64::from(FRAG_ISF | FRAG_FF | FRAG_LF)
    );
}

#[test]
fn an_explicit_family_reinterprets_hex_that_decodes_as_both() {
    // 03 = outer NLRI length, 04 81 06 = port eq 6 (type 4): a numeric-only
    // NLRI, so both families decode it
    let rule = RuleJson {
        components: Vec::new(),
        actions: vec![discard()],
        nlri_hex: Some("03048106".to_owned()),
        family: Some("ipv6".to_owned()),
        safi: None,
    };
    let entry = entry_of(&rule);
    assert_eq!(
        entry.entry.family, 1,
        "the explicit family is authoritative"
    );
    assert_eq!(entry.entry.components[0].typ, T_PORT);
    assert_eq!(component_value(&entry.entry.components[0]), 6);

    let (_, note) = flowspec_from_hex("03048106", Some("ipv6")).expect("both families decode");
    let note = note.expect("the reinterpretation is reported");
    assert_eq!(note.chosen, Family::Ipv6);
    assert_eq!(note.other, Family::Ipv4);
    assert!(note.to_string().contains("both ipv6 and ipv4"), "{note}");
}

#[test]
fn hex_that_only_decodes_under_another_family_is_rejected_with_it_named() {
    // 03 0108 0a is an IPv4 dst-prefix (the audit's "01080a" example): an
    // IPv6 fragment has no offset-less 8-bit prefix body
    let rule = RuleJson {
        components: Vec::new(),
        actions: vec![discard()],
        nlri_hex: Some("0301080a".to_owned()),
        family: Some("ipv6".to_owned()),
        safi: None,
    };
    let err = prepare_rule(&rule).unwrap_err();
    assert!(
        err.to_string().contains("decode as ipv4"),
        "a declared family that cannot parse the bytes must point at the other one: {err}"
    );

    // 06 0d a1 00 00 00 05 is an IPv6 flow-label
    let flow_label = RuleJson {
        components: Vec::new(),
        actions: vec![discard()],
        nlri_hex: Some("060da100000005".to_owned()),
        family: Some("ipv4".to_owned()),
        safi: None,
    };
    let err = prepare_rule(&flow_label).unwrap_err();
    assert!(err.to_string().contains("decode as ipv6"), "{err}");
}

#[test]
fn rejects_hex_that_is_ambiguous_without_a_family() {
    let ambiguous = RuleJson {
        components: Vec::new(),
        actions: vec![discard()],
        nlri_hex: Some("03048106".to_owned()),
        family: None,
        safi: None,
    };
    let err = prepare_rule(&ambiguous).unwrap_err();
    assert!(err.to_string().contains("both IPv4 and IPv6"), "{err}");
}

#[test]
fn rejects_a_rule_that_carries_both_hex_and_components() {
    let mut both = prefix_rule("192.0.2.0", 24, 25);
    both.nlri_hex = Some("0b0118c00002038106048119".to_owned());
    let err = prepare_rule(&both).unwrap_err();
    assert!(err.to_string().contains("not both"), "{err}");
}

#[test]
fn pairs_form_requires_a_value_for_a_numeric_component() {
    let component: ComponentJson =
        serde_json::from_str(r#"{"type":"dst-port","pairs":[{"op":"eq"}]}"#)
            .expect("the pairs form parses");
    let err = prepare_rule(&rule(vec![component])).unwrap_err();
    assert!(err.to_string().contains("value is required"), "{err}");
}

#[test]
fn rejects_rate_limits_that_quantize_to_a_discard() {
    for rate in [
        0.0f32,
        -1.0,
        f32::INFINITY,
        f32::NEG_INFINITY,
        f32::NAN,
        0.5,
    ] {
        let mut bad = prefix_rule("192.0.2.0", 24, 25);
        bad.actions = vec![ActionJson {
            kind: "rate-limit".to_owned(),
            bytes_per_sec: Some(rate),
            ..discard()
        }];
        let err = prepare_rule(&bad).unwrap_err();
        assert!(
            err.to_string().contains("finite rate of at least 1.0"),
            "{rate}: {err}"
        );
    }
}

#[test]
fn rejects_packet_rate_limits_that_quantize_to_a_discard() {
    for pps in [
        0.0f32,
        -1.0,
        f32::INFINITY,
        f32::NEG_INFINITY,
        f32::NAN,
        0.5,
    ] {
        let mut bad = prefix_rule("192.0.2.0", 24, 25);
        bad.actions = vec![ActionJson {
            kind: "rate-limit-packets".to_owned(),
            pps: Some(pps),
            ..discard()
        }];
        let err = prepare_rule(&bad).unwrap_err();
        assert!(
            err.to_string().contains("finite rate of at least 1.0"),
            "{pps}: {err}"
        );
    }
}

#[test]
fn a_pair_marked_and_joins_the_previous_one() {
    let component: ComponentJson = serde_json::from_str(
        r#"{"type":"dst-port","pairs":[{"op":"gte","value":1024},{"op":"lte","value":2048,"and":true}]}"#,
    )
    .expect("the pairs form parses");
    let entry = entry_of(&rule(vec![component]));
    assert_eq!(
        entry.entry.components[0].op & OP_AND,
        0,
        "the first pair never carries AND"
    );
    assert_eq!(entry.entry.components[1].op & OP_AND, OP_AND);
    assert_eq!(entry.entry.components[1].op & OP_END, OP_END);
}

#[test]
fn pairs_without_and_stay_or_joined() {
    let entry = entry_of(&rule(vec![pairs("dst-port", &[80, 443])]));
    assert_eq!(entry.entry.components[1].op & OP_AND, 0);
}

#[test]
fn and_on_the_first_pair_is_ignored() {
    let component: ComponentJson =
        serde_json::from_str(r#"{"type":"dst-port","pairs":[{"op":"eq","value":80,"and":true}]}"#)
            .expect("the pairs form parses");
    let entry = entry_of(&rule(vec![component]));
    assert_eq!(entry.entry.components[0].op & OP_AND, 0);
    assert_eq!(component_value(&entry.entry.components[0]), 80);
}

#[test]
fn a_bitmask_any_pair_clears_the_match_bit() {
    let component: ComponentJson = serde_json::from_str(
        r#"{"type":"tcp-flags","pairs":[{"op":"match","mask":2,"any":true}]}"#,
    )
    .expect("the bitmask pairs form parses");
    let entry = entry_of(&rule(vec![component]));
    assert_eq!(entry.entry.components[0].op & OP_MATCH, 0);
    assert_eq!(component_value(&entry.entry.components[0]), 2);
}

#[test]
fn flow_label_pairs_use_the_four_octet_operand() {
    let mut flow = rule(vec![numeric("flow-label", Op::Eq, 5)]);
    flow.family = Some("ipv6".to_owned());
    let entry = entry_of(&flow);
    assert_eq!(entry.entry.components[0].len, 4, "RFC 8956 §3.7 width");
    assert_eq!(component_value(&entry.entry.components[0]), 5);
}

#[test]
fn a_family_less_flow_label_rule_infers_ipv6() {
    let entry = entry_of(&rule(vec![numeric("flow-label", Op::Eq, 5)]));
    assert_eq!(entry.entry.family, 1, "flow-label infers IPv6");
    assert_eq!(entry.entry.components[0].len, 4, "RFC 8956 §3.7 width");
}

#[test]
fn a_flow_label_rule_declared_ipv4_is_rejected_as_ipv6_only() {
    let mut flow = rule(vec![numeric("flow-label", Op::Eq, 5)]);
    flow.family = Some("ipv4".to_owned());
    let err = prepare_rule(&flow).unwrap_err();
    assert!(err.to_string().contains("IPv6-only"), "{err}");
}

#[test]
fn a_not_match_op_spelling_is_accepted() {
    for spelling in ["not_match", "not-match"] {
        let json = format!(r#"{{"type":"tcp-flags","op":"{spelling}","mask":2}}"#);
        let component: ComponentJson =
            serde_json::from_str(&json).unwrap_or_else(|err| panic!("{spelling}: {err}"));
        let entry = entry_of(&rule(vec![component]));
        assert_eq!(
            entry.entry.components[0].op & (OP_MATCH | OP_NOT),
            OP_MATCH | OP_NOT,
            "{spelling}"
        );
    }
}

#[test]
fn a_typo_in_a_component_field_is_rejected() {
    let err = serde_json::from_str::<ComponentJson>(
        r#"{"type":"dst-prefix","addr":"10.0.0.0","prefix_len":8,"offsett":4}"#,
    )
    .expect_err("an unknown field must not be ignored");
    assert!(err.to_string().contains("offsett"), "{err}");
}

#[test]
fn rejects_prefix_bits_beyond_the_prefix_length() {
    let err = prepare_rule(&rule(vec![prefix("dst-prefix", "192.0.2.5", 24)])).unwrap_err();
    assert!(err.to_string().contains("beyond prefix_len 24"), "{err}");
}

#[test]
fn rejects_duplicate_component_types() {
    let err = prepare_rule(&rule(vec![
        numeric("dst-port", Op::Eq, 1),
        numeric("dst-port", Op::Eq, 2),
    ]))
    .unwrap_err();
    assert!(err.to_string().contains("appears more than once"), "{err}");
}

#[test]
fn rejects_an_unknown_action_kind() {
    let mut bad = prefix_rule("192.0.2.0", 24, 25);
    bad.actions = vec![ActionJson {
        kind: "drop-all".to_owned(),
        ..discard()
    }];
    let err = prepare_rule(&bad).unwrap_err();
    assert!(err.to_string().contains("unknown action kind"), "{err}");
}

#[test]
fn rejects_conflicting_redirect_resolutions() {
    let mut bad = prefix_rule("192.0.2.0", 24, 25);
    bad.actions = vec![redirect(7, 42), redirect(7, 43)];
    let err = prepare_rule(&bad).unwrap_err();
    assert!(err.to_string().contains("resolves to both"), "{err}");
}

#[test]
fn rejects_a_redirect_without_an_id() {
    let mut bad = prefix_rule("192.0.2.0", 24, 25);
    bad.actions = vec![ActionJson {
        kind: "redirect".to_owned(),
        redirect_id: None,
        ifindex: Some(5),
        ..discard()
    }];
    let err = prepare_rule(&bad).unwrap_err();
    assert!(
        err.to_string().contains("redirect needs redirect_id"),
        "{err}"
    );
}

#[test]
fn rejects_hex_with_octets_after_the_nlri() {
    let extra = RuleJson {
        components: Vec::new(),
        actions: vec![discard()],
        nlri_hex: Some("0b0118c0000203810604811900".to_owned()),
        family: None,
        safi: None,
    };
    let err = prepare_rule(&extra).unwrap_err();
    assert!(err.to_string().contains("octets after the NLRI"), "{err}");
}
