use flowspec_common::proto::{Op, RuleJson, SAFI_FLOW_SPEC_VPN};

use super::*;
use crate::convert::prepare_rule;
use crate::test_support::{discard, numeric, prefix, prefix_rule, rule};

#[test]
fn dumped_rule_reparses_from_its_nlri_hex_to_the_same_entry() {
    let prepared = prepare_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();
    let dumped = rule_json(&prepared.entry, &prepared.redirects, prepared.rd);
    let reparsed = RuleJson {
        components: Vec::new(),
        actions: dumped.actions.clone(),
        nlri_hex: Some(dumped.nlri_hex.clone().expect("dumped nlri_hex")),
        family: dumped.family.clone(),
        safi: dumped.safi,
    };
    assert_eq!(prepare_rule(&reparsed).unwrap(), prepared);
}

#[test]
fn dumped_rule_reparses_from_its_structured_components() {
    let prepared = prepare_rule(&rule(vec![
        prefix("dst-prefix", "2001:db8::", 64),
        numeric("flow-label", Op::Eq, 0xb8),
    ]))
    .unwrap();
    let dumped = rule_json(&prepared.entry, &prepared.redirects, prepared.rd);
    assert_eq!(dumped.family.as_deref(), Some("ipv6"));
    let reparsed = RuleJson {
        components: dumped.components.clone(),
        actions: dumped.actions.clone(),
        nlri_hex: None,
        family: None,
        safi: dumped.safi,
    };
    assert_eq!(prepare_rule(&reparsed).unwrap(), prepared);
}

#[test]
fn dumped_pairs_reproduce_and_and_any() {
    let ports: flowspec_common::proto::ComponentJson = serde_json::from_str(
        r#"{"type":"dst-port","pairs":[{"op":"gte","value":1024},{"op":"lte","value":2048,"and":true}]}"#,
    )
    .unwrap();
    let flags: flowspec_common::proto::ComponentJson = serde_json::from_str(
        r#"{"type":"tcp-flags","pairs":[{"op":"match","mask":2,"any":true}]}"#,
    )
    .unwrap();
    let prepared = prepare_rule(&rule(vec![ports, flags])).unwrap();
    let dumped = rule_json(&prepared.entry, &prepared.redirects, prepared.rd);

    let reparsed = prepare_rule(&RuleJson {
        components: dumped.components.clone(),
        actions: dumped.actions.clone(),
        nlri_hex: None,
        family: None,
        safi: dumped.safi,
    })
    .unwrap();
    assert_eq!(reparsed, prepared);

    let port_pairs = dumped
        .components
        .iter()
        .find(|component| component.r#type == "dst-port")
        .and_then(|component| component.pairs.as_ref())
        .expect("dst-port pairs");
    assert!(port_pairs[1].and);
    let flag_pairs = dumped
        .components
        .iter()
        .find(|component| component.r#type == "tcp-flags")
        .and_then(|component| component.pairs.as_ref())
        .expect("tcp-flags pairs");
    assert!(flag_pairs[0].any);
    assert_eq!(flag_pairs[0].mask, 2);
}

#[test]
fn a_rule_staged_with_an_rd_dumps_the_rd_framed_hex() {
    let prepared = prepare_rule(&RuleJson {
        components: Vec::new(),
        actions: vec![discard()],
        nlri_hex: Some("100000fde8000000010118c00002038106".to_owned()),
        family: Some("ipv4".to_owned()),
        safi: Some(SAFI_FLOW_SPEC_VPN),
    })
    .unwrap();
    let dumped = rule_json(&prepared.entry, &prepared.redirects, prepared.rd);
    assert_eq!(
        dumped.nlri_hex.as_deref(),
        Some("100000fde8000000010118c00002038106"),
        "the hex the adapter sent is the hex the dump returns"
    );
    assert_eq!(dumped.safi, Some(SAFI_FLOW_SPEC_VPN));

    let reparsed = prepare_rule(&RuleJson {
        components: Vec::new(),
        actions: dumped.actions.clone(),
        nlri_hex: dumped.nlri_hex.clone(),
        family: dumped.family.clone(),
        safi: dumped.safi,
    })
    .unwrap();
    assert_eq!(reparsed, prepared);
}

#[test]
fn dumped_components_describe_the_match_in_control_plane_terms() {
    let prepared = prepare_rule(&prefix_rule("192.0.2.0", 24, 25)).unwrap();
    let dumped = rule_json(&prepared.entry, &prepared.redirects, prepared.rd);
    assert_eq!(dumped.components[0].r#type, "dst-prefix");
    assert_eq!(dumped.components[0].addr.as_deref(), Some("192.0.2.0"));
    assert_eq!(dumped.components[0].prefix_len, Some(24));
    assert_eq!(dumped.components[1].r#type, "dst-port");
    assert_eq!(
        dumped.components[1].pairs.as_ref().expect("dst-port pairs")[0].value,
        Some(25)
    );
    assert_eq!(dumped.actions[0].kind, "discard");
    assert_eq!(dumped.actions[0].bytes_per_sec, None);
}
