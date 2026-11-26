use flowspec_common::nlri::parse_nlri_frame;
use flowspec_common::proto::ActionJson;
use flowspec_common::wire::{Family, NlriError, OP_END, T_DST_PORT, T_IP_PROTOCOL, T_PORT};

use super::fixtures::{action, component_rule, extcom, extcom_attrs, hex_bytes, path, prefix_rule};
use super::{rule_from_path, ConvertError};
use crate::api;

// RFC 8955 §4.3.1 Table 2: "all packets to 192.0.2.0/24 and TCP port 25"
// encodes as 0b 01 18 c0 00 02 03 81 06 04 81 19.
#[test]
fn ipv4_prefix_protocol_and_port_encode_to_the_rfc_bytes() {
    let path = path(
        vec![
            prefix_rule(1, "192.0.2.0", 24, 0),
            component_rule(T_IP_PROTOCOL.into(), &[(0x81, 6)]),
            component_rule(T_PORT.into(), &[(0x81, 25)]),
        ],
        extcom_attrs(vec![extcom(api::extended_community::Extcom::TrafficRate(
            api::TrafficRateExtended {
                asn: 0,
                rate: 125_000.0,
            },
        ))]),
    );

    let converted = rule_from_path(&path, Family::Ipv4).expect("v4 flowspec converts");

    assert_eq!(converted.nlri_hex, "0b0118c00002038106048119");
    assert_eq!(converted.rule.family.as_deref(), Some("ipv4"));
    assert_eq!(
        converted.rule.actions,
        vec![ActionJson {
            bytes_per_sec: Some(125_000.0),
            ..action("rate-limit")
        }]
    );

    let bytes = hex_bytes(&converted.nlri_hex);
    let (flowspec, consumed) =
        parse_nlri_frame(&bytes, Family::Ipv4).expect("the agent decodes our NLRI");
    assert_eq!(consumed, bytes.len());
    assert_eq!(flowspec.count, 3);
    assert_eq!(flowspec.components[1].pairs[0].op, 0x81);
    assert_eq!(flowspec.components[1].pairs[0].value, 6);
}

// RFC 8956 §3.8.2 Table 3: dst 2001:db8::/32 plus src ::1234:5678:9a00:0 with
// length 104 and offset 65 encodes the pattern 24 68 ac f1 34.
#[test]
fn ipv6_offset_prefix_shifts_the_pattern_bits() {
    let path = path(
        vec![
            prefix_rule(1, "2001:db8::", 32, 0),
            prefix_rule(2, "::1234:5678:9a00:0", 104, 65),
        ],
        Vec::new(),
    );

    let converted = rule_from_path(&path, Family::Ipv6).expect("v6 flowspec converts");

    assert_eq!(converted.nlri_hex, "0f01200020010db80268412468acf134");
    assert_eq!(converted.rule.family.as_deref(), Some("ipv6"));
    assert!(converted.rule.actions.is_empty());

    let bytes = hex_bytes(&converted.nlri_hex);
    let (flowspec, consumed) =
        parse_nlri_frame(&bytes, Family::Ipv6).expect("the agent decodes our NLRI");
    assert_eq!(consumed, bytes.len());
    let source = flowspec.components[1].prefix;
    assert_eq!((source.len, source.offset), (104, 65));
    assert_eq!(&source.pattern[..5], &[0x24, 0x68, 0xac, 0xf1, 0x34]);
}

#[test]
fn the_last_item_gains_the_end_bit() {
    let path = path(
        vec![
            component_rule(T_PORT.into(), &[(0x01, 80)]),
            component_rule(T_DST_PORT.into(), &[(0x11, 8080)]),
        ],
        Vec::new(),
    );

    let converted = rule_from_path(&path, Family::Ipv4).expect("v4 flowspec converts");

    assert_eq!(converted.nlri_hex, "0704815005911f90");
    let flowspec = parse_nlri_frame(&hex_bytes(&converted.nlri_hex), Family::Ipv4)
        .expect("the agent decodes our NLRI")
        .0;
    assert_eq!(flowspec.count, 2);
    assert_eq!(flowspec.components[0].pairs[0].op & OP_END, OP_END);
    assert_eq!(flowspec.components[1].pairs[0].op & OP_END, OP_END);
}

#[test]
fn an_nlri_without_flow_spec_components_is_rejected() {
    // a component-less NLRI encodes to a bare framing byte the agent rejects
    // on every poll, and actions alone are not a match rule
    let empty = path(Vec::new(), Vec::new());
    assert_eq!(
        rule_from_path(&empty, Family::Ipv4).unwrap_err(),
        ConvertError::Nlri(NlriError::Empty)
    );
    let actions_only = path(
        Vec::new(),
        extcom_attrs(vec![extcom(api::extended_community::Extcom::TrafficRate(
            api::TrafficRateExtended { asn: 0, rate: 0.0 },
        ))]),
    );
    assert_eq!(
        rule_from_path(&actions_only, Family::Ipv4).unwrap_err(),
        ConvertError::Nlri(NlriError::Empty)
    );
    let ruleless = path(vec![api::FlowSpecRule { rule: None }], Vec::new());
    assert_eq!(
        rule_from_path(&ruleless, Family::Ipv4).unwrap_err(),
        ConvertError::UnsupportedRule
    );
}

#[test]
fn a_path_without_a_flowspec_nlri_is_rejected() {
    let path = api::Path {
        nlri: Some(api::Nlri {
            nlri: Some(api::nlri::Nlri::Prefix(api::IpAddressPrefix {
                prefix_len: 24,
                prefix: "192.0.2.0".to_owned(),
            })),
        }),
        ..api::Path::default()
    };

    assert_eq!(
        rule_from_path(&path, Family::Ipv4).unwrap_err(),
        ConvertError::NotAFlowSpec
    );
}
