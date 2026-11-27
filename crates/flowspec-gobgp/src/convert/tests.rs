use flowspec_common::nlri::{parse_nlri_frame, parse_vpn_nlri_frame};
use flowspec_common::proto::ActionJson;
use flowspec_common::wire::{Family, NlriError, Rd, OP_END, T_DST_PORT, T_IP_PROTOCOL, T_PORT};

use super::fixtures::{
    action, component_rule, extcom, extcom_attrs, hex_bytes, path, prefix_rule, rd_as2, rd_as4,
    rd_ip, vpn_path,
};
use super::{api_vpn_family, rule_from_path, vpn_rule_from_path, ConvertError};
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

// RFC 8955 §8: a SAFI-134 path carries an RD plus the §4.2 components, and
// the framed NLRI keeps the RD inside the outer length. The components are the
// RFC 8955 §4.3.1 ones (dst 192.0.2.0/24 and tcp), so the frame is
// 0x10 = 8 (RD) + 8 (components) octets long.
#[test]
fn a_safi_134_path_encodes_the_rd_framed_nlri() {
    let path = vpn_path(
        rd_as2(65000, 1),
        vec![
            prefix_rule(1, "192.0.2.0", 24, 0),
            component_rule(T_IP_PROTOCOL.into(), &[(0x81, 6)]),
        ],
        extcom_attrs(vec![extcom(api::extended_community::Extcom::TrafficRate(
            api::TrafficRateExtended { asn: 0, rate: 0.0 },
        ))]),
    );

    let converted = vpn_rule_from_path(&path, Family::Ipv4).expect("v4 VPN flowspec converts");

    assert_eq!(
        converted.rd,
        Rd::As2 {
            asn: 65000,
            assigned: 1
        }
    );
    assert_eq!(converted.nlri_hex, "100000fde8000000010118c00002038106");
    assert_eq!(converted.actions, vec![action("discard")]);

    // the codec reads the frame back to the same RD and components
    let bytes = hex_bytes(&converted.nlri_hex);
    let (vpn, consumed) =
        parse_vpn_nlri_frame(&bytes, Family::Ipv4).expect("the codec decodes our NLRI");
    assert_eq!(consumed, bytes.len());
    assert_eq!(vpn.rd, converted.rd);
    assert_eq!(vpn.flowspec.count, 2);
    assert_eq!(vpn.flowspec.components[0].prefix.len, 24);
    assert_eq!(vpn.flowspec.components[1].pairs[0].value, 6);
}

// RFC 4364 §4.2 defines types 0, 1 and 2; each must survive the gobgp
// route-distinguisher oneof → wire → codec round trip.
#[test]
fn all_three_route_distinguisher_types_round_trip() {
    let cases = [
        (
            rd_as2(65000, 1),
            Rd::As2 {
                asn: 65000,
                assigned: 1,
            },
        ),
        (
            rd_ip("10.0.0.1", 7),
            Rd::Ipv4 {
                addr: [10, 0, 0, 1],
                assigned: 7,
            },
        ),
        (
            rd_as4(4_200_000_000, 9),
            Rd::As4 {
                asn: 4_200_000_000,
                assigned: 9,
            },
        ),
    ];
    for (api_rd, expected) in cases {
        let path = vpn_path(
            api_rd,
            vec![component_rule(T_IP_PROTOCOL.into(), &[(0x81, 6)])],
            Vec::new(),
        );
        let converted = vpn_rule_from_path(&path, Family::Ipv4).expect("the RD converts");
        assert_eq!(converted.rd, expected);
        let bytes = hex_bytes(&converted.nlri_hex);
        let (vpn, consumed) = parse_vpn_nlri_frame(&bytes, Family::Ipv4).expect("a v4 VPN NLRI");
        assert_eq!(consumed, bytes.len());
        assert_eq!(vpn.rd, expected);
    }
}

#[test]
fn an_ipv6_safi_134_path_uses_the_ipv6_components() {
    // RFC 8956 §2 names (AFI=2, SAFI=134) for the L3VPN IPv6 form
    let path = vpn_path(
        rd_as4(65000, 2),
        vec![prefix_rule(1, "2001:db8::", 32, 0)],
        Vec::new(),
    );
    let converted = vpn_rule_from_path(&path, Family::Ipv6).expect("v6 VPN flowspec converts");
    let bytes = hex_bytes(&converted.nlri_hex);
    let (vpn, consumed) = parse_vpn_nlri_frame(&bytes, Family::Ipv6).expect("a v6 VPN NLRI");
    assert_eq!(consumed, bytes.len());
    assert_eq!(vpn.flowspec.family, Family::Ipv6);
    assert_eq!(vpn.flowspec.components[0].prefix.len, 32);
}

#[test]
fn a_vpn_path_without_an_rd_is_rejected() {
    let path = api::Path {
        nlri: Some(api::Nlri {
            nlri: Some(api::nlri::Nlri::VpnFlowSpec(api::VpnFlowSpecNlri {
                rd: None,
                rules: vec![component_rule(T_IP_PROTOCOL.into(), &[(0x81, 6)])],
            })),
        }),
        ..api::Path::default()
    };
    assert_eq!(
        vpn_rule_from_path(&path, Family::Ipv4).unwrap_err(),
        ConvertError::MissingRouteDistinguisher
    );
}

#[test]
fn a_route_distinguisher_outside_its_field_width_is_rejected() {
    // RFC 4364 §4.2: the type-0 AS is 2 octets and types 1/2 carry a
    // 2-octet assigned value
    let too_wide_as = vpn_path(
        rd_as2(70_000, 1),
        vec![component_rule(T_IP_PROTOCOL.into(), &[(0x81, 6)])],
        Vec::new(),
    );
    assert_eq!(
        vpn_rule_from_path(&too_wide_as, Family::Ipv4).unwrap_err(),
        ConvertError::FieldOutOfRange {
            field: "2-octet route distinguisher AS",
            value: 70_000,
        }
    );
    let too_wide_assigned = vpn_path(
        rd_ip("10.0.0.1", 70_000),
        vec![component_rule(T_IP_PROTOCOL.into(), &[(0x81, 6)])],
        Vec::new(),
    );
    assert_eq!(
        vpn_rule_from_path(&too_wide_assigned, Family::Ipv4).unwrap_err(),
        ConvertError::FieldOutOfRange {
            field: "route distinguisher assigned value",
            value: 70_000,
        }
    );
}

#[test]
fn a_route_distinguisher_address_that_does_not_parse_is_rejected() {
    let path = vpn_path(
        rd_ip("not-an-address", 7),
        vec![component_rule(T_IP_PROTOCOL.into(), &[(0x81, 6)])],
        Vec::new(),
    );
    assert_eq!(
        vpn_rule_from_path(&path, Family::Ipv4).unwrap_err(),
        ConvertError::InvalidRdAddress("not-an-address".to_owned())
    );
}

// A VPN path must reach the adapter's VPN family, never the global table: the
// refusal names the flag that fixes the deployment.
#[test]
fn the_safi_133_converter_refuses_a_safi_134_path() {
    let path = vpn_path(
        rd_as2(65000, 1),
        vec![component_rule(T_IP_PROTOCOL.into(), &[(0x81, 6)])],
        Vec::new(),
    );
    let err = rule_from_path(&path, Family::Ipv4).unwrap_err();
    assert_eq!(err, ConvertError::VpnScoped);
    assert_eq!(
        err.to_string(),
        "a VPN Flow Spec path reached the SAFI-133 converter; run the adapter with `--family vpn-v4` or `--family vpn-v6`"
    );
}

#[test]
fn the_vpn_family_is_safi_134() {
    assert_eq!(
        api_vpn_family(Family::Ipv4),
        api::Family { afi: 1, safi: 134 }
    );
    assert_eq!(
        api_vpn_family(Family::Ipv6),
        api::Family { afi: 2, safi: 134 }
    );
}
