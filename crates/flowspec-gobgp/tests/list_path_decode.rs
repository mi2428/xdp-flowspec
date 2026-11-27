use flowspec_common::nlri::parse_nlri_frame;
use flowspec_common::proto::ActionJson;
use flowspec_common::wire::{Family, T_DST_PORT, T_DST_PREFIX, T_FRAGMENT, T_IP_PROTOCOL};
use flowspec_gobgp::api;
use flowspec_gobgp::convert::{rule_from_path, ConvertedRule};
use prost::Message;

fn base(kind: &str) -> ActionJson {
    ActionJson {
        kind: kind.to_owned(),
        bytes_per_sec: None,
        pps: None,
        terminal: None,
        sample: None,
        redirect_id: None,
        ifindex: None,
        dscp: None,
    }
}

// RFC 8955 §4.3.1-style route: 192.0.2.0/24, TCP, dst port 8080, fragment
// "IsF set". The framed NLRI is 15 octets, dst port needs a 2-octet operand
// (operator len bits 01 => 0x91) and the fragment mask is one octet.
const EXPECTED_NLRI_HEX: &str = "0f0118c0000203810605911f900c8102";

fn prefix_rule(prefix: &str, prefix_len: u32) -> api::FlowSpecRule {
    api::FlowSpecRule {
        rule: Some(api::flow_spec_rule::Rule::IpPrefix(api::FlowSpecIpPrefix {
            r#type: u32::from(1u8),
            prefix_len,
            prefix: prefix.to_owned(),
            offset: 0,
        })),
    }
}

fn component_rule(typ: u8, items: &[(u32, u64)]) -> api::FlowSpecRule {
    api::FlowSpecRule {
        rule: Some(api::flow_spec_rule::Rule::Component(
            api::FlowSpecComponent {
                r#type: u32::from(typ),
                items: items
                    .iter()
                    .map(|&(op, value)| api::FlowSpecComponentItem { op, value })
                    .collect(),
            },
        )),
    }
}

fn extended_communities(communities: Vec<api::ExtendedCommunity>) -> api::Attribute {
    api::Attribute {
        attr: Some(api::attribute::Attr::ExtendedCommunities(
            api::ExtendedCommunitiesAttribute { communities },
        )),
    }
}

fn encoded_response() -> Vec<u8> {
    let path = api::Path {
        nlri: Some(api::Nlri {
            nlri: Some(api::nlri::Nlri::FlowSpec(api::FlowSpecNlri {
                rules: vec![
                    prefix_rule("192.0.2.0", 24),
                    component_rule(T_IP_PROTOCOL, &[(0x81, 6)]),
                    component_rule(T_DST_PORT, &[(0x91, 8080)]),
                    component_rule(T_FRAGMENT, &[(0x81, 0x02)]),
                ],
            })),
        }),
        pattrs: vec![extended_communities(vec![
            api::ExtendedCommunity {
                extcom: Some(api::extended_community::Extcom::TrafficRate(
                    api::TrafficRateExtended { asn: 0, rate: 0.0 },
                )),
            },
            api::ExtendedCommunity {
                extcom: Some(api::extended_community::Extcom::TrafficAction(
                    api::TrafficActionExtended {
                        terminal: true,
                        sample: false,
                    },
                )),
            },
            api::ExtendedCommunity {
                extcom: Some(
                    api::extended_community::Extcom::RedirectFourOctetAsSpecific(
                        api::RedirectFourOctetAsSpecificExtended {
                            asn: 4_200_000_000,
                            local_admin: 9,
                        },
                    ),
                ),
            },
            api::ExtendedCommunity {
                extcom: Some(api::extended_community::Extcom::TrafficRemark(
                    api::TrafficRemarkExtended { dscp: 46 },
                )),
            },
        ])],
        ..api::Path::default()
    };
    api::ListPathResponse {
        destination: Some(api::Destination {
            prefix: "192.0.2.0/24".to_owned(),
            paths: vec![path],
        }),
    }
    .encode_to_vec()
}

#[test]
fn a_serialized_list_path_response_decodes_into_a_rule_the_agent_accepts() {
    let bytes = encoded_response();
    let decoded = api::ListPathResponse::decode(bytes.as_slice()).expect("a ListPathResponse");
    let destination = decoded.destination.expect("a destination");
    assert_eq!(destination.prefix, "192.0.2.0/24");
    assert!(!destination.paths[0].is_withdraw);

    let ConvertedRule {
        nlri_hex,
        actions,
        rule,
        rd,
    } = rule_from_path(&destination.paths[0], Family::Ipv4).expect("the path converts");

    assert_eq!(nlri_hex, EXPECTED_NLRI_HEX);
    assert_eq!(rd, None, "a SAFI-133 path carries no route distinguisher");
    assert_eq!(rule.nlri_hex.as_deref(), Some(EXPECTED_NLRI_HEX));
    assert_eq!(rule.family.as_deref(), Some("ipv4"));
    assert_eq!(
        actions,
        vec![
            base("discard"),
            ActionJson {
                terminal: Some(true),
                sample: Some(false),
                ..base("traffic-action")
            },
            ActionJson {
                redirect_id: Some(9),
                ..base("redirect")
            },
            ActionJson {
                dscp: Some(46),
                ..base("mark")
            },
        ]
    );
    assert!(rule.actions.iter().any(|action| action.kind == "discard"));
    assert!(rule
        .actions
        .iter()
        .any(|action| action.kind == "redirect" && action.redirect_id == Some(9)));

    let raw: Vec<u8> = (0..EXPECTED_NLRI_HEX.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&EXPECTED_NLRI_HEX[start..start + 2], 16).unwrap())
        .collect();
    assert_eq!(raw.len(), 16);
    let (flowspec, consumed) = parse_nlri_frame(&raw, Family::Ipv4).expect("a decodable NLRI");
    assert_eq!(consumed, raw.len());
    assert_eq!(flowspec.count, 4);
    assert_eq!(flowspec.components[0].typ, T_DST_PREFIX);
    assert_eq!(flowspec.components[2].pairs[0].value, 8080);
    assert_eq!(
        flowspec.components[3].pairs[0].op & flowspec_common::wire::OP_END,
        flowspec_common::wire::OP_END
    );
}

#[test]
fn the_flowspec_family_is_encoded_as_safi_133() {
    assert_eq!(
        flowspec_gobgp::convert::api_family(Family::Ipv4),
        api::Family { afi: 1, safi: 133 }
    );
    assert_eq!(
        flowspec_gobgp::convert::api_family(Family::Ipv6),
        api::Family { afi: 2, safi: 133 }
    );
}

#[test]
fn an_ipv4_only_path_is_rejected_under_the_ipv6_family() {
    let decoded = api::ListPathResponse::decode(encoded_response().as_slice()).expect("a response");
    let path = &decoded.destination.expect("a destination").paths[0];
    let err = rule_from_path(path, Family::Ipv6).expect_err("a v4 prefix is not a v6 prefix");
    assert!(
        err.to_string()
            .contains("does not parse for the selected family"),
        "unexpected error: {err}"
    );
}
