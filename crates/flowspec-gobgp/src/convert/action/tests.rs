use super::*;
use crate::convert::fixtures::{action, extcom, extcom_attrs, ip6_extcom, ip6_extcom_attrs};

#[test]
fn every_flowspec_extended_community_becomes_its_action() {
    let attrs = extcom_attrs(vec![
        extcom(api::extended_community::Extcom::TrafficRate(
            api::TrafficRateExtended { asn: 0, rate: 0.0 },
        )),
        extcom(api::extended_community::Extcom::TrafficAction(
            api::TrafficActionExtended {
                terminal: true,
                sample: true,
            },
        )),
        extcom(api::extended_community::Extcom::TrafficRemark(
            api::TrafficRemarkExtended { dscp: 46 },
        )),
        extcom(api::extended_community::Extcom::RedirectTwoOctetAsSpecific(
            api::RedirectTwoOctetAsSpecificExtended {
                asn: 65001,
                local_admin: 42,
            },
        )),
        extcom(
            api::extended_community::Extcom::RedirectIpv4AddressSpecific(
                api::RedirectIPv4AddressSpecificExtended {
                    address: "10.0.0.1".to_owned(),
                    local_admin: 7,
                },
            ),
        ),
        extcom(
            api::extended_community::Extcom::RedirectFourOctetAsSpecific(
                api::RedirectFourOctetAsSpecificExtended {
                    asn: 4_200_000_000,
                    local_admin: 9,
                },
            ),
        ),
    ]);

    let actions = actions_from_pattrs(&attrs).expect("every community maps");

    assert_eq!(
        actions,
        vec![
            FsAction::TrafficRate { bytes_per_sec: 0.0 },
            FsAction::TrafficAction {
                terminal: true,
                sample: true,
            },
            FsAction::Marking { dscp: 46 },
            FsAction::Redirect(RedirectTarget::As2 {
                asn: 65001,
                local: 42,
            }),
            FsAction::Redirect(RedirectTarget::Ipv4 {
                addr: [10, 0, 0, 1],
                local: 7,
            }),
            FsAction::Redirect(RedirectTarget::As4 {
                asn: 4_200_000_000,
                local: 9,
            }),
        ]
    );
    assert_eq!(
        actions.iter().map(action_json).collect::<Vec<_>>(),
        vec![
            action("discard"),
            ActionJson {
                terminal: Some(true),
                sample: Some(true),
                ..action("traffic-action")
            },
            ActionJson {
                dscp: Some(46),
                ..action("mark")
            },
            ActionJson {
                redirect_id: Some(42),
                ..action("redirect")
            },
            ActionJson {
                redirect_id: Some(7),
                ..action("redirect")
            },
            ActionJson {
                redirect_id: Some(9),
                ..action("redirect")
            },
        ]
    );
}

#[test]
fn non_flowspec_extended_communities_are_ignored() {
    let attrs = extcom_attrs(vec![
        extcom(api::extended_community::Extcom::Unknown(
            api::UnknownExtended {
                r#type: 0x030b,
                value: vec![0, 1, 2, 3, 4, 5],
            },
        )),
        extcom(api::extended_community::Extcom::Color(api::ColorExtended {
            color: 7,
        })),
    ]);

    assert!(actions_from_pattrs(&attrs)
        .expect("unknown communities are skipped")
        .is_empty());
}

#[test]
fn packet_rates_become_rate_limit_packets() {
    assert_eq!(
        action_json(&FsAction::TrafficRatePackets { pps: 100.5 }),
        ActionJson {
            pps: Some(100.5),
            ..action("rate-limit-packets")
        }
    );
}

#[test]
fn reserved_traffic_marking_bits_are_masked() {
    // RFC 8955 §7.5: the reserved bits MUST be ignored on decoding.
    for dscp in [0xAE, 0x40, 0x3f] {
        let attrs = extcom_attrs(vec![extcom(
            api::extended_community::Extcom::TrafficRemark(api::TrafficRemarkExtended { dscp }),
        )]);
        assert_eq!(
            actions_from_pattrs(&attrs).expect("the rule still converts"),
            vec![FsAction::Marking {
                dscp: u8::try_from(dscp & 0x3f).expect("masked to six bits")
            }]
        );
    }
}

#[test]
fn out_of_range_redirect_values_are_rejected() {
    let local = extcom_attrs(vec![extcom(
        api::extended_community::Extcom::RedirectFourOctetAsSpecific(
            api::RedirectFourOctetAsSpecificExtended {
                asn: 1,
                local_admin: 0x1_0000,
            },
        ),
    )]);
    assert_eq!(
        actions_from_pattrs(&local).unwrap_err(),
        ConvertError::FieldOutOfRange {
            field: "redirect local administrator",
            value: 0x1_0000,
        }
    );
}

#[test]
fn non_finite_traffic_rates_are_rejected() {
    for rate in [f32::INFINITY, f32::NEG_INFINITY, f32::NAN] {
        let attrs = extcom_attrs(vec![extcom(api::extended_community::Extcom::TrafficRate(
            api::TrafficRateExtended { asn: 0, rate },
        ))]);
        assert_eq!(
            actions_from_pattrs(&attrs).unwrap_err(),
            ConvertError::InvalidRate,
            "rate {rate} must be refused"
        );
    }
    // RFC 8955 §7.1: a negative rate decodes to zero (discard all traffic).
    let negative = extcom_attrs(vec![extcom(api::extended_community::Extcom::TrafficRate(
        api::TrafficRateExtended { asn: 0, rate: -5.0 },
    ))]);
    assert_eq!(
        actions_from_pattrs(&negative).expect("a negative rate is a discard"),
        vec![FsAction::TrafficRate { bytes_per_sec: 0.0 }]
    );
}

#[test]
fn a_traffic_rate_packets_community_is_refused_instead_of_dropped() {
    // The gobgp proto has no 0x800c variant, so the action would be lost and
    // the rule would install actionless (match and pass): fail instead.
    let attrs = extcom_attrs(vec![extcom(api::extended_community::Extcom::Unknown(
        api::UnknownExtended {
            r#type: 0x800c,
            value: vec![0, 0, 0, 0, 0x00, 0x00, 0x00, 0x64],
        },
    ))]);
    assert_eq!(
        actions_from_pattrs(&attrs).unwrap_err(),
        ConvertError::UndecodableAction(0x800c)
    );
}

#[test]
fn two_route_targets_that_share_a_redirect_id_are_refused() {
    // both targets carry local administrator 42, the REDIR map key
    let attrs = extcom_attrs(vec![
        extcom(api::extended_community::Extcom::RedirectTwoOctetAsSpecific(
            api::RedirectTwoOctetAsSpecificExtended {
                asn: 65001,
                local_admin: 42,
            },
        )),
        extcom(
            api::extended_community::Extcom::RedirectFourOctetAsSpecific(
                api::RedirectFourOctetAsSpecificExtended {
                    asn: 4_200_000_000,
                    local_admin: 42,
                },
            ),
        ),
    ]);
    assert_eq!(
        actions_from_pattrs(&attrs).unwrap_err(),
        ConvertError::RedirectIdCollision { id: 42 }
    );

    // the same target twice is not a collision
    let repeated = extcom_attrs(vec![
        extcom(api::extended_community::Extcom::RedirectTwoOctetAsSpecific(
            api::RedirectTwoOctetAsSpecificExtended {
                asn: 65001,
                local_admin: 42,
            },
        )),
        extcom(api::extended_community::Extcom::RedirectTwoOctetAsSpecific(
            api::RedirectTwoOctetAsSpecificExtended {
                asn: 65001,
                local_admin: 42,
            },
        )),
    ]);
    assert_eq!(
        actions_from_pattrs(&repeated)
            .expect("an identical target does not collide")
            .len(),
        2
    );
}

#[test]
fn an_ipv6_redirect_becomes_a_redirect_action() {
    // RFC 8956 §6.1 rt-redirect-ipv6 rides in the IPv6-address-specific
    // extended communities attribute, not the RFC 8955 one.
    let attrs = ip6_extcom_attrs(vec![ip6_extcom(
        api::ip6_extended_communities_attribute::community::Extcom::RedirectIpv6AddressSpecific(
            api::RedirectIPv6AddressSpecificExtended {
                address: "2001:db8::1".to_owned(),
                local_admin: 7,
            },
        ),
    )]);

    let actions = actions_from_pattrs(&attrs).expect("the IPv6 redirect maps");
    let address: Ipv6Addr = "2001:db8::1".parse().expect("a literal address");
    assert_eq!(
        actions,
        vec![FsAction::Redirect(RedirectTarget::Ipv6 {
            addr: address.octets(),
            local: 7,
        })]
    );
    assert_eq!(
        action_json(&actions[0]),
        ActionJson {
            redirect_id: Some(7),
            ..action("redirect")
        }
    );

    let out_of_range = ip6_extcom_attrs(vec![ip6_extcom(
        api::ip6_extended_communities_attribute::community::Extcom::RedirectIpv6AddressSpecific(
            api::RedirectIPv6AddressSpecificExtended {
                address: "2001:db8::1".to_owned(),
                local_admin: 0x1_0000,
            },
        ),
    )]);
    assert_eq!(
        actions_from_pattrs(&out_of_range).unwrap_err(),
        ConvertError::FieldOutOfRange {
            field: "redirect local administrator",
            value: 0x1_0000,
        }
    );
}
