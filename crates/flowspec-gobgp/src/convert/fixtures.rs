use crate::api;

pub(crate) use crate::convert::action::base_action as action;

pub(crate) fn path(rules: Vec<api::FlowSpecRule>, pattrs: Vec<api::Attribute>) -> api::Path {
    api::Path {
        nlri: Some(api::Nlri {
            nlri: Some(api::nlri::Nlri::FlowSpec(api::FlowSpecNlri { rules })),
        }),
        pattrs,
        ..api::Path::default()
    }
}

pub(crate) fn vpn_path(
    rd: api::RouteDistinguisher,
    rules: Vec<api::FlowSpecRule>,
    pattrs: Vec<api::Attribute>,
) -> api::Path {
    api::Path {
        nlri: Some(api::Nlri {
            nlri: Some(api::nlri::Nlri::VpnFlowSpec(api::VpnFlowSpecNlri {
                rd: Some(rd),
                rules,
            })),
        }),
        pattrs,
        ..api::Path::default()
    }
}

/// RFC 4364 §4.2 type 0: 2-octet AS and a 4-octet assigned value.
pub(crate) fn rd_as2(asn: u32, assigned: u32) -> api::RouteDistinguisher {
    api::RouteDistinguisher {
        rd: Some(api::route_distinguisher::Rd::TwoOctetAsn(
            api::RouteDistinguisherTwoOctetAsn {
                admin: asn,
                assigned,
            },
        )),
    }
}

/// RFC 4364 §4.2 type 1: IPv4 address and a 2-octet assigned value.
pub(crate) fn rd_ip(admin: &str, assigned: u32) -> api::RouteDistinguisher {
    api::RouteDistinguisher {
        rd: Some(api::route_distinguisher::Rd::IpAddress(
            api::RouteDistinguisherIpAddress {
                admin: admin.to_owned(),
                assigned,
            },
        )),
    }
}

/// RFC 4364 §4.2 type 2: 4-octet AS and a 2-octet assigned value.
pub(crate) fn rd_as4(asn: u32, assigned: u32) -> api::RouteDistinguisher {
    api::RouteDistinguisher {
        rd: Some(api::route_distinguisher::Rd::FourOctetAsn(
            api::RouteDistinguisherFourOctetAsn {
                admin: asn,
                assigned,
            },
        )),
    }
}

pub(crate) fn prefix_rule(
    typ: u32,
    prefix: &str,
    prefix_len: u32,
    offset: u32,
) -> api::FlowSpecRule {
    api::FlowSpecRule {
        rule: Some(api::flow_spec_rule::Rule::IpPrefix(api::FlowSpecIpPrefix {
            r#type: typ,
            prefix_len,
            prefix: prefix.to_owned(),
            offset,
        })),
    }
}

pub(crate) fn component_rule(typ: u32, items: &[(u32, u64)]) -> api::FlowSpecRule {
    api::FlowSpecRule {
        rule: Some(api::flow_spec_rule::Rule::Component(
            api::FlowSpecComponent {
                r#type: typ,
                items: items
                    .iter()
                    .map(|&(op, value)| api::FlowSpecComponentItem { op, value })
                    .collect(),
            },
        )),
    }
}

pub(crate) fn extcom(extcom: api::extended_community::Extcom) -> api::ExtendedCommunity {
    api::ExtendedCommunity {
        extcom: Some(extcom),
    }
}

pub(crate) fn extcom_attrs(communities: Vec<api::ExtendedCommunity>) -> Vec<api::Attribute> {
    vec![api::Attribute {
        attr: Some(api::attribute::Attr::ExtendedCommunities(
            api::ExtendedCommunitiesAttribute { communities },
        )),
    }]
}

pub(crate) fn ip6_extcom(
    extcom: api::ip6_extended_communities_attribute::community::Extcom,
) -> api::ip6_extended_communities_attribute::Community {
    api::ip6_extended_communities_attribute::Community {
        extcom: Some(extcom),
    }
}

pub(crate) fn ip6_extcom_attrs(
    communities: Vec<api::ip6_extended_communities_attribute::Community>,
) -> Vec<api::Attribute> {
    vec![api::Attribute {
        attr: Some(api::attribute::Attr::Ip6ExtendedCommunities(
            api::Ip6ExtendedCommunitiesAttribute { communities },
        )),
    }]
}

pub(crate) fn hex_bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("hex digits"), 16).expect("hex")
        })
        .collect()
}
