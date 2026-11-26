use anyhow::{anyhow, bail, Context, Result};
use flowspec_common::proto::ActionJson;
use flowspec_common::wire::Family;
use flowspec_gobgp::api;

const ORIGIN_IGP: u8 = 0;

/// Path attributes gobgpd demands for a locally injected route: ORIGIN, an
/// empty AS_PATH, a next hop, and the FlowSpec action communities.
pub(crate) fn attributes(
    family: Family,
    communities: Vec<api::ExtendedCommunity>,
) -> Vec<api::Attribute> {
    let nexthop = match family {
        Family::Ipv4 => "0.0.0.0",
        Family::Ipv6 => "::",
    };
    let mut pattrs = vec![
        api::Attribute {
            attr: Some(api::attribute::Attr::Origin(api::OriginAttribute {
                origin: u32::from(ORIGIN_IGP),
            })),
        },
        api::Attribute {
            attr: Some(api::attribute::Attr::AsPath(api::AsPathAttribute {
                segments: Vec::new(),
            })),
        },
        api::Attribute {
            attr: Some(api::attribute::Attr::NextHop(api::NextHopAttribute {
                next_hop: nexthop.to_owned(),
            })),
        },
    ];
    if !communities.is_empty() {
        pattrs.push(api::Attribute {
            attr: Some(api::attribute::Attr::ExtendedCommunities(
                api::ExtendedCommunitiesAttribute { communities },
            )),
        });
    }
    pattrs
}

pub(crate) fn communities_from_actions(
    actions: &[ActionJson],
) -> Result<Vec<api::ExtendedCommunity>> {
    actions.iter().map(community_from_action).collect()
}

fn community_from_action(action: &ActionJson) -> Result<api::ExtendedCommunity> {
    use api::extended_community::Extcom;
    let extcom = match action.kind.as_str() {
        "discard" => Extcom::TrafficRate(api::TrafficRateExtended { asn: 0, rate: 0.0 }),
        "rate-limit" => Extcom::TrafficRate(api::TrafficRateExtended {
            asn: 0,
            rate: rate_of(action)?,
        }),
        "traffic-action" => Extcom::TrafficAction(api::TrafficActionExtended {
            terminal: action.terminal.unwrap_or(false),
            sample: action.sample.unwrap_or(false),
        }),
        "mark" => {
            let dscp = action.dscp.context("mark needs dscp")?;
            if dscp > 63 {
                bail!("mark dscp {dscp} exceeds 63");
            }
            Extcom::TrafficRemark(api::TrafficRemarkExtended {
                dscp: u32::from(dscp),
            })
        }
        "redirect" => {
            let local_admin = action.redirect_id.context("redirect needs redirect_id")?;
            Extcom::RedirectTwoOctetAsSpecific(api::RedirectTwoOctetAsSpecificExtended {
                asn: 0,
                local_admin,
            })
        }
        other => bail!("action kind {other:?} cannot be encoded for gobgp injection"),
    };
    Ok(api::ExtendedCommunity {
        extcom: Some(extcom),
    })
}

fn rate_of(action: &ActionJson) -> Result<f32> {
    let rate = action
        .bytes_per_sec
        .context("rate-limit needs bytes_per_sec")?;
    if !rate.is_finite() || rate < 0.0 {
        bail!("rate-limit bytes_per_sec must be a non-negative number");
    }
    Ok(rate)
}

pub(crate) fn decode_hex(text: &str) -> Result<Vec<u8>> {
    let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let digits = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
        .unwrap_or(&compact);
    if digits.is_empty() {
        bail!("NLRI hex {text:?} is empty");
    }
    if digits.len() % 2 != 0 {
        bail!("NLRI hex {text:?} has an odd number of hex digits");
    }
    digits
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let high = hex_digit(pair[0]).ok_or_else(|| bad_hex(text))?;
            let low = hex_digit(pair[1]).ok_or_else(|| bad_hex(text))?;
            Ok(high << 4 | low)
        })
        .collect()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn bad_hex(text: &str) -> anyhow::Error {
    anyhow!("NLRI hex {text:?} has a non-hex digit")
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(json: &str) -> ActionJson {
        serde_json::from_str(json).expect("a JSON action")
    }

    #[test]
    fn hex_decodes_with_an_optional_prefix_and_whitespace() {
        let want = vec![0x06, 0x01, 0x20, 0xc0, 0xa8, 0x64, 0x02];
        assert_eq!(decode_hex("060120c0a86402").expect("hex"), want);
        assert_eq!(decode_hex(" 0x0601 20C0A86402 ").expect("hex"), want);
        assert!(decode_hex("060").is_err());
        assert!(decode_hex("zz").is_err());
        assert!(decode_hex("").is_err());
    }

    #[test]
    fn discard_becomes_a_zero_traffic_rate_community() {
        let community = community_from_action(&action(r#"{"kind":"discard"}"#)).expect("community");
        match community.extcom {
            Some(api::extended_community::Extcom::TrafficRate(rate)) => {
                assert_eq!(rate.rate, 0.0);
            }
            other => panic!("unexpected extended community {other:?}"),
        }
    }

    #[test]
    fn mark_maps_to_a_traffic_remark_and_rejects_an_out_of_range_dscp() {
        let community =
            community_from_action(&action(r#"{"kind":"mark","dscp":46}"#)).expect("community");
        match community.extcom {
            Some(api::extended_community::Extcom::TrafficRemark(remark)) => {
                assert_eq!(remark.dscp, 46);
            }
            other => panic!("unexpected extended community {other:?}"),
        }
        assert!(community_from_action(&action(r#"{"kind":"mark","dscp":64}"#)).is_err());
    }

    #[test]
    fn a_rate_limit_needs_a_non_negative_number() {
        assert!(community_from_action(&action(r#"{"kind":"rate-limit"}"#)).is_err());
        assert!(
            community_from_action(&action(r#"{"kind":"rate-limit","bytes_per_sec":-1.0}"#))
                .is_err()
        );
        assert!(
            community_from_action(&action(r#"{"kind":"rate-limit","bytes_per_sec":2000.0}"#))
                .is_ok()
        );
    }

    #[test]
    fn an_action_kind_gobgp_cannot_encode_is_refused() {
        // gobgpd's proto has no 0x800c variant: RFC 8955 §7.2 packet rates can
        // be decoded from BGP but not injected
        let err = community_from_action(&action(r#"{"kind":"rate-limit-packets","pps":100.5}"#))
            .expect_err("rate-limit-packets cannot be encoded for gobgp");
        assert!(
            err.to_string()
                .contains("cannot be encoded for gobgp injection"),
            "unexpected error: {err}"
        );
    }
}
