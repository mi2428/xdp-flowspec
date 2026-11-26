use std::net::{Ipv4Addr, Ipv6Addr};

use flowspec_common::proto::ActionJson;
use flowspec_common::wire::{FsAction, RedirectTarget};

use super::ConvertError;
use crate::api;

/// RFC 8955 §7.2 traffic-rate-packets: the gobgp proto carries it as an
/// unknown community, so a path that advertises it cannot be represented and
/// must not install as an actionless (fail-open) rule.
const TRAFFIC_RATE_PACKETS_EC: u32 = 0x800c;

pub(super) fn actions_from_pattrs(
    pattrs: &[api::Attribute],
) -> Result<Vec<FsAction>, ConvertError> {
    let mut actions = Vec::new();
    for pattr in pattrs {
        if let Some(api::attribute::Attr::ExtendedCommunities(communities)) = &pattr.attr {
            for community in &communities.communities {
                if let Some(action) = action_from_extcom(community)? {
                    actions.push(action);
                }
            }
        }
        // gobgpd carries IPv6-address-specific extended communities (the
        // rt-redirect-ipv6 of RFC 8956 §6.1 among them) in a separate
        // attribute, so the RFC 8956 redirect only appears here.
        if let Some(api::attribute::Attr::Ip6ExtendedCommunities(communities)) = &pattr.attr {
            for community in &communities.communities {
                if let Some(action) = action_from_ip6_extcom(community)? {
                    actions.push(action);
                }
            }
        }
    }
    ensure_distinct_redirect_ids(&actions)?;
    Ok(actions)
}

/// The REDIR map key of a redirect is only the route target's local
/// administrator, so two targets that differ in their AS/address would share
/// one key and silently redirect the wrong traffic. A path carrying such a
/// pair is refused.
fn ensure_distinct_redirect_ids(actions: &[FsAction]) -> Result<(), ConvertError> {
    let mut seen: Vec<(u32, RedirectTarget)> = Vec::new();
    for target in actions.iter().filter_map(|action| match action {
        FsAction::Redirect(target) => Some(*target),
        _ => None,
    }) {
        let id = redirect_id(target);
        match seen.iter().find(|(seen_id, _)| *seen_id == id) {
            Some((_, other)) if *other != target => {
                return Err(ConvertError::RedirectIdCollision { id })
            }
            Some(_) => {}
            None => seen.push((id, target)),
        }
    }
    Ok(())
}

fn action_from_ip6_extcom(
    community: &api::ip6_extended_communities_attribute::Community,
) -> Result<Option<FsAction>, ConvertError> {
    let Some(extcom) = &community.extcom else {
        return Ok(None);
    };
    let action = match extcom {
        api::ip6_extended_communities_attribute::community::Extcom::RedirectIpv6AddressSpecific(
            redirect,
        ) => {
            let address: Ipv6Addr = redirect
                .address
                .parse()
                .map_err(|_| ConvertError::InvalidPrefix(redirect.address.clone()))?;
            FsAction::Redirect(RedirectTarget::Ipv6 {
                addr: address.octets(),
                local: u16::try_from(redirect.local_admin).map_err(|_| {
                    ConvertError::FieldOutOfRange {
                        field: "redirect local administrator",
                        value: redirect.local_admin,
                    }
                })?,
            })
        }
        _ => return Ok(None),
    };
    Ok(Some(action))
}

fn action_from_extcom(
    community: &api::ExtendedCommunity,
) -> Result<Option<FsAction>, ConvertError> {
    let Some(extcom) = &community.extcom else {
        return Ok(None);
    };
    let action = match extcom {
        api::extended_community::Extcom::TrafficRate(rate) => {
            // inf and NaN are not rates: the agent cannot enforce them and
            // the rule cannot even be serialized, so fail naming the cause.
            // A negative rate stays a decode-to-zero (discard) per §7.1.
            if !rate.rate.is_finite() {
                return Err(ConvertError::InvalidRate);
            }
            FsAction::TrafficRate {
                bytes_per_sec: rate.rate.max(0.0),
            }
        }
        api::extended_community::Extcom::TrafficAction(action) => FsAction::TrafficAction {
            terminal: action.terminal,
            sample: action.sample,
        },
        // RFC 8955 §7.5: the two reserved bits MUST be ignored on decoding,
        // so a peer that leaves them set still yields a valid DSCP.
        api::extended_community::Extcom::TrafficRemark(remark) => FsAction::Marking {
            dscp: (remark.dscp & 0x3f) as u8,
        },
        api::extended_community::Extcom::RedirectTwoOctetAsSpecific(redirect) => {
            FsAction::Redirect(RedirectTarget::As2 {
                asn: u16::try_from(redirect.asn).map_err(|_| ConvertError::FieldOutOfRange {
                    field: "redirect asn",
                    value: redirect.asn,
                })?,
                local: redirect.local_admin,
            })
        }
        api::extended_community::Extcom::RedirectIpv4AddressSpecific(redirect) => {
            let address: Ipv4Addr = redirect
                .address
                .parse()
                .map_err(|_| ConvertError::InvalidPrefix(redirect.address.clone()))?;
            FsAction::Redirect(RedirectTarget::Ipv4 {
                addr: address.octets(),
                local: u16::try_from(redirect.local_admin).map_err(|_| {
                    ConvertError::FieldOutOfRange {
                        field: "redirect local administrator",
                        value: redirect.local_admin,
                    }
                })?,
            })
        }
        api::extended_community::Extcom::RedirectFourOctetAsSpecific(redirect) => {
            FsAction::Redirect(RedirectTarget::As4 {
                asn: redirect.asn,
                local: u16::try_from(redirect.local_admin).map_err(|_| {
                    ConvertError::FieldOutOfRange {
                        field: "redirect local administrator",
                        value: redirect.local_admin,
                    }
                })?,
            })
        }
        api::extended_community::Extcom::Unknown(unknown)
            if unknown.r#type == TRAFFIC_RATE_PACKETS_EC =>
        {
            return Err(ConvertError::UndecodableAction(unknown.r#type))
        }
        // other unknown communities are not FlowSpec actions (color, opaque
        // encapsulations, ...): they carry no data-plane intent
        _ => return Ok(None),
    };
    Ok(Some(action))
}

pub(super) fn action_json(action: &FsAction) -> ActionJson {
    match *action {
        FsAction::TrafficRate { bytes_per_sec: 0.0 } => ActionJson {
            ..base_action("discard")
        },
        FsAction::TrafficRate { bytes_per_sec } => ActionJson {
            bytes_per_sec: Some(bytes_per_sec),
            ..base_action("rate-limit")
        },
        FsAction::TrafficRatePackets { pps } => ActionJson {
            pps: Some(pps),
            ..base_action("rate-limit-packets")
        },
        FsAction::TrafficAction { terminal, sample } => ActionJson {
            terminal: Some(terminal),
            sample: Some(sample),
            ..base_action("traffic-action")
        },
        FsAction::Redirect(target) => ActionJson {
            redirect_id: Some(redirect_id(target)),
            ..base_action("redirect")
        },
        FsAction::Marking { dscp } => ActionJson {
            dscp: Some(dscp),
            ..base_action("mark")
        },
    }
}

pub(super) fn redirect_id(target: RedirectTarget) -> u32 {
    match target {
        RedirectTarget::As2 { local, .. } => local,
        RedirectTarget::Ipv4 { local, .. } | RedirectTarget::As4 { local, .. } => u32::from(local),
        RedirectTarget::Ipv6 { local, .. } => u32::from(local),
    }
}

pub(crate) fn base_action(kind: &str) -> ActionJson {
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

#[cfg(test)]
mod tests;
