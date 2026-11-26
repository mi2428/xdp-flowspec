use std::net::IpAddr;

use flowspec_common::proto::{ComponentJson, Op, PairJson};
use flowspec_common::wire::*;

use super::{invalid, InvalidRule};

pub(super) fn component_spec(
    component: &ComponentJson,
    family: Family,
) -> Result<(u8, ComponentSpec), InvalidRule> {
    let typ = component_type(&component.r#type)?;
    validate_type_family(typ, family)?;
    let spec = if typ == T_DST_PREFIX || typ == T_SRC_PREFIX {
        prefix_spec(typ, component, family)?
    } else {
        pair_spec(typ, component, family)?
    };
    Ok((typ, spec))
}

/// Type-family compatibility: the flow label exists only in IPv6 NLRIs
/// (RFC 8956 §3.7), so an IPv4 flow-label rule could never match and is
/// rejected instead of being installed silently dead.
fn validate_type_family(typ: u8, family: Family) -> Result<(), InvalidRule> {
    if typ == T_FLOW_LABEL && family == Family::Ipv4 {
        return Err(invalid(
            "flow-label is an IPv6-only component (RFC 8956 §3.7); pass \"family\":\"ipv6\" or drop the component",
        ));
    }
    Ok(())
}

fn component_type(name: &str) -> Result<u8, InvalidRule> {
    Ok(match name {
        "dst-prefix" => T_DST_PREFIX,
        "src-prefix" => T_SRC_PREFIX,
        "ip-protocol" => T_IP_PROTOCOL,
        "port" => T_PORT,
        "dst-port" => T_DST_PORT,
        "src-port" => T_SRC_PORT,
        "icmp-type" => T_ICMP_TYPE,
        "icmp-code" => T_ICMP_CODE,
        "tcp-flags" => T_TCP_FLAGS,
        "packet-length" => T_PACKET_LENGTH,
        "dscp" => T_DSCP,
        "fragment" => T_FRAGMENT,
        "flow-label" => T_FLOW_LABEL,
        other => return Err(invalid(format!("unknown component type {other:?}"))),
    })
}

fn prefix_spec(
    typ: u8,
    component: &ComponentJson,
    family: Family,
) -> Result<ComponentSpec, InvalidRule> {
    let name = component.r#type.as_str();
    let text = component
        .addr
        .as_deref()
        .ok_or_else(|| invalid(format!("{name}: addr is required")))?;
    let address: IpAddr = text
        .parse()
        .map_err(|_| invalid(format!("{name}: {text:?} is not an IP address")))?;
    let (address_family, max_bits, octets) = match address {
        IpAddr::V4(v4) => {
            let mut octets = [0u8; 16];
            octets[..4].copy_from_slice(&v4.octets());
            (Family::Ipv4, 32u8, octets)
        }
        IpAddr::V6(v6) => (Family::Ipv6, 128u8, v6.octets()),
    };
    if address_family != family {
        return Err(invalid(format!(
            "{name}: address family disagrees with the rule family"
        )));
    }
    let len = component
        .prefix_len
        .ok_or_else(|| invalid(format!("{name}: prefix_len is required")))?;
    let offset = component.offset.unwrap_or(0);
    if len > max_bits {
        return Err(invalid(format!(
            "{name}: prefix_len {len} exceeds {max_bits} bits"
        )));
    }
    if offset > len {
        return Err(invalid(format!(
            "{name}: offset {offset} exceeds prefix_len {len}"
        )));
    }
    if family == Family::Ipv6 && offset == len && !(len == 0 && offset == 0) {
        return Err(invalid(format!(
            "{name}: offset {offset} must be below prefix_len {len} (RFC 8956 §3.1)"
        )));
    }
    if family == Family::Ipv4 && offset != 0 {
        return Err(invalid(format!("{name}: IPv4 prefixes have no offset")));
    }
    if let Some(bit) = first_set_bit(&octets, len, max_bits) {
        return Err(invalid(format!(
            "{name}: {text:?} has bit {bit} set beyond prefix_len {len}"
        )));
    }

    let mut pattern = [0u8; 16];
    for bit in 0..(len - offset) {
        if bit_is_set(&octets, offset + bit) {
            pattern[usize::from(bit / 8)] |= 0x80u8 >> (bit % 8);
        }
    }
    let pattern_len = usize::from(len - offset).div_ceil(8);
    Ok(ComponentSpec::prefix(
        typ,
        PrefixSpec {
            len,
            offset,
            pattern,
            pattern_len,
        },
    ))
}

fn bit_is_set(bytes: &[u8; 16], index: u8) -> bool {
    bytes[usize::from(index / 8)] & (0x80u8 >> (index % 8)) != 0
}

fn first_set_bit(bytes: &[u8; 16], start: u8, end: u8) -> Option<u8> {
    (start..end).find(|bit| bit_is_set(bytes, *bit))
}

fn pair_spec(
    typ: u8,
    component: &ComponentJson,
    family: Family,
) -> Result<ComponentSpec, InvalidRule> {
    let name = component.r#type.as_str();
    let bitmask = matches!(typ, T_TCP_FLAGS | T_FRAGMENT);
    let pairs_json = match (&component.pairs, component.op) {
        (Some(pairs), None) if pairs.is_empty() => {
            return Err(invalid(format!("{name}: pairs must not be empty")));
        }
        (Some(_), Some(_)) => {
            return Err(invalid(format!("{name}: use either pairs or op, not both")));
        }
        (Some(pairs), None) => pairs.clone(),
        (None, Some(op)) => {
            if bitmask {
                if component.value.is_some() {
                    return Err(invalid(format!(
                        "{name}: bitmask components carry mask, not value"
                    )));
                }
                let mask = component
                    .mask
                    .ok_or_else(|| invalid(format!("{name}: mask is required")))?;
                vec![PairJson {
                    op,
                    value: None,
                    mask,
                    and: false,
                    any: false,
                }]
            } else {
                if component.mask.is_some() {
                    return Err(invalid(format!(
                        "{name}: numeric components carry value, not mask"
                    )));
                }
                let value = component
                    .value
                    .ok_or_else(|| invalid(format!("{name}: value is required")))?;
                vec![PairJson {
                    op,
                    value: Some(value),
                    mask: 0,
                    and: false,
                    any: false,
                }]
            }
        }
        (None, None) => return Err(invalid(format!("{name}: op or pairs is required"))),
    };

    let mut pairs = Vec::with_capacity(pairs_json.len());
    for (index, pair) in pairs_json.iter().enumerate() {
        pairs.push(build_pair(component, typ, pair, index, family)?);
    }
    let Some(last) = pairs.last_mut() else {
        return Err(invalid(format!("{name}: at least one pair is required")));
    };
    *last = last.end();
    ComponentSpec::pairs(typ, &pairs).map_err(|err| invalid(format!("{name}: {err}")))
}

fn build_pair(
    component: &ComponentJson,
    typ: u8,
    pair: &PairJson,
    index: usize,
    family: Family,
) -> Result<Pair, InvalidRule> {
    let name = component.r#type.as_str();
    let limit = max_operand(typ);
    // AND binds a pair to the previous one; the first operator octet of a
    // component never carries it (RFC 8955 §4.2.1.1), so a first-pair `and`
    // is ignored rather than rejected.
    let joins_previous = index > 0 && pair.and;
    if matches!(typ, T_TCP_FLAGS | T_FRAGMENT) {
        let mut op = match pair.op {
            Op::Match => 0,
            Op::NotMatch => OP_NOT,
            other => {
                return Err(invalid(format!(
                    "{name}: {other:?} is not a bitmask operator"
                )))
            }
        };
        if !pair.any {
            op |= OP_MATCH;
        }
        if pair.value.is_some() {
            return Err(invalid(format!(
                "{name}: bitmask pairs carry mask, not value"
            )));
        }
        let mask = if typ == T_FRAGMENT {
            fragment_mask(pair.mask, family)
        } else {
            pair.mask
        };
        if mask == 0 {
            return Err(invalid(format!(
                "{name}: mask {} selects no bit this component can match",
                pair.mask
            )));
        }
        if mask > limit {
            return Err(invalid(format!("{name}: mask must be in 1..={limit}")));
        }
        if joins_previous {
            op |= OP_AND;
        }
        Ok(Pair::mask(op, mask))
    } else {
        if matches!(pair.op, Op::Match | Op::NotMatch) {
            return Err(invalid(format!(
                "{name}: match operators need a bitmask component"
            )));
        }
        // a pair without its operand would silently compare against 0
        let Some(value) = pair.value else {
            return Err(invalid(format!("{name}: value is required")));
        };
        if pair.mask != 0 {
            return Err(invalid(format!(
                "{name}: numeric pairs carry value, not mask"
            )));
        }
        if value > limit {
            return Err(invalid(format!("{name}: value {value} exceeds {limit}")));
        }
        let mut op = pair.op.to_byte();
        if joins_previous {
            op |= OP_AND;
        }
        if typ == T_FLOW_LABEL {
            // RFC 8956 §3.7 asks for the 4-octet operand width even when the
            // value would fit a narrower one
            Pair::numeric_exact(op, value, 4).map_err(|err| invalid(format!("{name}: {err}")))
        } else {
            Ok(Pair::numeric(op, value))
        }
    }
}

/// Fragment operand bits a family can express: IPv4 carries DF|IsF|FF|LF,
/// IPv6 has no DF bit (RFC 8956 §3.6). A composite mask is accepted and the
/// bits the family cannot express are dropped — the wire decoder normalizes
/// the same way — but a mask that keeps nothing stays rejected by the caller
/// instead of becoming an always-true component.
fn fragment_mask(mask: u64, family: Family) -> u64 {
    let accepted = match family {
        Family::Ipv6 => u64::from(FRAG_ISF | FRAG_FF | FRAG_LF),
        Family::Ipv4 => u64::from(FRAG_DF | FRAG_ISF | FRAG_FF | FRAG_LF),
    };
    if mask & !accepted != 0 {
        tracing::warn!(
            mask,
            accepted,
            family = super::family_name(family),
            "dropping fragment mask bits this family's operand cannot express"
        );
    }
    mask & accepted
}

fn max_operand(typ: u8) -> u64 {
    match typ {
        T_IP_PROTOCOL | T_ICMP_TYPE | T_ICMP_CODE => u64::from(u8::MAX),
        T_PORT | T_DST_PORT | T_SRC_PORT | T_PACKET_LENGTH => u64::from(u16::MAX),
        T_DSCP => 63,
        T_FLOW_LABEL => 0x000f_ffff,
        T_TCP_FLAGS => u64::from(u16::MAX),
        T_FRAGMENT => u64::from(FRAG_DF | FRAG_ISF | FRAG_FF | FRAG_LF),
        _ => u64::MAX,
    }
}
