use std::net::{Ipv4Addr, Ipv6Addr};

use flowspec_common::wire::*;

use super::ConvertError;
use crate::api;

pub(super) fn flowspec_from_path(
    path: &api::Path,
    family: Family,
) -> Result<Flowspec, ConvertError> {
    let nlri = path
        .nlri
        .as_ref()
        .and_then(|nlri| nlri.nlri.as_ref())
        .ok_or(ConvertError::NotAFlowSpec)?;
    match nlri {
        api::nlri::Nlri::FlowSpec(flow_spec) => flowspec_from_rules(&flow_spec.rules, family),
        // a SAFI-134 rule is scoped to its RD, which this data plane cannot
        // install (see the module docs); naming it beats "not a FlowSpec"
        api::nlri::Nlri::VpnFlowSpec(_) => Err(ConvertError::VpnScoped),
        _ => Err(ConvertError::NotAFlowSpec),
    }
}

pub(super) fn flowspec_from_rules(
    rules: &[api::FlowSpecRule],
    family: Family,
) -> Result<Flowspec, ConvertError> {
    if rules.is_empty() {
        // a FlowSpec NLRI must name at least one component; an empty one
        // would encode to a frame the agent rejects on every poll
        return Err(ConvertError::Nlri(NlriError::Empty));
    }
    let mut flowspec = Flowspec::empty(family);
    for rule in rules {
        let rule = rule.rule.as_ref().ok_or(ConvertError::UnsupportedRule)?;
        let component = match rule {
            api::flow_spec_rule::Rule::IpPrefix(prefix) => component_from_prefix(prefix, family)?,
            api::flow_spec_rule::Rule::Component(component) => {
                component_from_items(component, family)?
            }
            api::flow_spec_rule::Rule::Mac(_) => return Err(ConvertError::UnsupportedRule),
        };
        flowspec.push(component).map_err(ConvertError::Nlri)?;
    }
    Ok(flowspec)
}

fn component_from_prefix(
    prefix: &api::FlowSpecIpPrefix,
    family: Family,
) -> Result<ComponentSpec, ConvertError> {
    let typ = match prefix.r#type {
        1 => T_DST_PREFIX,
        2 => T_SRC_PREFIX,
        other => return Err(ConvertError::UnsupportedPrefixType(other)),
    };
    let outside = ConvertError::PrefixOutsideAddress {
        len: prefix.prefix_len,
        offset: prefix.offset,
    };
    let len = u8::try_from(prefix.prefix_len).map_err(|_| outside.clone())?;
    let offset = u8::try_from(prefix.offset).map_err(|_| outside)?;
    // RFC 8955 §4.2.2.1 defines no offset byte for IPv4 prefixes: encoding
    // the shift would make the agent install a different prefix
    if family == Family::Ipv4 && offset != 0 {
        return Err(ConvertError::Ipv4PrefixOffset(prefix.offset));
    }
    let (address, max_bits) = match family {
        Family::Ipv4 => {
            let address: Ipv4Addr = prefix
                .prefix
                .parse()
                .map_err(|_| ConvertError::InvalidPrefix(prefix.prefix.clone()))?;
            let mut widened = [0u8; 16];
            widened[..4].copy_from_slice(&address.octets());
            (widened, 32u8)
        }
        Family::Ipv6 => {
            let address: Ipv6Addr = prefix
                .prefix
                .parse()
                .map_err(|_| ConvertError::InvalidPrefix(prefix.prefix.clone()))?;
            (address.octets(), 128u8)
        }
    };
    let spec = prefix_spec(&address, len, offset, max_bits)?;
    Ok(ComponentSpec::prefix(typ, spec))
}

fn prefix_spec(
    address: &[u8; 16],
    len: u8,
    offset: u8,
    max_bits: u8,
) -> Result<PrefixSpec, ConvertError> {
    if len > max_bits || offset > len {
        return Err(ConvertError::PrefixOutsideAddress {
            len: u32::from(len),
            offset: u32::from(offset),
        });
    }
    let span = usize::from(len - offset);
    let mut pattern = [0u8; 16];
    for bit in 0..span {
        let source = usize::from(offset) + bit;
        if address[source / 8] & (0x80 >> (source % 8)) != 0 {
            pattern[bit / 8] |= 0x80 >> (bit % 8);
        }
    }
    Ok(PrefixSpec {
        len,
        offset,
        pattern,
        pattern_len: span.div_ceil(8),
    })
}

fn component_from_items(
    component: &api::FlowSpecComponent,
    family: Family,
) -> Result<ComponentSpec, ConvertError> {
    let typ = u8::try_from(component.r#type)
        .map_err(|_| ConvertError::InvalidComponentType(component.r#type))?;
    if !(T_IP_PROTOCOL..=T_FLOW_LABEL).contains(&typ) {
        return Err(ConvertError::InvalidComponentType(component.r#type));
    }
    // RFC 8956 §3.7: the flow label component is IPv6-only. The agent would
    // reject the encoded rule on every poll, so refuse it here instead.
    if typ == T_FLOW_LABEL && family == Family::Ipv4 {
        return Err(ConvertError::InvalidComponentType(component.r#type));
    }
    if component.items.is_empty() {
        return Err(ConvertError::EmptyComponent(component.r#type));
    }
    let mut pairs = Vec::with_capacity(component.items.len());
    for item in &component.items {
        let op = u8::try_from(item.op).map_err(|_| ConvertError::OperatorOutOfRange(item.op))?;
        pairs.push(Pair {
            op,
            value: item.value,
        });
    }
    if let Some(last) = pairs.last_mut() {
        last.op |= OP_END;
    }
    ComponentSpec::pairs(typ, &pairs).map_err(ConvertError::Nlri)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::convert::fixtures::{component_rule, path, prefix_rule};

    #[test]
    fn component_types_outside_the_flowspec_range_are_rejected() {
        for typ in [0, 1, 14] {
            let rejected = path(vec![component_rule(typ, &[(0x81, 6)])], Vec::new());
            assert_eq!(
                flowspec_from_path(&rejected, Family::Ipv4).unwrap_err(),
                ConvertError::InvalidComponentType(typ)
            );
        }
    }

    #[test]
    fn an_ipv4_prefix_with_an_offset_is_rejected() {
        // RFC 8955 §4.2.2.1 has no offset byte: encoding the shift would
        // install a different prefix than the peer advertised
        let rejected = path(vec![prefix_rule(1, "192.0.2.0", 24, 4)], Vec::new());
        assert_eq!(
            flowspec_from_path(&rejected, Family::Ipv4).unwrap_err(),
            ConvertError::Ipv4PrefixOffset(4)
        );
        // IPv6 keeps the RFC 8956 §3.1 offset semantics
        let accepted = path(
            vec![prefix_rule(2, "::1234:5678:9a00:0", 104, 65)],
            Vec::new(),
        );
        assert!(flowspec_from_path(&accepted, Family::Ipv6).is_ok());
    }

    #[test]
    fn a_flow_label_component_is_ipv6_only() {
        // RFC 8956 §3.7
        let rejected = path(
            vec![component_rule(T_FLOW_LABEL.into(), &[(0x81, 5)])],
            Vec::new(),
        );
        assert_eq!(
            flowspec_from_path(&rejected, Family::Ipv4).unwrap_err(),
            ConvertError::InvalidComponentType(u32::from(T_FLOW_LABEL))
        );
        let accepted = path(
            vec![component_rule(T_FLOW_LABEL.into(), &[(0x81, 5)])],
            Vec::new(),
        );
        assert!(flowspec_from_path(&accepted, Family::Ipv6).is_ok());
    }

    #[test]
    fn an_operator_wider_than_one_octet_is_rejected() {
        let rejected = path(
            vec![component_rule(T_PORT.into(), &[(0x181, 443)])],
            Vec::new(),
        );
        assert_eq!(
            flowspec_from_path(&rejected, Family::Ipv4).unwrap_err(),
            ConvertError::OperatorOutOfRange(0x181)
        );
    }

    #[test]
    fn a_prefix_that_does_not_parse_for_the_family_is_rejected() {
        let rejected = path(vec![prefix_rule(1, "2001:db8::", 32, 0)], Vec::new());
        assert_eq!(
            flowspec_from_path(&rejected, Family::Ipv4).unwrap_err(),
            ConvertError::InvalidPrefix("2001:db8::".to_owned())
        );
        let too_long = path(vec![prefix_rule(1, "192.0.2.0", 40, 0)], Vec::new());
        assert_eq!(
            flowspec_from_path(&too_long, Family::Ipv4).unwrap_err(),
            ConvertError::PrefixOutsideAddress { len: 40, offset: 0 }
        );
    }
}
