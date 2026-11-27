use std::net::{Ipv4Addr, Ipv6Addr};

use flowspec_common::fib::{component_value, FsComponent, FsRuleEntry};
use flowspec_common::nlri::write_nlri_frame;
use flowspec_common::nlri::write_vpn_nlri_frame;
use flowspec_common::proto::{ComponentJson, Op, PairJson, RuleJson, SAFI_FLOW_SPEC_VPN};
use flowspec_common::wire::*;

use crate::action::actions_to_json;
use crate::convert::{family_name, to_hex};

// Two bytes of extended framing plus the RD of a VPN frame plus the largest
// per-component encoding (type + length + offset octets and 16 pattern bytes
// for an IPv6 prefix).
const NLRI_BUFFER: usize = 2 + RD_LEN + MAX_COMPONENTS * (3 + 16);

fn is_prefix(typ: u8) -> bool {
    typ == T_DST_PREFIX || typ == T_SRC_PREFIX
}

fn is_bitmask(typ: u8) -> bool {
    typ == T_TCP_FLAGS || typ == T_FRAGMENT
}

/// Render a published entry as the JSON a client sent. `rds` is the route
/// distinguisher coverage the rule was staged with: the re-encoded NLRI is
/// RD-framed with the first one, so the adapter reads back the exact hex it
/// sent and an operator's dump shows which RD produced the rule; the full
/// coverage travels beside it (`DumpedRule::rds`).
pub(crate) fn rule_json(entry: &FsRuleEntry, redirects: &[(u32, u32)], rds: &[Rd]) -> RuleJson {
    let family = entry_family(entry);
    let mut rule = RuleJson {
        components: Vec::new(),
        actions: actions_to_json(entry, redirects),
        nlri_hex: None,
        family: Some(family_name(family).to_owned()),
        safi: (!rds.is_empty()).then_some(SAFI_FLOW_SPEC_VPN),
    };
    match entry_to_flowspec(entry, family) {
        Ok(flowspec) => {
            let mut buffer = [0u8; NLRI_BUFFER];
            let encoded = match rds.first() {
                Some(rd) => write_vpn_nlri_frame(&VpnFlowspec { rd: *rd, flowspec }, &mut buffer),
                None => write_nlri_frame(&flowspec, &mut buffer),
            };
            match encoded {
                Ok(len) => rule.nlri_hex = Some(to_hex(&buffer[..len])),
                Err(err) => tracing::warn!(%err, "cannot re-encode the rule NLRI"),
            }
            rule.components = render_components(entry, family).unwrap_or_default();
        }
        Err(err) => tracing::warn!(%err, "cannot rebuild the rule flowspec"),
    }
    rule
}

fn entry_family(entry: &FsRuleEntry) -> Family {
    flowspec_common::fib::entry_family(entry).unwrap_or(Family::Ipv4)
}

fn entry_to_flowspec(entry: &FsRuleEntry, family: Family) -> Result<Flowspec, NlriError> {
    let mut flowspec = Flowspec::empty(family);
    let count = usize::from(entry.component_count);
    let mut index = 0usize;
    while index < count {
        let first = entry.components[index];
        if is_prefix(first.typ) {
            if first.op > first.len {
                return Err(NlriError::Truncated);
            }
            let pattern_len = usize::from(first.len - first.op).div_ceil(8);
            flowspec.push(ComponentSpec::prefix(
                first.typ,
                PrefixSpec {
                    len: first.len,
                    offset: first.op,
                    pattern: first.val,
                    pattern_len,
                },
            ))?;
            index += 1;
        } else {
            let mut pairs = [Pair { op: 0, value: 0 }; MAX_PAIRS];
            let mut pair_count = 0usize;
            loop {
                if index >= count {
                    return Err(NlriError::Truncated);
                }
                if pair_count == MAX_PAIRS {
                    return Err(NlriError::TooManyPairs);
                }
                let component = entry.components[index];
                pairs[pair_count] = Pair {
                    op: component.op,
                    value: component_value(&component),
                };
                pair_count += 1;
                index += 1;
                if component.op & OP_END != 0 {
                    break;
                }
            }
            flowspec.push(ComponentSpec::pairs(first.typ, &pairs[..pair_count])?)?;
        }
    }
    Ok(flowspec)
}

fn render_components(entry: &FsRuleEntry, family: Family) -> Option<Vec<ComponentJson>> {
    let mut out = Vec::new();
    let count = usize::from(entry.component_count);
    let mut index = 0usize;
    while index < count {
        let first = entry.components[index];
        let name = type_name(first.typ)?;
        if is_prefix(first.typ) {
            out.push(prefix_json(name, first, family));
            index += 1;
            continue;
        }
        let bitmask = is_bitmask(first.typ);
        let mut pairs = Vec::new();
        loop {
            if index >= count {
                break;
            }
            let component = entry.components[index];
            let op = op_from_byte(component.op, bitmask)?;
            let operand = component_value(&component);
            pairs.push(PairJson {
                op,
                value: if bitmask { None } else { Some(operand) },
                mask: if bitmask { operand } else { 0 },
                and: component.op & OP_AND != 0,
                any: bitmask && component.op & OP_MATCH == 0,
            });
            index += 1;
            if component.op & OP_END != 0 {
                break;
            }
        }
        out.push(ComponentJson {
            r#type: name.to_owned(),
            addr: None,
            prefix_len: None,
            offset: None,
            op: None,
            value: None,
            mask: None,
            pairs: Some(pairs),
        });
    }
    Some(out)
}

fn prefix_json(name: &str, component: FsComponent, family: Family) -> ComponentJson {
    let bits = component.len.saturating_sub(component.op);
    let mut address = [0u8; 16];
    for bit in 0..bits {
        if component.val[usize::from(bit / 8)] & (0x80u8 >> (bit % 8)) == 0 {
            continue;
        }
        let target = usize::from(component.op) + usize::from(bit);
        address[target / 8] |= 0x80u8 >> (target % 8);
    }
    let text = match family {
        Family::Ipv4 => Ipv4Addr::new(address[0], address[1], address[2], address[3]).to_string(),
        Family::Ipv6 => Ipv6Addr::from(address).to_string(),
    };
    ComponentJson {
        r#type: name.to_owned(),
        addr: Some(text),
        prefix_len: Some(component.len),
        offset: Some(component.op),
        op: None,
        value: None,
        mask: None,
        pairs: None,
    }
}

fn op_from_byte(op: u8, bitmask: bool) -> Option<Op> {
    if bitmask {
        // the operator octet carries only the m bit (OP_MATCH) and NOT; the
        // `any` flag reproduces m=0
        return Some(if op & OP_NOT != 0 {
            Op::NotMatch
        } else {
            Op::Match
        });
    }
    let flags = op & !(OP_END | OP_AND | OP_LEN_MASK);
    match flags {
        OP_EQ => Some(Op::Eq),
        OP_GT => Some(Op::Gt),
        OP_GT_EQ => Some(Op::Gte),
        OP_LT => Some(Op::Lt),
        OP_LT_EQ => Some(Op::Lte),
        OP_NEQ => Some(Op::Neq),
        OP_ANY => Some(Op::Any),
        _ => None,
    }
}

const OP_GT_EQ: u8 = OP_GT | OP_EQ;
const OP_LT_EQ: u8 = OP_LT | OP_EQ;
const OP_NEQ: u8 = OP_LT | OP_GT;
const OP_ANY: u8 = OP_LT | OP_GT | OP_EQ;

fn type_name(typ: u8) -> Option<&'static str> {
    Some(match typ {
        T_DST_PREFIX => "dst-prefix",
        T_SRC_PREFIX => "src-prefix",
        T_IP_PROTOCOL => "ip-protocol",
        T_PORT => "port",
        T_DST_PORT => "dst-port",
        T_SRC_PORT => "src-port",
        T_ICMP_TYPE => "icmp-type",
        T_ICMP_CODE => "icmp-code",
        T_TCP_FLAGS => "tcp-flags",
        T_PACKET_LENGTH => "packet-length",
        T_DSCP => "dscp",
        T_FRAGMENT => "fragment",
        T_FLOW_LABEL => "flow-label",
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
