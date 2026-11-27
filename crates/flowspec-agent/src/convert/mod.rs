//! Rule conversion: JSON rule → FS-FIB entry.
//!
//! A rule with an empty `actions` list is a match-and-count rule (RFC 8955
//! §7.1 counting). The data plane counts the match and then returns a
//! non-terminal pass, which STOPS the rule scan: lower-precedence rules are
//! not evaluated for that traffic. Such a rule is not a harmless observer; it
//! shadows everything below it, so it has to be given the precedence its
//! operator intends.
//!
//! `nlri_hex` carries no intrinsic address family. With an explicit `family`
//! the declared family is authoritative — the bytes are reinterpreted under
//! it, which is the only honest reading without the sender's intent — and a
//! hex string that also decodes under the other family is only reported, not
//! rejected.

use std::fmt;

use flowspec_common::fib::{rule_from_flowspec, FsRuleEntry};
use flowspec_common::nlri::{parse_nlri_frame, parse_vpn_nlri_frame};
use flowspec_common::proto::{ComponentJson, RuleJson, SAFI_FLOW_SPEC, SAFI_FLOW_SPEC_VPN};
use flowspec_common::wire::*;

use crate::action::{actions_from_json, redirects_from_json};

mod component;
mod hex;

use component::component_spec;
use hex::from_hex;
pub(crate) use hex::to_hex;

#[derive(Debug)]
pub(crate) struct InvalidRule(String);

impl InvalidRule {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for InvalidRule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for InvalidRule {}

pub(crate) fn invalid(message: impl Into<String>) -> InvalidRule {
    InvalidRule::new(message)
}

/// A rule after validation: the data-plane entry plus the redirect
/// resolutions the entry's redirect actions refer to. `redirects` are the
/// explicit (REDIR id, ifindex) pairs; `pending_redirects` are ids without
/// an explicit ifindex, resolved through the agent's route-target table at
/// commit. `rd` is the route distinguisher a SAFI-134 rule was framed with,
/// which selects the VRF instance that enforces it and never reaches the
/// entry.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PreparedRule {
    pub(crate) entry: FsRuleEntry,
    pub(crate) rd: Option<Rd>,
    pub(crate) redirects: Vec<(u32, u32)>,
    pub(crate) pending_redirects: Vec<u32>,
}

pub(crate) fn prepare_rule(rule: &RuleJson) -> Result<PreparedRule, InvalidRule> {
    // the structured form would be silently ignored, so a client that sends
    // both would believe its components were installed and validated
    if rule.nlri_hex.is_some() && !rule.components.is_empty() {
        return Err(invalid(
            "a rule carries either nlri_hex or components, not both",
        ));
    }
    let actions = actions_from_json(&rule.actions)?;
    let resolutions = redirects_from_json(&rule.actions)?;
    let redirects = resolutions.resolved;
    let pending_redirects = resolutions.pending;
    let (flowspec, rd) = match rule.safi() {
        SAFI_FLOW_SPEC => (flowspec_from_rule(rule)?, None),
        SAFI_FLOW_SPEC_VPN => {
            // a VRF-scoped rule from components is expressed as an RD-framed
            // nlri_hex: the structured form carries no route distinguisher,
            // and inventing one would invent the VPN scope
            let hex = rule.nlri_hex.as_deref().ok_or_else(|| {
                invalid("a SAFI-134 rule carries its RD-scoped components as nlri_hex")
            })?;
            let (vpn, note) = vpn_from_hex(hex, rule.family.as_deref())?;
            if let Some(note) = note {
                tracing::warn!(%note, "nlri_hex family");
            }
            (vpn.flowspec, Some(vpn.rd))
        }
        other => {
            return Err(invalid(format!(
                "unknown safi {other}: expected {SAFI_FLOW_SPEC} or {SAFI_FLOW_SPEC_VPN}"
            )))
        }
    };
    let entry = rule_from_flowspec(&flowspec, &actions)
        .map_err(|err| invalid(format!("the rule exceeds the FS-FIB limits: {err}")))?;
    Ok(PreparedRule {
        entry,
        rd,
        redirects,
        pending_redirects,
    })
}

fn flowspec_from_rule(rule: &RuleJson) -> Result<Flowspec, InvalidRule> {
    match &rule.nlri_hex {
        Some(hex) => {
            let (flowspec, reinterpreted) = flowspec_from_hex(hex, rule.family.as_deref())?;
            if let Some(note) = reinterpreted {
                tracing::warn!(%note, "nlri_hex family");
            }
            Ok(flowspec)
        }
        None => flowspec_from_components(&rule.components, rule.family.as_deref()),
    }
}

/// Reported when an explicit `family` reinterprets `nlri_hex` bytes that also
/// decode under the other family: the bytes alone cannot be checked against
/// the sender's intent, so this is the operator's only warning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FamilyReinterpretation {
    chosen: Family,
    other: Family,
}

impl fmt::Display for FamilyReinterpretation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "nlri_hex decodes as both {} and {}; the explicit family {} wins and the bytes are reinterpreted under it",
            family_name(self.chosen),
            family_name(self.other),
            family_name(self.chosen)
        )
    }
}

fn flowspec_from_hex(
    hex: &str,
    family: Option<&str>,
) -> Result<(Flowspec, Option<FamilyReinterpretation>), InvalidRule> {
    decode_nlri(hex, family, flat_frame)
}

fn vpn_from_hex(
    hex: &str,
    family: Option<&str>,
) -> Result<(VpnFlowspec, Option<FamilyReinterpretation>), InvalidRule> {
    decode_nlri(hex, family, vpn_frame)
}

/// Decode `hex` under one family, or under both when the rule does not name
/// one. The shared body of the SAFI-133 and the RD-framed SAFI-134 decode: the
/// two differ only in the frame they expect.
fn decode_nlri<T>(
    hex: &str,
    family: Option<&str>,
    decode: impl Fn(&[u8], Family) -> Result<T, InvalidRule>,
) -> Result<(T, Option<FamilyReinterpretation>), InvalidRule> {
    let bytes = from_hex(hex)?;
    let Some(name) = family else {
        // a byte string that decodes under both families (numeric-only
        // NLRIs) has no well-defined family: installing it as IPv4 would
        // silently enforce it on the wrong traffic, so the caller must
        // state the family
        return match (decode(&bytes, Family::Ipv4), decode(&bytes, Family::Ipv6)) {
            (Ok(_), Ok(_)) => Err(invalid(
                "nlri_hex decodes as both IPv4 and IPv6; pass the rule family explicitly",
            )),
            (Ok(value), Err(_)) | (Err(_), Ok(value)) => Ok((value, None)),
            (Err(v4_error), Err(v6_error)) => Err(invalid(format!(
                "invalid nlri_hex ({v4_error}; {v6_error})"
            ))),
        };
    };

    let chosen = parse_family(name)?;
    let other = match chosen {
        Family::Ipv4 => Family::Ipv6,
        Family::Ipv6 => Family::Ipv4,
    };
    match (decode(&bytes, chosen), decode(&bytes, other)) {
        (Ok(value), Ok(_)) => Ok((value, Some(FamilyReinterpretation { chosen, other }))),
        (Ok(value), Err(_)) => Ok((value, None)),
        (Err(err), Ok(_)) => {
            // the declared family cannot parse these bytes, so there is no
            // rule to publish; the other family's success is the actionable
            // hint that the family is wrong
            tracing::warn!(
                family = family_name(chosen),
                other = family_name(other),
                "nlri_hex is invalid under the declared family but decodes as the other one"
            );
            Err(invalid(format!(
                "invalid nlri_hex: {err}; the same bytes decode as {} — check the rule family",
                family_name(other)
            )))
        }
        (Err(err), Err(_)) => Err(invalid(format!("invalid nlri_hex: {err}"))),
    }
}

fn flat_frame(bytes: &[u8], family: Family) -> Result<Flowspec, InvalidRule> {
    let (flowspec, consumed) = parse_nlri_frame(bytes, family)
        .map_err(|err| invalid(format!("invalid nlri_hex: {err}")))?;
    if consumed != bytes.len() {
        return Err(invalid(format!(
            "invalid nlri_hex: {} octets after the NLRI",
            bytes.len() - consumed
        )));
    }
    Ok(flowspec)
}

fn vpn_frame(bytes: &[u8], family: Family) -> Result<VpnFlowspec, InvalidRule> {
    let (vpn, consumed) = parse_vpn_nlri_frame(bytes, family)
        .map_err(|err| invalid(format!("invalid nlri_hex: {err}")))?;
    if consumed != bytes.len() {
        return Err(invalid(format!(
            "invalid nlri_hex: {} octets after the NLRI",
            bytes.len() - consumed
        )));
    }
    Ok(vpn)
}

fn flowspec_from_components(
    components: &[ComponentJson],
    family: Option<&str>,
) -> Result<Flowspec, InvalidRule> {
    let family = match family {
        Some(name) => parse_family(name)?,
        None => detect_family(components),
    };
    let mut built = Vec::with_capacity(components.len());
    for component in components {
        built.push(component_spec(component, family)?);
    }
    built.sort_by_key(|(typ, _)| *typ);

    let mut flowspec = Flowspec::empty(family);
    let mut previous = None;
    for (typ, spec) in &built {
        if previous == Some(*typ) {
            return Err(invalid(format!(
                "component type {typ} appears more than once"
            )));
        }
        previous = Some(*typ);
        flowspec
            .push(*spec)
            .map_err(|err| invalid(format!("too many components: {err}")))?;
    }
    // a component-less rule would match every packet; RFC 8955 §4.2 encodes
    // one or more components, so this stays rejected at install time too
    if flowspec.count == 0 {
        return Err(invalid("a rule needs at least one component"));
    }
    Ok(flowspec)
}

fn detect_family(components: &[ComponentJson]) -> Family {
    let ipv6 = components.iter().any(|component| {
        component.r#type == "flow-label"
            || component
                .addr
                .as_deref()
                .is_some_and(|addr| addr.contains(':'))
    });
    if ipv6 {
        Family::Ipv6
    } else {
        Family::Ipv4
    }
}

pub(crate) fn parse_family(name: &str) -> Result<Family, InvalidRule> {
    match name {
        "ipv4" => Ok(Family::Ipv4),
        "ipv6" => Ok(Family::Ipv6),
        other => Err(invalid(format!(
            "unknown family {other:?}: expected ipv4 or ipv6"
        ))),
    }
}

pub(crate) fn family_name(family: Family) -> &'static str {
    match family {
        Family::Ipv4 => "ipv4",
        Family::Ipv6 => "ipv6",
    }
}

#[cfg(test)]
mod tests;
