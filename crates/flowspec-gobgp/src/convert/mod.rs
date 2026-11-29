//! Conversion from the GoBGP v4 gRPC API types (`crate::api`) to the flowspec
//! wire model in `flowspec-common`.
//!
//! Only the parts the data plane executes are mapped: the FlowSpec NLRI
//! becomes a `Flowspec` (re-encoded as framed NLRI hex, the agent's raw form)
//! and the FlowSpec extended communities become `FsAction`s. GoBGP stores the
//! RFC 8955 §4.2.1 operator octet verbatim in `FlowSpecComponentItem::op`
//! (including its length bits and, for the last item, the end-of-list bit),
//! so pairs map one to one; the end bit is still forced on the last item so a
//! producer that omits it cannot yield a component the agent's parser rejects.
//!
//! A redirect action carries its route target on the wire, but the FS-FIB only
//! keeps a `u32` redirect id (the REDIR map key), so the target's local
//! administrator becomes the id and the AS/address is kept for logging. Two
//! targets that differ only in the AS/address would collide on that key, so a
//! path carrying both is refused at conversion time.
//!
//! A VPN Flow Spec (AFI 1/2, SAFI 134, RFC 8955 §8) is decoded by
//! [`vpn_rule_from_path`]: its RD stays part of the rule's identity and of the
//! framed NLRI hex, and the agent resolves it to the VRF instance that
//! enforces the rule, so a converted VPN rule names `safi: 134` and the
//! adapter forwards it unchanged. [`rule_from_path`] still refuses a SAFI-134
//! path with [`ConvertError::VpnScoped`]: a VPN path must reach the VPN family
//! of the adapter, never the global table.

use std::fmt;

use flowspec_common::nlri::{write_nlri_frame, write_vpn_nlri_frame};
use flowspec_common::proto::{ActionJson, RuleJson, SAFI_FLOW_SPEC_VPN};
use flowspec_common::wire::{Family, NlriError, Rd, VpnFlowspec, MAX_COMPONENTS, RD_LEN};

use crate::api;

mod action;
mod nlri;

#[cfg(test)]
pub(crate) mod fixtures;
#[cfg(test)]
mod gobgpd_tests;
#[cfg(test)]
mod tests;

use action::{action_json, actions_from_pattrs};
use nlri::flowspec_from_path;

const MAX_NLRI_BYTES: usize = (1 + 1 + 1 + 16) * MAX_COMPONENTS + 2;
/// The RD sits inside the §4.1 outer length (RFC 8955 §8 Figure 7).
const MAX_VPN_NLRI_BYTES: usize = RD_LEN + MAX_NLRI_BYTES;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConvertError {
    NotAFlowSpec,
    UnsupportedRule,
    UnsupportedPrefixType(u32),
    InvalidPrefix(String),
    PrefixOutsideAddress {
        len: u32,
        offset: u32,
    },
    InvalidComponentType(u32),
    EmptyComponent(u32),
    OperatorOutOfRange(u32),
    FieldOutOfRange {
        field: &'static str,
        value: u32,
    },
    InvalidRate,
    /// A FlowSpec action community the gobgp proto cannot represent (0x800c).
    UndecodableAction(u32),
    /// Two route targets of one path map to the same REDIR key.
    RedirectIdCollision {
        id: u32,
    },
    /// IPv4 prefixes carry no offset byte (RFC 8955 §4.2.2.1).
    Ipv4PrefixOffset(u32),
    /// A VPN (SAFI 134) Flow Spec scoped to a route distinguisher.
    VpnScoped,
    /// A VPN Flow Spec NLRI without the RD RFC 8955 §8 requires.
    MissingRouteDistinguisher,
    /// The RD's administrator value is not an IPv4 address (RFC 4364 §4.2).
    InvalidRdAddress(String),
    Nlri(NlriError),
}

impl fmt::Display for ConvertError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAFlowSpec => formatter.write_str("the path does not carry a FlowSpec NLRI"),
            Self::UnsupportedRule => formatter.write_str(
                "unsupported FlowSpec rule (only IP prefix and component rules are supported)",
            ),
            Self::UnsupportedPrefixType(typ) => {
                write!(
                    formatter,
                    "unsupported prefix type {typ}: expected 1 (dst) or 2 (src)"
                )
            }
            Self::InvalidPrefix(prefix) => {
                write!(
                    formatter,
                    "prefix {prefix:?} does not parse for the selected family"
                )
            }
            Self::PrefixOutsideAddress { len, offset } => write!(
                formatter,
                "prefix length {len} with offset {offset} does not fit the address width"
            ),
            Self::InvalidComponentType(typ) => {
                write!(formatter, "unsupported component type {typ}")
            }
            Self::EmptyComponent(typ) => {
                write!(formatter, "component type {typ} carries no match items")
            }
            Self::OperatorOutOfRange(op) => {
                write!(
                    formatter,
                    "operator {op} does not fit the one-octet encoding"
                )
            }
            Self::FieldOutOfRange { field, value } => {
                write!(formatter, "{field} {value} does not fit the wire encoding")
            }
            Self::InvalidRate => formatter.write_str("the traffic rate is not a number"),
            Self::UndecodableAction(typ) => write!(
                formatter,
                "action community 0x{typ:04x} cannot be decoded by the gobgpd API"
            ),
            Self::RedirectIdCollision { id } => {
                write!(formatter, "two route targets map to redirect id {id}")
            }
            Self::Ipv4PrefixOffset(offset) => write!(
                formatter,
                "an IPv4 prefix carries no offset byte (RFC 8955 4.2.2.1), got {offset}"
            ),
            Self::VpnScoped => formatter.write_str(
                "a VPN Flow Spec path reached the SAFI-133 converter; run the adapter with `--family vpn-v4` or `--family vpn-v6`",
            ),
            Self::MissingRouteDistinguisher => formatter.write_str(
                "the VPN Flow Spec NLRI carries no route distinguisher (RFC 8955 §8)",
            ),
            Self::InvalidRdAddress(addr) => {
                write!(formatter, "route distinguisher {addr:?} is not an IPv4 address")
            }
            Self::Nlri(err) => write!(formatter, "the NLRI cannot be encoded: {err}"),
        }
    }
}

impl std::error::Error for ConvertError {}

/// Which SAFI a snapshot's paths belong to: the global FlowSpec table (133)
/// or the RD-scoped one (134, RFC 8955 §8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Safi {
    /// SAFI 133, the global FlowSpec table.
    FlowSpec,
    /// SAFI 134, the RD-scoped FlowSpec table.
    FlowSpecVpn,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ConvertedRule {
    pub nlri_hex: String,
    pub actions: Vec<ActionJson>,
    pub rule: RuleJson,
    /// The route distinguisher a SAFI-134 rule is scoped to; None for a global
    /// rule. The adapter names the instance it withdraws from through this RD,
    /// because the mapping lives in the agent, not in this process.
    pub rd: Option<Rd>,
}

pub fn rule_from_path(path: &api::Path, family: Family) -> Result<ConvertedRule, ConvertError> {
    let flowspec = flowspec_from_path(path, family)?;
    let mut buf = [0u8; MAX_NLRI_BYTES];
    let len = write_nlri_frame(&flowspec, &mut buf).map_err(ConvertError::Nlri)?;
    let mut nlri_hex = String::with_capacity(len * 2);
    for byte in &buf[..len] {
        nlri_hex.push_str(&format!("{byte:02x}"));
    }
    let actions: Vec<ActionJson> = actions_from_pattrs(&path.pattrs)?
        .iter()
        .map(action_json)
        .collect();
    let rule = RuleJson {
        components: Vec::new(),
        actions: actions.clone(),
        nlri_hex: Some(nlri_hex.clone()),
        family: Some(family_name(family).to_owned()),
        safi: None,
    };
    Ok(ConvertedRule {
        nlri_hex,
        actions,
        rule,
        rd: None,
    })
}

pub fn family_name(family: Family) -> &'static str {
    match family {
        Family::Ipv4 => "ipv4",
        Family::Ipv6 => "ipv6",
    }
}

pub fn api_family(family: Family) -> api::Family {
    let afi = match family {
        Family::Ipv4 => api::family::Afi::Ip,
        Family::Ipv6 => api::family::Afi::Ip6,
    };
    api::Family {
        afi: i32::from(afi),
        safi: i32::from(api::family::Safi::FlowSpecUnicast),
    }
}

/// The gRPC family of the RD-scoped Flow Spec table (AFI 1/2, SAFI 134).
///
/// gobgpd v4.11.0 serves this family through the same `ListPath`/`AddPath`
/// calls as SAFI 133 and returns the NLRI as `api.NLRI.VpnFlowSpec`, so a
/// caller passes this to [`api::ListPathRequest::family`] or
/// [`api::Path::family`] exactly like [`api_family`].
pub fn api_vpn_family(family: Family) -> api::Family {
    let afi = match family {
        Family::Ipv4 => api::family::Afi::Ip,
        Family::Ipv6 => api::family::Afi::Ip6,
    };
    api::Family {
        afi: i32::from(afi),
        safi: i32::from(api::family::Safi::FlowSpecVpn),
    }
}

/// A VPN (SAFI 134) Flow Spec decoded from a gobgp path: the RD that scopes
/// it, the canonical framed NLRI hex the codec produces, and its actions.
#[derive(Clone, Debug, PartialEq)]
pub struct ConvertedVpnRule {
    /// The route distinguisher the rule is scoped to (RFC 8955 §8).
    pub rd: Rd,
    /// The RD-framed NLRI, hex-encoded (outer length included).
    pub nlri_hex: String,
    /// The filtering actions the path's extended communities carry.
    pub actions: Vec<ActionJson>,
}

impl ConvertedVpnRule {
    /// The same rule in the reconciler's shape. The RD-framed hex is the
    /// rule's identity (the agent dumps the same hex back) and the `safi`
    /// selector keeps the agent from reading it as a global rule.
    pub fn into_rule(self, family: Family) -> ConvertedRule {
        let rule = RuleJson {
            components: Vec::new(),
            actions: self.actions.clone(),
            nlri_hex: Some(self.nlri_hex.clone()),
            family: Some(family_name(family).to_owned()),
            safi: Some(SAFI_FLOW_SPEC_VPN),
        };
        ConvertedRule {
            nlri_hex: self.nlri_hex,
            actions: self.actions,
            rule,
            rd: Some(self.rd),
        }
    }
}

/// Decode a SAFI-134 path's VPN Flow Spec NLRI. `family` is the address
/// family of its components (AFI 1 or 2, RFC 8956 §2).
pub fn vpn_rule_from_path(
    path: &api::Path,
    family: Family,
) -> Result<ConvertedVpnRule, ConvertError> {
    let nlri = path
        .nlri
        .as_ref()
        .and_then(|nlri| nlri.nlri.as_ref())
        .ok_or(ConvertError::NotAFlowSpec)?;
    let api::nlri::Nlri::VpnFlowSpec(vpn) = nlri else {
        return Err(ConvertError::NotAFlowSpec);
    };
    let rd = rd_from_api(vpn.rd.as_ref())?;
    let flowspec = nlri::flowspec_from_rules(&vpn.rules, family)?;
    let mut buf = [0u8; MAX_VPN_NLRI_BYTES];
    let len = write_vpn_nlri_frame(&VpnFlowspec { rd, flowspec }, &mut buf)
        .map_err(ConvertError::Nlri)?;
    let mut nlri_hex = String::with_capacity(len * 2);
    for byte in &buf[..len] {
        nlri_hex.push_str(&format!("{byte:02x}"));
    }
    let actions = actions_from_pattrs(&path.pattrs)?
        .iter()
        .map(action_json)
        .collect();
    Ok(ConvertedVpnRule {
        rd,
        nlri_hex,
        actions,
    })
}

/// Map the proto RD onto the wire type. The three oneof arms are exactly the
/// RFC 4364 §4.2 types 0/1/2 that RFC 8955 §8 puts ahead of the components.
pub(crate) fn rd_from_api(rd: Option<&api::RouteDistinguisher>) -> Result<Rd, ConvertError> {
    use api::route_distinguisher::Rd as ApiRd;
    let rd = rd
        .and_then(|rd| rd.rd.as_ref())
        .ok_or(ConvertError::MissingRouteDistinguisher)?;
    match rd {
        ApiRd::TwoOctetAsn(as2) => Ok(Rd::As2 {
            asn: u16::try_from(as2.admin).map_err(|_| ConvertError::FieldOutOfRange {
                field: "2-octet route distinguisher AS",
                value: as2.admin,
            })?,
            assigned: as2.assigned,
        }),
        ApiRd::IpAddress(ip) => {
            let addr: [u8; 4] = ip
                .admin
                .parse::<std::net::Ipv4Addr>()
                .map_err(|_| ConvertError::InvalidRdAddress(ip.admin.clone()))?
                .octets();
            Ok(Rd::Ipv4 {
                addr,
                assigned: u16::try_from(ip.assigned).map_err(|_| {
                    ConvertError::FieldOutOfRange {
                        field: "route distinguisher assigned value",
                        value: ip.assigned,
                    }
                })?,
            })
        }
        ApiRd::FourOctetAsn(as4) => Ok(Rd::As4 {
            asn: as4.admin,
            assigned: u16::try_from(as4.assigned).map_err(|_| ConvertError::FieldOutOfRange {
                field: "route distinguisher assigned value",
                value: as4.assigned,
            })?,
        }),
    }
}
