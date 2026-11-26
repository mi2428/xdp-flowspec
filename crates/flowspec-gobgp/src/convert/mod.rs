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

use std::fmt;

use flowspec_common::nlri::write_nlri_frame;
use flowspec_common::proto::RuleJson;
use flowspec_common::wire::{Family, FsAction, NlriError, MAX_COMPONENTS};

use crate::api;

mod action;
mod nlri;

#[cfg(test)]
pub(crate) mod fixtures;
#[cfg(test)]
mod tests;

use action::{action_json, actions_from_pattrs};
use nlri::flowspec_from_path;

const MAX_NLRI_BYTES: usize = (1 + 1 + 1 + 16) * MAX_COMPONENTS + 2;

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
            Self::Nlri(err) => write!(formatter, "the NLRI cannot be encoded: {err}"),
        }
    }
}

impl std::error::Error for ConvertError {}

#[derive(Clone, Debug, PartialEq)]
pub struct ConvertedRule {
    pub nlri_hex: String,
    pub actions: Vec<FsAction>,
    pub rule: RuleJson,
}

pub fn rule_from_path(path: &api::Path, family: Family) -> Result<ConvertedRule, ConvertError> {
    let flowspec = flowspec_from_path(path, family)?;
    let mut buf = [0u8; MAX_NLRI_BYTES];
    let len = write_nlri_frame(&flowspec, &mut buf).map_err(ConvertError::Nlri)?;
    let mut nlri_hex = String::with_capacity(len * 2);
    for byte in &buf[..len] {
        nlri_hex.push_str(&format!("{byte:02x}"));
    }
    let actions = actions_from_pattrs(&path.pattrs)?;
    let rule = RuleJson {
        components: Vec::new(),
        actions: actions.iter().map(action_json).collect(),
        nlri_hex: Some(nlri_hex.clone()),
        family: Some(family_name(family).to_owned()),
    };
    Ok(ConvertedRule {
        nlri_hex,
        actions,
        rule,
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
