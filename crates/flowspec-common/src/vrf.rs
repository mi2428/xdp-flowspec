//! The operator's VRF inventory: the iface-to-VRF assignment and the
//! RD-to-VRF mapping.
//!
//! File format (JSON, `--vrf-table`), two top-level sections:
//!
//! ```json
//! {
//!   "ifaces": [
//!     {"iface": "fs-a", "vrf": "default"},
//!     {"iface": "fs-e", "vrf": "blue"}
//!   ],
//!   "rds": [
//!     {"rd-as2": {"asn": 65000, "assigned": 1}, "vrf": "blue"}
//!   ]
//! }
//! ```
//!
//! An `rds` entry spells its route distinguisher exactly once, out of
//! `rd-as2 {asn, assigned}`, `rd-ipv4 {addr, assigned}` and `rd-as4 {asn,
//! assigned}` — the three RFC 4364 §4.2 types the wire model carries.
//!
//! The table is one deploy unit: the agent attaches one eBPF instance per VRF
//! listed under `ifaces` and resolves a VPN rule's route distinguisher through
//! `rds`, and the metrics exporter reads the `ifaces` section as the
//! deployment's VRF inventory.

use std::net::Ipv4Addr;
use std::path::Path;

use serde::Deserialize;

use crate::wire::Rd;

type Result<T> = std::result::Result<T, VrfTableError>;

/// Why a VRF table was rejected.
#[derive(Debug)]
pub struct VrfTableError {
    message: String,
}

impl VrfTableError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for VrfTableError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for VrfTableError {}

/// Abort a validation with the message the operator reads.
macro_rules! reject {
    ($($arg:tt)*) => {
        return Err($crate::vrf::VrfTableError::new(format!($($arg)*)))
    };
}

/// The VRF a deployment's default instance is named, and the instance every
/// request without a `vrf` selector addresses.
pub const DEFAULT_VRF: &str = "default";

/// Longest accepted VRF name, matching the DNS-label-shaped charset below.
const MAX_VRF_NAME_LEN: usize = 32;

/// The charset a VRF name must match, quoted verbatim in the error message.
const NAME_RULE: &str = "^[a-z][a-z0-9_.-]{0,31}$";

/// Whether `name` is usable as a VRF name.
///
/// The rule is not cosmetic: the pin directory is built from the name and
/// every map pin name is upper-case (`RULES0`, `CONTAIN_STATS`, …), so a
/// lower-case first character makes a name-to-map-pin collision impossible.
pub fn is_valid_vrf_name(name: &str) -> bool {
    name.len() <= MAX_VRF_NAME_LEN
        && name.starts_with(|first: char| first.is_ascii_lowercase())
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-')
        })
}

/// One interface and the VRF whose policy polices it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IfaceEntry {
    iface: String,
    vrf: String,
}

/// One route distinguisher and the VRF that enforces the VPN rules carrying it.
/// Exactly one of the three spellings must be present.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RdEntry {
    #[serde(rename = "rd-as2")]
    rd_as2: Option<RdAs2>,
    #[serde(rename = "rd-ipv4")]
    rd_ipv4: Option<RdIpv4>,
    #[serde(rename = "rd-as4")]
    rd_as4: Option<RdAs4>,
    vrf: String,
}

/// RFC 4364 §4.2 type 0: 2-octet AS and a 4-octet assigned value.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RdAs2 {
    asn: u16,
    assigned: u32,
}

/// RFC 4364 §4.2 type 1: an IPv4 administrator and a 2-octet assigned value.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RdIpv4 {
    addr: Ipv4Addr,
    assigned: u16,
}

/// RFC 4364 §4.2 type 2: 4-octet AS and a 2-octet assigned value.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RdAs4 {
    asn: u32,
    assigned: u16,
}

impl RdEntry {
    /// The entry's route distinguisher. Two spellings on one entry (or none)
    /// are rejected: the wire type has exactly one form, so an operator who
    /// wrote two meant two mappings.
    fn rd(&self) -> Result<Rd> {
        let present = [
            self.rd_as2.is_some(),
            self.rd_ipv4.is_some(),
            self.rd_as4.is_some(),
        ];
        if present.iter().filter(|present| **present).count() != 1 {
            reject!("exactly one of rd-as2, rd-ipv4 or rd-as4 must be present");
        }
        Ok(match (&self.rd_as2, &self.rd_ipv4, &self.rd_as4) {
            (Some(rd), None, None) => Rd::As2 {
                asn: rd.asn,
                assigned: rd.assigned,
            },
            (None, Some(rd), None) => Rd::Ipv4 {
                addr: rd.addr.octets(),
                assigned: rd.assigned,
            },
            (None, None, Some(rd)) => Rd::As4 {
                asn: rd.asn,
                assigned: rd.assigned,
            },
            _ => unreachable!("exactly one spelling is present"),
        })
    }
}

/// The two table sections as they are written on disk.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    #[serde(default)]
    ifaces: Vec<IfaceEntry>,
    #[serde(default)]
    rds: Vec<RdEntry>,
}

/// The parsed operator table: the iface-to-VRF assignment and the RD-to-VRF
/// mapping.
#[derive(Clone, Debug, Default)]
pub struct VrfTable {
    /// `(iface, vrf)` in file order.
    ifaces: Vec<(String, String)>,
    /// `(rd, vrf)` in file order.
    rds: Vec<(Rd, String)>,
}

impl VrfTable {
    /// Parse and validate the table file. Any defect rejects the whole file: a
    /// table that half-validates would attach an instance the operator did not
    /// describe.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|err| {
            VrfTableError::new(format!("reading the VRF table {}: {err}", path.display()))
        })?;
        Self::parse(&raw).map_err(|err| {
            VrfTableError::new(format!("parsing the VRF table {}: {err}", path.display()))
        })
    }

    /// Parse a table from its JSON text (also the test seam for the loader
    /// rules).
    pub fn parse(raw: &str) -> Result<Self> {
        let parsed: Table = serde_json::from_str(raw)
            .map_err(|err| VrfTableError::new(format!("the VRF table is not valid JSON: {err}")))?;

        let mut ifaces: Vec<(String, String)> = Vec::with_capacity(parsed.ifaces.len());
        for entry in &parsed.ifaces {
            check_name(&entry.vrf)?;
            if let Some(position) = ifaces.iter().position(|(iface, _)| *iface == entry.iface) {
                reject!(
                    "the VRF table lists {:?} in VRF {:?} and again in VRF {:?}",
                    entry.iface,
                    ifaces[position].1,
                    entry.vrf
                );
            }
            ifaces.push((entry.iface.clone(), entry.vrf.clone()));
        }

        let mut rds: Vec<(Rd, String)> = Vec::with_capacity(parsed.rds.len());
        for (index, entry) in parsed.rds.iter().enumerate() {
            check_name(&entry.vrf)?;
            let rd = entry
                .rd()
                .map_err(|err| VrfTableError::new(format!("rds entry {index}: {err}")))?;
            if rds.iter().any(|(seen, _)| *seen == rd) {
                reject!("the VRF table maps route distinguisher {rd} twice");
            }
            rds.push((rd, entry.vrf.clone()));
        }

        for (rd, vrf) in &rds {
            if !ifaces.iter().any(|(_, seen)| seen == vrf) {
                reject!(
                    "the VRF table maps route distinguisher {rd} to VRF {vrf:?}, which no interface belongs to"
                );
            }
        }

        Ok(Self { ifaces, rds })
    }

    /// Whether the table describes no interface at all.
    pub fn is_empty(&self) -> bool {
        self.ifaces.is_empty()
    }

    /// The VRF the table assigns `iface` to (None: the table does not list it).
    pub fn iface_vrf(&self, iface: &str) -> Option<&str> {
        self.ifaces
            .iter()
            .find(|(name, _)| name == iface)
            .map(|(_, vrf)| vrf.as_str())
    }

    /// The VRF that enforces the VPN rules carrying `rd` (None: unmapped).
    pub fn vrf_for_rd(&self, rd: Rd) -> Option<&str> {
        self.rds
            .iter()
            .find(|(seen, _)| *seen == rd)
            .map(|(_, vrf)| vrf.as_str())
    }

    /// Every VRF the `ifaces` section names, in byte order and without
    /// repetitions.
    pub fn vrfs(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.ifaces.iter().map(|(_, vrf)| vrf.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        names
    }
}

fn check_name(name: &str) -> Result<()> {
    if !is_valid_vrf_name(name) {
        reject!("VRF name {name:?} is not valid: a VRF name must match {NAME_RULE}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> Result<VrfTable> {
        VrfTable::parse(raw)
    }

    fn error(raw: &str) -> String {
        parse(raw).expect_err("the table is rejected").to_string()
    }

    #[test]
    fn both_sections_parse_and_resolve() {
        let table = parse(
            r#"{
                "ifaces": [
                    {"iface": "fs-a", "vrf": "default"},
                    {"iface": "fs-e", "vrf": "blue"},
                    {"iface": "fs-g", "vrf": "blue"}
                ],
                "rds": [
                    {"rd-as2": {"asn": 65000, "assigned": 1}, "vrf": "blue"},
                    {"rd-ipv4": {"addr": "192.0.2.1", "assigned": 7}, "vrf": "default"},
                    {"rd-as4": {"asn": 4200000000, "assigned": 9}, "vrf": "blue"}
                ]
            }"#,
        )
        .expect("the table parses");

        assert_eq!(table.iface_vrf("fs-a"), Some("default"));
        assert_eq!(table.iface_vrf("fs-e"), Some("blue"));
        assert_eq!(table.iface_vrf("fs-x"), None);
        assert_eq!(
            table.vrf_for_rd(Rd::As2 {
                asn: 65000,
                assigned: 1
            }),
            Some("blue")
        );
        assert_eq!(
            table.vrf_for_rd(Rd::Ipv4 {
                addr: [192, 0, 2, 1],
                assigned: 7
            }),
            Some("default")
        );
        assert_eq!(
            table.vrf_for_rd(Rd::As4 {
                asn: 4_200_000_000,
                assigned: 9
            }),
            Some("blue")
        );
        assert_eq!(
            table.vrf_for_rd(Rd::As2 {
                asn: 65000,
                assigned: 2
            }),
            None
        );
        // byte order, one entry per VRF however many interfaces it owns
        assert_eq!(table.vrfs(), vec!["blue", "default"]);
    }

    #[test]
    fn an_empty_table_parses_and_resolves_nothing() {
        let table = parse("{}").expect("an empty table parses");
        assert!(table.is_empty());
        assert!(table.vrfs().is_empty());
        assert_eq!(table.iface_vrf("fs-a"), None);
        assert_eq!(
            table.vrf_for_rd(Rd::As4 {
                asn: 1,
                assigned: 2
            }),
            None
        );
    }

    #[test]
    fn an_iface_listed_twice_is_rejected() {
        let message = error(
            r#"{"ifaces": [
                {"iface": "fs-a", "vrf": "red"},
                {"iface": "fs-a", "vrf": "blue"}
            ]}"#,
        );
        assert_eq!(
            message,
            r#"the VRF table lists "fs-a" in VRF "red" and again in VRF "blue""#
        );
    }

    #[test]
    fn a_route_distinguisher_mapped_twice_is_rejected() {
        let message = error(
            r#"{"ifaces": [{"iface": "fs-a", "vrf": "blue"}],
                "rds": [
                    {"rd-as2": {"asn": 65000, "assigned": 1}, "vrf": "blue"},
                    {"rd-as2": {"asn": 65000, "assigned": 1}, "vrf": "blue"}
                ]}"#,
        );
        assert_eq!(
            message,
            "the VRF table maps route distinguisher 65000:1 twice"
        );
    }

    #[test]
    fn a_route_distinguisher_with_no_interface_is_rejected() {
        let message = error(
            r#"{"ifaces": [{"iface": "fs-a", "vrf": "default"}],
                "rds": [{"rd-as2": {"asn": 65000, "assigned": 1}, "vrf": "red"}]}"#,
        );
        assert_eq!(
            message,
            r#"the VRF table maps route distinguisher 65000:1 to VRF "red", which no interface belongs to"#
        );
    }

    #[test]
    fn a_vrf_name_outside_the_charset_is_rejected() {
        for name in ["RULES0", "1blue", "blue/two", &"a".repeat(33)] {
            let raw = format!(r#"{{"ifaces": [{{"iface": "fs-a", "vrf": "{name}"}}]}}"#);
            assert_eq!(
                error(&raw),
                format!(
                    "VRF name {name:?} is not valid: a VRF name must match ^[a-z][a-z0-9_.-]{{0,31}}$"
                ),
                "{name}"
            );
        }
        // the longest valid name still parses
        let name = format!("a{}", "b".repeat(31));
        let raw = format!(r#"{{"ifaces": [{{"iface": "fs-a", "vrf": "{name}"}}]}}"#);
        assert!(parse(&raw).is_ok(), "{name}");
    }

    #[test]
    fn a_route_distinguisher_spelled_twice_or_not_at_all_is_rejected() {
        for rds in [
            r#"{"rd-as2": {"asn": 65000, "assigned": 1}, "rd-as4": {"asn": 1, "assigned": 1}, "vrf": "blue"}"#,
            r#"{"vrf": "blue"}"#,
        ] {
            let raw =
                format!(r#"{{"ifaces": [{{"iface": "fs-a", "vrf": "blue"}}], "rds": [{rds}]}}"#);
            assert!(
                error(&raw).contains("exactly one of rd-as2, rd-ipv4 or rd-as4 must be present"),
                "{rds}"
            );
        }
    }

    #[test]
    fn an_unknown_field_is_rejected() {
        let raw = r#"{"ifaces": [{"iface": "fs-a", "vrf": "blue", "bogus": 1}]}"#;
        assert!(error(raw).contains("not valid JSON"), "{raw}");
        let raw = r#"{"ifacez": []}"#;
        assert!(error(raw).contains("not valid JSON"), "{raw}");
    }

    #[test]
    fn a_missing_table_file_is_rejected_with_its_path() {
        let err = VrfTable::load(Path::new("/no/such/vrf-table.json")).unwrap_err();
        assert!(err.to_string().contains("/no/such/vrf-table.json"), "{err}");
    }
}
