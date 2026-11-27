//! The operator's route-target redirect table.
//!
//! A redirect action names a route target (RFC 8955 §7.4) but carries no
//! local egress interface: the data plane's REDIR map is keyed by the
//! target's local-administrator value and holds one ifindex per key. The
//! table lets the operator declare, per route target, the egress interface
//! its traffic is redirected to, so distinct targets can resolve distinct
//! VRFs instead of sharing one `--redirect-ifindex`.
//!
//! File format (JSON array; exactly one target spelling per entry):
//!
//! ```json
//! [
//!   {"target-as2": {"asn": 65000, "local": 42}, "ifindex": 5},
//!   {"target-ipv4": {"addr": "192.0.2.1", "local": 7}, "ifindex": 6},
//!   {"target-as4": {"asn": 4200000000, "local": 9}, "ifindex": 7}
//! ]
//! ```
//!
//! The REDIR map key of an entry is the target's local-administrator value,
//! the same derivation the BGP adapter applies when it turns a learned
//! target into a rule's `redirect_id`. Two entries that derive the same key
//! would be indistinguishable on the data plane, so such a table is
//! malformed and is rejected as a whole.

use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

/// One operator entry: a route target plus the egress interface its
/// redirects resolve to. Exactly one target spelling must be present.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TableEntry {
    #[serde(rename = "target-as2")]
    target_as2: Option<TargetAs2>,
    #[serde(rename = "target-ipv4")]
    target_ipv4: Option<TargetIpv4>,
    #[serde(rename = "target-as4")]
    target_as4: Option<TargetAs4>,
    ifindex: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetAs2 {
    asn: u16,
    local: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetIpv4 {
    addr: Ipv4Addr,
    local: u16,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetAs4 {
    asn: u32,
    local: u16,
}

impl TableEntry {
    /// The entry's target as the operator wrote it, for error messages: the
    /// full route target is what makes a collision report actionable.
    fn describe(&self) -> String {
        if let Some(target) = &self.target_as2 {
            format!("target-as2 {}:{}", target.asn, target.local)
        } else if let Some(target) = &self.target_ipv4 {
            format!("target-ipv4 {}:{}", target.addr, target.local)
        } else {
            let target = self
                .target_as4
                .as_ref()
                .expect("exactly one target is present");
            format!("target-as4 {}:{}", target.asn, target.local)
        }
    }

    /// The REDIR map key this entry owns: the route target's
    /// local-administrator value, as `redirect_id` is derived elsewhere.
    fn redir_id(&self) -> Result<u32> {
        let targets = [
            self.target_as2.is_some(),
            self.target_ipv4.is_some(),
            self.target_as4.is_some(),
        ];
        let present = targets.iter().filter(|present| **present).count();
        if present != 1 {
            bail!("exactly one of target-as2, target-ipv4 or target-as4 must be present");
        }
        Ok(
            match (&self.target_as2, &self.target_ipv4, &self.target_as4) {
                (Some(target), None, None) => target.local,
                (None, Some(target), None) => u32::from(target.local),
                (None, None, Some(target)) => u32::from(target.local),
                _ => unreachable!("exactly one target is present"),
            },
        )
    }
}

/// The parsed operator table: (REDIR id, egress ifindex) pairs.
#[derive(Clone, Debug, Default)]
pub(crate) struct RedirectTable {
    entries: Vec<(u32, u32)>,
}

impl RedirectTable {
    pub(crate) fn empty() -> Self {
        Self::default()
    }

    /// Parse and validate the table file. Any defect rejects the whole file:
    /// a table that programs only part of its targets would silently send
    /// the rest of the traffic to whatever entry the REDIR map still holds.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading the redirect table {}", path.display()))?;
        Self::parse(&raw).with_context(|| format!("parsing the redirect table {}", path.display()))
    }

    /// Parse a table from its JSON text (also the test seam for the loader
    /// rules).
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        let parsed: Vec<TableEntry> = serde_json::from_str(raw)?;
        let mut entries = Vec::with_capacity(parsed.len());
        for (index, entry) in parsed.iter().enumerate() {
            let redir_id = entry
                .redir_id()
                .with_context(|| format!("redirect table entry {index}"))?;
            if let Some(position) = entries.iter().position(|(seen, _)| *seen == redir_id) {
                bail!(
                    "redirect table entry {index} ({}) owns redirect id {redir_id}, which entry {position} ({}) already maps to ifindex {}: the REDIR map keys on the target's local administrator, so these two targets cannot be distinguished on the data plane",
                    entry.describe(),
                    parsed[position].describe(),
                    entries[position].1
                );
            }
            entries.push((redir_id, entry.ifindex));
        }
        Ok(Self { entries })
    }

    /// The egress ifindex a rule's redirect id resolves to (None: the target
    /// is not listed and the rule cannot be programmed from this table).
    pub(crate) fn resolve(&self, redir_id: u32) -> Option<u32> {
        self.entries
            .iter()
            .find(|(seen, _)| *seen == redir_id)
            .map(|(_, ifindex)| *ifindex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_table(body: &str, name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "flowspec-agent-redirect-table-{}-{name}.json",
            std::process::id()
        ));
        std::fs::write(&path, body).expect("the table file is written");
        path
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_table_parses_all_three_target_spellings_and_derives_their_keys() {
        let path = write_table(
            r#"[
                {"target-as2": {"asn": 65000, "local": 42}, "ifindex": 5},
                {"target-ipv4": {"addr": "192.0.2.1", "local": 7}, "ifindex": 6},
                {"target-as4": {"asn": 4200000000, "local": 9}, "ifindex": 7}
            ]"#,
            "valid",
        );
        let table = RedirectTable::load(&path).expect("the table parses");
        cleanup(&path);

        // The REDIR key is the target's local-administrator value.
        assert_eq!(table.resolve(42), Some(5));
        assert_eq!(table.resolve(7), Some(6));
        assert_eq!(table.resolve(9), Some(7));
        assert_eq!(table.resolve(43), None);
    }

    #[test]
    fn an_empty_table_parses_and_resolves_nothing() {
        let path = write_table("[]", "empty");
        let table = RedirectTable::load(&path).expect("an empty table parses");
        cleanup(&path);
        assert_eq!(table.resolve(1), None);
    }

    #[test]
    fn two_entries_that_derive_the_same_redirect_id_are_rejected() {
        let path = write_table(
            r#"[
                {"target-as2": {"asn": 65000, "local": 42}, "ifindex": 5},
                {"target-as4": {"asn": 4200000000, "local": 42}, "ifindex": 6}
            ]"#,
            "collide",
        );
        let err = RedirectTable::load(&path).unwrap_err();
        cleanup(&path);
        assert!(
            format!("{err:#}").contains("owns redirect id 42"),
            "{err:#}"
        );
    }

    #[test]
    fn an_entry_without_a_target_is_rejected() {
        let path = write_table(r#"[{"ifindex": 5}]"#, "no-target");
        let err = RedirectTable::load(&path).unwrap_err();
        cleanup(&path);
        assert!(
            format!("{err:#}").contains("exactly one of target-as2"),
            "{err:#}"
        );
    }

    #[test]
    fn an_entry_with_two_targets_is_rejected() {
        let path = write_table(
            r#"[{"target-as2": {"asn": 65000, "local": 42}, "target-ipv4": {"addr": "192.0.2.1", "local": 7}, "ifindex": 5}]"#,
            "two-targets",
        );
        let err = RedirectTable::load(&path).unwrap_err();
        cleanup(&path);
        assert!(
            format!("{err:#}").contains("exactly one of target-as2"),
            "{err:#}"
        );
    }

    #[test]
    fn an_entry_with_an_unknown_field_is_rejected() {
        let path = write_table(
            r#"[{"target-as2": {"asn": 65000, "local": 42}, "ifindex": 5, "bogus": 1}]"#,
            "unknown-field",
        );
        let err = RedirectTable::load(&path).unwrap_err();
        cleanup(&path);
        assert!(
            format!("{err:#}").contains("parsing the redirect table"),
            "{err:#}"
        );
    }

    #[test]
    fn a_missing_ifindex_is_rejected() {
        let path = write_table(
            r#"[{"target-as2": {"asn": 65000, "local": 42}}]"#,
            "no-ifindex",
        );
        let err = RedirectTable::load(&path).unwrap_err();
        cleanup(&path);
        assert!(
            format!("{err:#}").contains("parsing the redirect table"),
            "{err:#}"
        );
    }

    #[test]
    fn a_malformed_target_value_is_rejected() {
        // asn: 70000 does not fit the 2-octet AS of target-as2.
        let path = write_table(
            r#"[{"target-as2": {"asn": 70000, "local": 42}, "ifindex": 5}]"#,
            "bad-asn",
        );
        let err = RedirectTable::load(&path).unwrap_err();
        cleanup(&path);
        assert!(
            format!("{err:#}").contains("parsing the redirect table"),
            "{err:#}"
        );
    }

    #[test]
    fn a_missing_table_file_is_rejected_with_its_path() {
        let err = RedirectTable::load(Path::new("/no/such/redirect-table.json")).unwrap_err();
        assert!(
            format!("{err:#}").contains("/no/such/redirect-table.json"),
            "{err:#}"
        );
    }
}
