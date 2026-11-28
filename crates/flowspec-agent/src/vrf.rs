//! The per-VRF attach plan: what one agent process loads and attaches.
//!
//! Option I of the 0.6.0 design loads one eBPF object per VRF, so the plan is
//! one instance per VRF name and, per instance, the interfaces it polices.
//! This module also owns the ceiling on that number: it is an agent policy
//! limit (the data plane has no idea how many objects exist), enforced once,
//! before the first load, so a refusal never attaches anything.

use std::collections::{BTreeMap, HashSet};
use std::ffi::CString;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use flowspec_common::vrf::{VrfTable, DEFAULT_VRF};

/// The most VRF instances one agent process serves.
pub(crate) const MAX_VRFS: usize = 8;

/// The bpffs directory `vrf` pins its maps under: the flat base for `default`
/// (so a 0.5.0 deployment upgrades without losing the published rule set) and
/// a subdirectory of it for every other VRF.
pub(crate) fn pin_dir(base: &Path, vrf: &str) -> PathBuf {
    if vrf == DEFAULT_VRF {
        base.to_path_buf()
    } else {
        base.join(vrf)
    }
}

/// What to load and attach: one instance per VRF, each with the interfaces it
/// polices.
#[derive(Clone, Debug)]
pub(crate) struct AttachPlan {
    /// VRF name → its interfaces in command-line order. The `BTreeMap` keeps
    /// the load order, and every error that lists the names, in byte order.
    instances: BTreeMap<String, Vec<CString>>,
}

impl AttachPlan {
    /// The instances, in byte order, each with its interfaces.
    pub(crate) fn instances(&self) -> impl Iterator<Item = (&str, &[CString])> {
        self.instances
            .iter()
            .map(|(name, ifaces)| (name.as_str(), ifaces.as_slice()))
    }

    /// How many instances the plan has.
    pub(crate) fn len(&self) -> usize {
        self.instances.len()
    }

    /// The interfaces of `vrf` (empty when the plan has no such instance).
    pub(crate) fn ifaces_of(&self, vrf: &str) -> &[CString] {
        self.instances.get(vrf).map_or(&[], Vec::as_slice)
    }
}

/// Build the plan from the command line's interfaces and the operator's VRF
/// table (None: every interface belongs to `default`).
pub(crate) fn build_attach_plan(
    ifaces: &[String],
    table: Option<(&Path, &VrfTable)>,
) -> Result<AttachPlan> {
    let mut seen: HashSet<&str> = HashSet::with_capacity(ifaces.len());
    let mut instances: BTreeMap<String, Vec<CString>> = BTreeMap::new();
    for iface in ifaces {
        if !seen.insert(iface.as_str()) {
            bail!("--iface {iface:?} is given more than once");
        }
        let vrf = match table {
            Some((path, table)) => table
                .iface_vrf(iface)
                .ok_or_else(|| {
                    anyhow!(
                        "--iface {iface:?} is not in the VRF table {}: with --vrf-table every --iface must name its VRF there",
                        path.display()
                    )
                })?
                .to_owned(),
            None => DEFAULT_VRF.to_owned(),
        };
        let raw = CString::new(iface.as_str()).context("--iface contains a NUL byte")?;
        instances.entry(vrf).or_default().push(raw);
    }
    if instances.len() > MAX_VRFS {
        bail!(
            "{} VRF instances requested ({}), which exceeds the ceiling of {MAX_VRFS} VRFs per agent; merge VRFs in the VRF table or run a second agent with its own --socket and its own --pin-dir",
            instances.len(),
            instances
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok(AttachPlan { instances })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ifaces(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn table(raw: &str) -> VrfTable {
        VrfTable::parse(raw).expect("the table parses")
    }

    #[test]
    fn interfaces_group_into_one_instance_per_vrf() {
        let table = table(
            r#"{"ifaces": [
                {"iface": "fs-a", "vrf": "default"},
                {"iface": "fs-e", "vrf": "blue"},
                {"iface": "fs-g", "vrf": "blue"}
            ]}"#,
        );
        let path = Path::new("/etc/flowspec/vrf-table.json");
        let plan = build_attach_plan(&ifaces(&["fs-a", "fs-e", "fs-g"]), Some((path, &table)))
            .expect("the plan builds");

        assert_eq!(plan.len(), 2);
        let names: Vec<&str> = plan.instances().map(|(name, _)| name).collect();
        assert_eq!(names, vec!["blue", "default"], "byte order");
        assert_eq!(plan.ifaces_of("blue").len(), 2);
        assert_eq!(plan.ifaces_of("default").len(), 1);
        assert!(plan.ifaces_of("red").is_empty());
    }

    #[test]
    fn without_a_table_every_interface_belongs_to_default() {
        let plan = build_attach_plan(&ifaces(&["fs-a", "fs-b"]), None).expect("the plan builds");
        assert_eq!(plan.len(), 1);
        assert_eq!(plan.ifaces_of(DEFAULT_VRF).len(), 2);
    }

    #[test]
    fn a_repeated_interface_is_rejected() {
        let err = build_attach_plan(&ifaces(&["fs-a", "fs-a"]), None).unwrap_err();
        assert_eq!(err.to_string(), r#"--iface "fs-a" is given more than once"#);
    }

    #[test]
    fn with_a_table_every_interface_must_be_listed() {
        let table = table(r#"{"ifaces": [{"iface": "fs-a", "vrf": "default"}]}"#);
        let path = Path::new("/etc/flowspec/vrf-table.json");
        let err = build_attach_plan(&ifaces(&["fs-x"]), Some((path, &table))).unwrap_err();
        assert_eq!(
            err.to_string(),
            r#"--iface "fs-x" is not in the VRF table /etc/flowspec/vrf-table.json: with --vrf-table every --iface must name its VRF there"#
        );
    }

    #[test]
    fn a_ninth_instance_is_rejected_with_every_name_in_byte_order() {
        let names = [
            "fv0", "fv1", "fv2", "fv3", "fv4", "fv5", "fv6", "fv7", "fv8",
        ];
        let ifaces: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        let raw = format!(
            r#"{{"ifaces": [{}]}}"#,
            names
                .iter()
                .map(|name| format!(r#"{{"iface": "{name}", "vrf": "{name}"}}"#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let table = table(&raw);
        let path = Path::new("/tmp/s50-vrf.json");
        let err = build_attach_plan(&ifaces, Some((path, &table))).unwrap_err();
        assert_eq!(
            err.to_string(),
            "9 VRF instances requested (fv0, fv1, fv2, fv3, fv4, fv5, fv6, fv7, fv8), which exceeds the ceiling of 8 VRFs per agent; merge VRFs in the VRF table or run a second agent with its own --socket and its own --pin-dir"
        );

        // The ceiling counts instances, not interfaces: eight VRFs with as
        // many interfaces as they like stay inside it.
        let eight = &ifaces[..8];
        let plan = build_attach_plan(eight, Some((path, &table))).expect("eight instances fit");
        assert_eq!(plan.len(), MAX_VRFS);
    }

    #[test]
    fn the_default_vrf_keeps_the_flat_pin_directory() {
        let base = Path::new("/sys/fs/bpf/flowspec");
        assert_eq!(pin_dir(base, DEFAULT_VRF), base);
        assert_eq!(pin_dir(base, "blue"), base.join("blue"));
    }
}
