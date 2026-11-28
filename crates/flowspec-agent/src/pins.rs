//! Pinning of the FS-FIB maps under bpffs.
//!
//! Without pins every load creates fresh maps, so an agent restart empties
//! the rule table and the published rule set stops being enforced until the
//! next commit. Pinned under bpffs, the maps outlive the process: aya's
//! loader (`MapData::create_pinned_by_name`) reopens an existing pin and
//! validates it against the ELF's map definition (type, key/value size,
//! max entries, flags), or creates the map and pins it when the path does
//! not exist yet — fresh boot and restart share one code path.
//!
//! Reuse on its own does not keep enforcement. A map a later release added is
//! created empty beside a rule table full of published rules: the eight
//! containment maps joined this set in 0.6.0, so an in-place 0.5.0 upgrade
//! reopens the six rule-table pins, creates the walk's maps empty, and every
//! packet passes while `ACTIVE` still names a full buffer. A startup over
//! reused pins therefore reads the rule buffers back, rebuilds the containment
//! tables from them and rehydrates the store, all before an interface attaches
//! (`backend::reconcile_pinned`, `RuleStore::adopt_pinned`), and refuses to
//! start when the read-back is not a state this agent writes. A fresh boot has
//! nothing to reconcile: its maps start empty and the first commit publishes
//! both the rules and their tables.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use flowspec_common::fib::{
    MAP_ACTIVE, MAP_BUCKETSA, MAP_BUCKETSB, MAP_CONTAIN_CFG, MAP_CONTAIN_STATS, MAP_LPM4A,
    MAP_LPM4B, MAP_LPM6A, MAP_LPM6B, MAP_REDIR, MAP_RULES0, MAP_RULES1, MAP_STATS, MAP_TOKENS,
};

/// Default bpffs directory the FS-FIB maps are pinned under.
pub(crate) const DEFAULT_PIN_DIR: &str = "/sys/fs/bpf/flowspec";

/// The FS-FIB maps whose contents must survive an agent restart.
///
/// TIERS_XDP/TIERS_TC are rewired from freshly loaded programs at every
/// start, STATE/AYA_LOGS are per-process, and RUNS/PLANNED are the containment
/// walk's per-packet scratch, so none of them belongs here. The containment
/// tries, bucket tables, boundaries and counters do: a restart republishes a
/// generation whose previous content it never saw, and both the trie clean-up
/// and the counter continuity depend on the maps holding that content.
pub(crate) const PINNED_MAPS: &[&str] = &[
    MAP_RULES0,
    MAP_RULES1,
    MAP_ACTIVE,
    MAP_STATS,
    MAP_TOKENS,
    MAP_REDIR,
    MAP_LPM4A,
    MAP_LPM4B,
    MAP_LPM6A,
    MAP_LPM6B,
    MAP_BUCKETSA,
    MAP_BUCKETSB,
    MAP_CONTAIN_CFG,
    MAP_CONTAIN_STATS,
];

/// The (map, absolute pin path) pairs handed to `EbpfLoader::map_pin_path`.
pub(crate) fn pin_paths(dir: &Path) -> impl Iterator<Item = (&'static str, PathBuf)> + '_ {
    PINNED_MAPS.iter().map(move |map| (*map, dir.join(map)))
}

/// The pinned FS-FIB maps that already exist under `dir`.
///
/// A stat error is treated as absence: the agent runs as root, and a pin it
/// cannot stat is a pin it could not reuse anyway (the loader would fail
/// with its own error). An empty result is a fresh boot; anything else is a
/// restart (or a leftover from one).
pub(crate) fn detect_pinned_maps(dir: &Path) -> Vec<&'static str> {
    pin_paths(dir)
        .filter(|(_, path)| fs::metadata(path).is_ok())
        .map(|(map, _)| map)
        .collect()
}

/// Create `dir` if missing and prove it sits on bpffs.
///
/// The kernel refuses to pin outside bpffs; checking here turns that opaque
/// pin-time errno into a named error before the eBPF object is loaded.
pub(crate) fn ensure_pin_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("creating the map pin directory {}", dir.display()))?;
    let raw = CString::new(dir.as_os_str().as_bytes())
        .context("the map pin directory path contains a NUL byte")?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `raw` is a valid NUL-terminated path for the duration of the
    // call and `stat` is a fully initialized statfs buffer it may write.
    let rc = unsafe { libc::statfs(raw.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("statfs on the map pin directory {}", dir.display()));
    }
    if stat.f_type as libc::c_uint != libc::BPF_FS_MAGIC as libc::c_uint {
        bail!(
            "{} is not on a bpffs filesystem (f_type={:#x}); pinning needs /sys/fs/bpf mounted as bpf",
            dir.display(),
            stat.f_type
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unique scratch directory under the OS temp dir; removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("flowspec-agent-pins-{tag}"));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("creating the scratch dir");
            Self(dir)
        }

        fn touch(&self, name: &str) {
            fs::File::create(self.0.join(name)).expect("creating a pin placeholder");
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_pin_plan_covers_exactly_the_fib_and_containment_maps() {
        let dir = Path::new("/sys/fs/bpf/flowspec");
        let paths: Vec<_> = pin_paths(dir).collect();
        assert_eq!(paths.len(), PINNED_MAPS.len());
        for (map, path) in &paths {
            assert_eq!(path.as_path(), dir.join(map).as_path());
        }
        let named: std::collections::HashSet<_> = paths.iter().map(|(map, _)| *map).collect();
        assert!(
            named.contains(MAP_ACTIVE),
            "ACTIVE must be pinned so a restart preserves the published buffer index"
        );
        assert!(named.contains(MAP_RULES0) && named.contains(MAP_RULES1));
        assert!(
            named.contains(MAP_STATS) && named.contains(MAP_TOKENS) && named.contains(MAP_REDIR)
        );
        // A containment map left out of the plan is emptied on restart while
        // ACTIVE still names a generation whose trie is gone: the rule table
        // would look empty and every packet would pass.
        for map in [
            MAP_LPM4A,
            MAP_LPM4B,
            MAP_LPM6A,
            MAP_LPM6B,
            MAP_BUCKETSA,
            MAP_BUCKETSB,
            MAP_CONTAIN_CFG,
            MAP_CONTAIN_STATS,
        ] {
            assert!(named.contains(map), "{map} must be pinned");
        }
    }

    #[test]
    fn a_missing_pin_directory_is_a_fresh_boot() {
        let scratch = Scratch::new("fresh-boot");
        let pins = detect_pinned_maps(&scratch.0);
        assert!(pins.is_empty(), "no pins yet, got {pins:?}");
    }

    #[test]
    fn a_restart_detects_the_existing_maps_and_preserves_active() {
        let scratch = Scratch::new("restart-reuse");
        for map in PINNED_MAPS {
            scratch.touch(map);
        }
        let pins = detect_pinned_maps(&scratch.0);
        let detected: std::collections::HashSet<_> = pins.into_iter().collect();
        let expected: std::collections::HashSet<_> = PINNED_MAPS.iter().copied().collect();
        assert_eq!(
            detected, expected,
            "every existing pin is detected as reusable"
        );
        assert!(
            detected.contains(MAP_ACTIVE),
            "ACTIVE is in the reuse set, so its published buffer index survives the restart"
        );
    }

    #[test]
    fn a_partial_pin_set_is_reused_per_map() {
        let scratch = Scratch::new("partial-reuse");
        scratch.touch(MAP_ACTIVE);
        scratch.touch(MAP_RULES1);
        let mut pins = detect_pinned_maps(&scratch.0);
        pins.sort_unstable();
        assert_eq!(pins, vec![MAP_ACTIVE, MAP_RULES1]);
    }

    #[test]
    fn a_v0_5_0_pin_set_is_detected_as_reused_without_the_containment_maps() {
        // 0.5.0 pinned exactly these six. The eight containment maps joined the
        // set in 0.6.0, so an in-place upgrade finds a published rule table and
        // the walk's maps created empty: this is the pin shape the startup
        // reconcile exists for, and the reuse detection is what triggers it.
        let scratch = Scratch::new("v050-upgrade");
        let v050 = [
            MAP_RULES0, MAP_RULES1, MAP_ACTIVE, MAP_STATS, MAP_TOKENS, MAP_REDIR,
        ];
        for map in v050 {
            scratch.touch(map);
        }
        let pins = detect_pinned_maps(&scratch.0);
        assert_eq!(pins.len(), v050.len(), "got {pins:?}");
        assert!(
            pins.contains(&MAP_ACTIVE),
            "the published buffer index survives an upgrade"
        );
        for map in [
            MAP_LPM4A,
            MAP_LPM4B,
            MAP_LPM6A,
            MAP_LPM6B,
            MAP_BUCKETSA,
            MAP_BUCKETSB,
            MAP_CONTAIN_CFG,
        ] {
            assert!(
                !pins.contains(&map),
                "{map} is not a 0.5.0 pin: the upgrade creates it empty"
            );
        }
    }

    #[test]
    fn ensure_pin_dir_rejects_a_non_bpffs_directory() {
        // Any regular filesystem backs the OS temp dir, so this exercises
        // the statfs check on every test host; only a bpffs-mounted temp
        // dir could flip it, which no host does.
        let scratch = Scratch::new("non-bpffs");
        let err = ensure_pin_dir(&scratch.0).expect_err("tmpfs is not bpffs");
        assert!(
            format!("{err:#}").contains("is not on a bpffs filesystem"),
            "unexpected error: {err:#}"
        );
    }
}
