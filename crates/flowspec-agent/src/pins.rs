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
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::io::AsRawFd as _;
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

/// An exclusive flock on the pin root, held for the agent's whole lifetime.
///
/// The pin paths derive from the VRF names alone, so two agents with
/// different sockets opened the same maps and each reconciled the other's
/// live rule set from its own store (F080-35); the kernel catches only the
/// same-interface attach (-EBUSY), never the shared pins. The lock is what
/// makes one pin root one agent's property: it is taken before the first
/// map load, and the kernel releases it when the process exits, so a
/// crashed agent leaves no stale lock to clear.
///
/// The flock lives on the pin root directory itself, not on a `.lock` file
/// beside the maps: bpffs has no create/mknod inode operation for plain
/// files and its lookup refuses every name containing a dot
/// (fs/bpf/inode.c `bpf_dir_iops`, `bpf_lookup`), so a `.lock` file cannot
/// exist there. An flock on a directory fd is ordinary VFS locking.
#[derive(Debug)]
pub(crate) struct PinRootLock {
    /// The open pin-root directory fd the flock lives on. Closing it
    /// releases the lock, whether through this guard's drop or process exit.
    dir: fs::File,
}

/// Take the pin root for this agent, or refuse to start.
///
/// On contention the refusal names the holder as far as the kernel exposes
/// it: an flock is anonymous, and its owner is visible only through the pid
/// column of /proc/locks ([`describe_holder`]).
pub(crate) fn acquire_pin_root_lock(root: &Path) -> Result<PinRootLock> {
    fs::create_dir_all(root)
        .with_context(|| format!("creating the pin root {}", root.display()))?;
    let dir =
        fs::File::open(root).with_context(|| format!("opening the pin root {}", root.display()))?;
    // SAFETY: `dir` is a valid open file descriptor for the duration of the
    // call, which is all flock requires.
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            bail!(
                "another agent owns the pin root {}: {} — one agent owns one pin root; give the second agent its own --pin-dir",
                root.display(),
                describe_holder(&dir)
            );
        }
        return Err(err).with_context(|| format!("locking the pin root {}", root.display()));
    }
    Ok(PinRootLock { dir })
}

/// What the kernel will say about the holder of a contested pin root.
///
/// The /proc/locks entry is matched by the locked inode's `major:minor`
/// device and inode number, so a pid reported here is the genuine flock
/// holder and nothing else. When no such entry exists (a kernel that formats
/// the file differently, a holder in another pid namespace) the answer says
/// so instead of naming a guess.
fn describe_holder(dir: &fs::File) -> String {
    let (dev, ino) = match dir.metadata() {
        Ok(meta) => (meta.dev(), meta.ino()),
        Err(_) => return "the lock's own device and inode could not be read".to_owned(),
    };
    // The kernel prints the device of a /proc/locks entry as `%02x:%02x`
    // of major and minor (fs/locks.c); `dev` is a glibc-style dev_t whose
    // low bytes carry the same pair for the device numbers bpffs and tmpfs use.
    let dev_text = format!("{:02x}:{:02x}", (dev >> 8) & 0xfff, dev & 0xff);
    let locks = match fs::read_to_string("/proc/locks") {
        Ok(locks) => locks,
        Err(_) => {
            return "the holder is not visible: /proc/locks is unreadable here".to_owned();
        }
    };
    match flock_holder_pids(&locks, &dev_text, ino).first() {
        Some(pid) => match fs::read_to_string(format!("/proc/{pid}/comm")) {
            Ok(comm) => format!("held by pid {pid} ({})", comm.trim()),
            Err(_) => format!("held by pid {pid}"),
        },
        None => "the kernel does not name the flock holder in /proc/locks; find it with lslocks or that file's pid column".to_owned(),
    }
}

/// The pids of the FLOCK entries in a /proc/locks body that lock the given
/// `major:minor` device and inode. A line reads
/// `1: FLOCK ADVISORY WRITE <pid> <maj>:<min>:<ino> 0 EOF`; POSIX and lease
/// lines are skipped by their type tag, not by field position.
fn flock_holder_pids(locks: &str, dev: &str, ino: u64) -> Vec<u32> {
    locks
        .lines()
        .filter(|line| line.contains("FLOCK"))
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 6 {
                return None;
            }
            let mut parts = fields[5].split(':');
            let matches = match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some(major), Some(minor), Some(inode), None) => {
                    format!("{major}:{minor}") == dev && inode.parse::<u64>() == Ok(ino)
                }
                _ => false,
            };
            if matches {
                fields[4].parse::<u32>().ok()
            } else {
                None
            }
        })
        .collect()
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

    #[test]
    fn the_pin_root_lock_refuses_a_second_acquirer() {
        let scratch = Scratch::new("pin-root-lock");
        let _first =
            acquire_pin_root_lock(&scratch.0).expect("the first agent takes the pin root lock");
        let err = acquire_pin_root_lock(&scratch.0).expect_err("a second acquirer is refused");
        let text = format!("{err:#}");
        assert!(
            text.contains("owns the pin root"),
            "unexpected error: {text}"
        );
        assert!(
            text.contains(&scratch.0.display().to_string()),
            "the refusal must name the contested pin root: {text}"
        );
        // The first acquirer is this test process, and /proc/locks exposes
        // the flock owner's pid: the refusal must carry it, because it is
        // the only identity the kernel gives the operator.
        assert!(
            text.contains(&std::process::id().to_string()),
            "the refusal must name the holder pid the kernel exposes: {text}"
        );
    }

    #[test]
    fn the_pin_root_lock_releases_when_its_guard_drops() {
        let scratch = Scratch::new("pin-root-lock-release");
        {
            let _lock = acquire_pin_root_lock(&scratch.0).expect("the lock is taken");
        }
        acquire_pin_root_lock(&scratch.0).expect("the lock is free again once its guard dropped");
    }

    #[test]
    fn the_holder_parser_reads_the_flock_line_and_skips_the_rest() {
        // The /proc/locks line shape: `id: TYPE MODE OP pid maj:min:ino start end`.
        let locks = concat!(
            "1: FLOCK ADVISORY WRITE 4242 00:1a:1182367 0 EOF\n",
            // a POSIX lock on the same inode is not the flock holder
            "2: POSIX ADVISORY WRITE 555 00:1a:1182367 0 EOF\n",
            // a flock on a different inode belongs to someone else
            "3: FLOCK ADVISORY WRITE 777 00:1a:999 0 EOF\n",
        );
        assert_eq!(flock_holder_pids(locks, "00:1a", 1182367), vec![4242]);
        assert_eq!(flock_holder_pids(locks, "00:1a", 999), vec![777]);
        assert!(flock_holder_pids(locks, "00:1b", 1182367).is_empty());
        assert!(flock_holder_pids("not a locks line\n", "00:1a", 1).is_empty());
    }
}
