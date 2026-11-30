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
//!
//! Map layouts change between releases, and a pin set another layout wrote
//! cannot even be reopened. The startup pre-flight therefore reads a small
//! pinned stamp ([`write_stamp`]) before any pin is reopened and parks every
//! set it cannot vouch for ([`pre_flight`], [`park`]): the upgrade moves the
//! old pins aside under a versioned name and starts fresh instead of failing
//! the unit with zero enforcement until a human removes the pins by hand.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::io::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use flowspec_common::fib::{
    FsRuleEntry, MAP_ACTIVE, MAP_BUCKETSA, MAP_BUCKETSB, MAP_CONTAIN_CFG, MAP_CONTAIN_STATS,
    MAP_LPM4A, MAP_LPM4B, MAP_LPM6A, MAP_LPM6B, MAP_REDIR, MAP_RULES0, MAP_RULES1, MAP_STATS,
    MAP_TOKENS,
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
///
/// RULE_RDS is the userspace-only slot table that carries each published rule's
/// route distinguisher coverage (`backend::MAP_RULE_RDS`). It is pinned for the
/// same reason the rules are: without it a restarted agent adopts a VPN rule it
/// can no longer frame, name by RD, or sweep. It joined the plan after the
/// layout stamp existed and is additive — a pin set that predates it is reused,
/// the map is created empty beside the rules, and the adoption reports the rules
/// without coverage instead of refusing to start.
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
    crate::backend::MAP_RULE_RDS,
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
    _dir: fs::File,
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
    Ok(PinRootLock { _dir: dir })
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

// The pinned layout stamp: a small array map the agent pins beside the
// FS-FIB maps, recording the map layout this build writes. bpffs holds only
// pinned kernel objects (fs/bpf/inode.c gives it no way to create a plain
// file), so the stamp is a real pinned map, created and pinned with the raw
// `bpf(2)` calls below — aya only opens maps the ELF declares, and adding a
// stamp map to the ELF would spend verifier budget on bookkeeping.
//
// At startup the pre-flight ([`pre_flight`]) reads the stamp before any pin
// is reopened: a pin set stamped with another layout — or with no stamp at
// all, the shape every build older than the stamp wrote — is parked beside
// the pin directory under a versioned name ([`park`]) and startup continues
// as a fresh boot. The parked set is gone by design: a layout change means
// the old maps cannot be opened, so refusing the start (the 0.7.0 behavior)
// only left the unit failed with zero enforcement, waiting for a human to
// remove the pins by hand.

/// The pinned stamp map's file name beside the FS-FIB maps. Dot-free on
/// purpose: bpffs's lookup refuses every name containing a dot.
pub(crate) const STAMP_MAP: &str = "LAYOUT";

/// The version of the pinned map layout this build writes. Bump it whenever
/// any pinned map's key shape, value shape, entry count or flags changes: a
/// pin set stamped with another version is parked at startup, and the entry
/// size rides along for the operator reading the parked set.
pub(crate) const LAYOUT_VERSION: u32 = 1;

/// The raw `bpf(2)` commands and map type the stamp uses, as the uapi
/// numbers the libc crate does not carry.
const BPF_MAP_CREATE: u32 = 0;
const BPF_MAP_LOOKUP_ELEM: u32 = 1;
const BPF_MAP_UPDATE_ELEM: u32 = 2;
const BPF_OBJ_PIN: u32 = 6;
const BPF_OBJ_GET: u32 = 7;
const BPF_MAP_TYPE_ARRAY: u32 = 2;

/// The stamp map's value: the versioned layout identity, in the exact byte
/// layout the map holds.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stamp {
    pub(crate) layout_version: u32,
    pub(crate) fs_entry_size: u32,
}

/// The layout identity this build writes and expects to find on the pins.
pub(crate) fn built_stamp() -> Stamp {
    Stamp {
        layout_version: LAYOUT_VERSION,
        fs_entry_size: core::mem::size_of::<FsRuleEntry>() as u32,
    }
}

/// One raw `bpf(2)` call with a command-specific attribute struct. The
/// kernel zero-fills the tail of its union when the caller passes a shorter
/// attribute, which is how every consumer of a growing uapi relies on it.
fn sys_bpf<T>(cmd: u32, attr: &mut T) -> std::io::Result<i64> {
    // SAFETY: `attr` is a fully initialized attribute struct laid out per the
    // kernel's `union bpf_attr` variant for `cmd`; the call neither retains
    // the pointer nor writes through it beyond `size_of::<T>()`.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr as *mut T as *const libc::c_void,
            core::mem::size_of::<T>(),
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

/// The raw `bpf(2)` attribute for BPF_MAP_CREATE, per the kernel's uapi:
/// the fields this build sets followed by the 16-byte `map_name`, with the
/// untouched tail (btf fds, map_extra) left zeroed.
#[repr(C)]
struct BpfMapCreateAttr {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
}

/// The raw `bpf(2)` attribute shared by BPF_MAP_LOOKUP_ELEM and
/// BPF_MAP_UPDATE_ELEM: the `__aligned_u64` key and value pointers need the
/// 4-byte pad after the fd to keep their 8-byte alignment.
#[repr(C)]
struct BpfMapElemAttr {
    map_fd: u32,
    pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

/// The raw `bpf(2)` attribute shared by BPF_OBJ_PIN and BPF_OBJ_GET.
#[repr(C)]
struct BpfObjPathAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
}

/// Read the layout stamp pinned under `dir`: `Ok(None)` when nothing is
/// pinned at the stamp path, the stamp otherwise. A stamp that exists but
/// cannot be opened or read is an error: the pre-flight parks such a set
/// rather than trusting it.
pub(crate) fn read_stamp(dir: &Path) -> Result<Option<Stamp>> {
    let path = dir.join(STAMP_MAP);
    let raw = CString::new(path.as_os_str().as_bytes())
        .context("the layout stamp path contains a NUL byte")?;
    let mut get = BpfObjPathAttr {
        pathname: raw.as_ptr() as u64,
        bpf_fd: 0,
        file_flags: 0,
    };
    // SAFETY: `get.pathname` points at the NUL-terminated stamp path for the
    // duration of the call and the kernel only reads it.
    let fd = match sys_bpf(BPF_OBJ_GET, &mut get) {
        Ok(fd) => fd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| format!("opening the layout stamp {}", path.display()))
        }
    };
    let mut key: u32 = 0;
    let mut value = Stamp {
        layout_version: 0,
        fs_entry_size: 0,
    };
    let mut lookup = BpfMapElemAttr {
        map_fd: fd as u32,
        pad: 0,
        key: &mut key as *mut u32 as u64,
        value: &mut value as *mut Stamp as u64,
        flags: 0,
    };
    let read = sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut lookup);
    // SAFETY: `fd` is an owned map fd from BPF_OBJ_GET; it is closed once.
    unsafe { libc::close(fd as libc::c_int) };
    read.with_context(|| format!("reading the layout stamp {}", path.display()))?;
    Ok(Some(value))
}

/// Stamp `dir` with this build's layout identity: create the one-entry stamp
/// map, write [`built_stamp`] into it and pin it at the stamp path. Any
/// earlier stamp is removed first, so a restart re-stamps in place; a crash
/// between that removal and the re-pin leaves a stamp-less pin set, which
/// the next startup parks instead of reusing — the safe side to fail on.
pub(crate) fn write_stamp(dir: &Path) -> Result<()> {
    let path = dir.join(STAMP_MAP);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("removing the old layout stamp {}", path.display()))
        }
    }
    let mut map_name = [0u8; 16];
    map_name[..15].copy_from_slice(b"flowspec_layout");
    let mut create = BpfMapCreateAttr {
        map_type: BPF_MAP_TYPE_ARRAY,
        key_size: core::mem::size_of::<u32>() as u32,
        value_size: core::mem::size_of::<Stamp>() as u32,
        max_entries: 1,
        map_flags: 0,
        inner_map_fd: 0,
        numa_node: 0,
        map_name,
    };
    // SAFETY: `create` is a fully initialized BPF_MAP_CREATE attribute.
    let fd = sys_bpf(BPF_MAP_CREATE, &mut create)
        .with_context(|| format!("creating the layout stamp map for {}", dir.display()))?;
    let stamped = stamp_value_and_pin(&path, fd as u32);
    // SAFETY: `fd` is an owned map fd from BPF_MAP_CREATE; it is closed once.
    unsafe { libc::close(fd as libc::c_int) };
    stamped.with_context(|| format!("stamping the pin layout under {}", dir.display()))
}

/// Fill the freshly created stamp map with [`built_stamp`] and pin it.
fn stamp_value_and_pin(path: &Path, fd: u32) -> Result<()> {
    let mut key: u32 = 0;
    let mut value = built_stamp();
    let mut update = BpfMapElemAttr {
        map_fd: fd,
        pad: 0,
        key: &mut key as *mut u32 as u64,
        value: &mut value as *mut Stamp as u64,
        flags: 0,
    };
    // SAFETY: `update`'s key and value point at initialized locals for the
    // duration of the call.
    sys_bpf(BPF_MAP_UPDATE_ELEM, &mut update).context("writing the layout stamp value")?;
    let raw = CString::new(path.as_os_str().as_bytes())
        .context("the layout stamp path contains a NUL byte")?;
    let mut pin = BpfObjPathAttr {
        pathname: raw.as_ptr() as u64,
        bpf_fd: fd,
        file_flags: 0,
    };
    // SAFETY: `pin.pathname` points at the NUL-terminated stamp path for the
    // duration of the call and `bpf_fd` is the owned map fd.
    sys_bpf(BPF_OBJ_PIN, &mut pin)
        .with_context(|| format!("pinning the layout stamp at {}", path.display()))?;
    Ok(())
}

/// Why the startup pre-flight parks a pin set stamped `found`, or `None`
/// when the stamp matches this build's layout. A missing stamp is what every
/// build older than the stamp wrote, so it parks as an unknown predecessor.
pub(crate) fn stamp_mismatch(found: Option<Stamp>) -> Option<String> {
    let built = built_stamp();
    match found {
        None => Some(
            "no layout stamp is pinned beside the maps: the pin set was written by a build older than the stamp, an unknown predecessor"
                .to_owned(),
        ),
        Some(found) if found.layout_version != built.layout_version => Some(format!(
            "the pin set was stamped with layout version {} but this build writes version {}",
            found.layout_version, built.layout_version
        )),
        Some(found) if found.fs_entry_size != built.fs_entry_size => Some(format!(
            "the pin set was stamped with an FS-FIB entry of {} bytes but this build writes {} bytes",
            found.fs_entry_size, built.fs_entry_size
        )),
        Some(_) => None,
    }
}

/// The startup pre-flight over `dir`, before the loader reopens any pin:
/// returns the pins a matching stamp lets this build reuse, or an empty set
/// after parking an incompatible pin set under a versioned name beside
/// itself. The caller recreates the pin directory afterwards: a parked set
/// moved it away, and a fresh boot pins into an empty one.
pub(crate) fn pre_flight(dir: &Path) -> Result<Vec<&'static str>> {
    let reused = detect_pinned_maps(dir);
    ensure_pin_dir(dir)?;
    if reused.is_empty() {
        return Ok(reused);
    }
    pre_flight_over_stamp(dir, reused, read_stamp(dir))
}

/// The pre-flight's decision once the stamp read is in, split from the
/// `bpf(2)` read so the unit fixture can drive the real path.
fn pre_flight_over_stamp(
    dir: &Path,
    reused: Vec<&'static str>,
    read: Result<Option<Stamp>>,
) -> Result<Vec<&'static str>> {
    let found = match read {
        Ok(found) => found,
        Err(err) => {
            return park_fresh(
                dir,
                &format!("the layout stamp beside the pins cannot be read: {err:#}"),
            );
        }
    };
    match stamp_mismatch(found) {
        None => Ok(reused),
        Some(reason) => park_fresh(dir, &reason),
    }
}

/// Park `dir`'s pins and hand back the empty reuse set of the fresh boot
/// that follows; the caller recreates the pin directory.
fn park_fresh(dir: &Path, reason: &str) -> Result<Vec<&'static str>> {
    park(dir, reason)?;
    Ok(Vec::new())
}

/// Move an incompatible pin set aside under a versioned name beside itself,
/// and say so loudly: the parked set's enforcement is gone by design, and
/// the fresh boot that follows starts with an empty rule set the BGP adapter
/// republishes at its next poll. The parked directory is the operator's
/// forensic copy; nothing deletes it automatically.
pub(crate) fn park(dir: &Path, reason: &str) -> Result<PathBuf> {
    let name = dir
        .file_name()
        .ok_or_else(|| {
            anyhow!(
                "the pin directory {} has no file name to park",
                dir.display()
            )
        })?
        .to_string_lossy()
        .into_owned();
    let parent = dir.parent().ok_or_else(|| {
        anyhow!(
            "the pin directory {} has no parent to park beside",
            dir.display()
        )
    })?;
    let (secs, nanos) = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0));
    // Hyphens, never dots: bpffs's lookup refuses every dotted name.
    let aside = parent.join(format!("{name}-pre-{LAYOUT_VERSION}-{secs}"));
    let moved = match fs::rename(dir, &aside) {
        Ok(()) => aside,
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            let aside = parent.join(format!("{name}-pre-{LAYOUT_VERSION}-{secs}-{nanos}"));
            fs::rename(dir, &aside).with_context(|| {
                format!(
                    "moving the incompatible pin directory {} aside to {}",
                    dir.display(),
                    aside.display()
                )
            })?;
            aside
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "moving the incompatible pin directory {} aside",
                    dir.display()
                )
            })
        }
    };
    tracing::warn!(
        parked = %moved.display(),
        reason,
        "parked a pin set written by an incompatible build: the parked enforcement set is gone by design, this start is a fresh boot with an empty rule set and the BGP adapter republishes at its next poll"
    );
    Ok(moved)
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
        // The RD table left out of the plan is created empty on restart while
        // the rules it describes stay pinned: a rehydrated VPN rule would lose
        // its framing, its safi marker and the RD a del names.
        assert!(
            named.contains(crate::backend::MAP_RULE_RDS),
            "the RD coverage table must be pinned with the rules it describes"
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
        // The refusal must reflect what the kernel exposes for the holder:
        // the same /proc/locks lookup the code does, keyed by the contested
        // directory's device and inode, is the authority. Where an entry
        // matches (a transparent filesystem) the refusal must carry that pid;
        // where none does (an overlayfs-backed tempdir in a container, a
        // kernel that formats the file differently) it must carry the
        // documented no-name answer instead of a guessed pid.
        let dir = fs::File::open(&scratch.0).expect("the pin root opens");
        let (dev, ino) = dir
            .metadata()
            .map(|meta| (meta.dev(), meta.ino()))
            .expect("the pin root metadata reads");
        let dev_text = format!("{:02x}:{:02x}", (dev >> 8) & 0xfff, dev & 0xff);
        let locks = fs::read_to_string("/proc/locks").expect("/proc/locks reads");
        match flock_holder_pids(&locks, &dev_text, ino).first().copied() {
            Some(holder) => assert!(
                text.contains(&holder.to_string()),
                "the refusal must name the holder pid the kernel exposes: {text}"
            ),
            None => assert!(
                text.contains("the kernel does not name the flock holder in /proc/locks"),
                "the refusal must say the holder is not named when /proc/locks has no matching entry: {text}"
            ),
        }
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

    #[test]
    fn a_060_shaped_pin_set_parks_and_startup_continues_fresh() {
        // F080-31: 0.6.0 pinned exactly these six maps (their RULES entries
        // were 168 bytes) and wrote no layout stamp, so this is what the
        // startup pre-flight sees on a 0.6.0 in-place upgrade. The pin set
        // must be parked aside under a versioned name and startup must
        // continue fresh, not hand the pins to the loader to be refused as
        // IncompatiblePinnedMap. The stamp read the real pre-flight makes is
        // substituted: a stamp-less set is exactly what it returns.
        let scratch = Scratch::new("v060-upgrade-park");
        for map in [
            MAP_RULES0, MAP_RULES1, MAP_ACTIVE, MAP_STATS, MAP_TOKENS, MAP_REDIR,
        ] {
            scratch.touch(map);
        }
        fs::write(scratch.0.join(MAP_RULES0), [0u8; 168]).expect("writing the old-shaped pin");

        let reused = pre_flight_over_stamp(&scratch.0, detect_pinned_maps(&scratch.0), Ok(None))
            .expect("the pre-flight parks an unknown predecessor instead of failing");

        assert!(reused.is_empty(), "a parked set is not reused: {reused:?}");
        let parked = scratch
            .0
            .parent()
            .unwrap()
            .read_dir()
            .expect("reading the parked siblings")
            .find_map(|entry| {
                let entry = entry.expect("reading a sibling");
                let name = entry.file_name().to_string_lossy().into_owned();
                (name.starts_with("flowspec-agent-pins-v060-upgrade-park-pre-")
                    && name.contains(&format!("-pre-{LAYOUT_VERSION}-")))
                .then_some(entry.path())
            })
            .expect("the park moved the pin set to a versioned sibling");
        let parked_file = parked.join(MAP_RULES0);
        assert!(parked_file.is_file(), "the parked set keeps the old pins");
        assert_eq!(
            fs::read(&parked_file)
                .expect("reading the parked pin")
                .len(),
            168,
            "the parked set keeps the 0.6.0 entry shape"
        );
        assert!(
            detect_pinned_maps(&scratch.0).is_empty(),
            "after the park startup continues as a fresh boot"
        );
        fs::remove_dir_all(&parked).expect("removing the parked copy");
    }

    #[test]
    fn a_stamp_from_an_older_layout_parks_too() {
        // A stamp that does not match this build's layout parks, whichever
        // field disagrees: the fixture stamps a version this build does not
        // write, with the 0.6.0 entry size it never produced.
        let scratch = Scratch::new("older-layout-park");
        for map in PINNED_MAPS {
            scratch.touch(map);
        }
        let older = Stamp {
            layout_version: LAYOUT_VERSION - 1,
            fs_entry_size: 168,
        };
        let reused =
            pre_flight_over_stamp(&scratch.0, detect_pinned_maps(&scratch.0), Ok(Some(older)))
                .expect("the pre-flight parks an older layout instead of failing");
        assert!(reused.is_empty(), "a parked set is not reused: {reused:?}");
        assert!(
            detect_pinned_maps(&scratch.0).is_empty(),
            "after the park startup continues as a fresh boot"
        );
        let parked = scratch
            .0
            .parent()
            .unwrap()
            .read_dir()
            .expect("reading the parked siblings")
            .find_map(|entry| {
                let entry = entry.expect("reading a sibling");
                let name = entry.file_name().to_string_lossy().into_owned();
                name.starts_with("flowspec-agent-pins-older-layout-park-pre-")
                    .then(|| entry.path())
            })
            .expect("the park moved the pin set to a versioned sibling");
        fs::remove_dir_all(parked).expect("removing the parked copy");
    }

    #[test]
    fn a_matching_stamp_reuses_the_pin_set_and_parks_nothing() {
        let scratch = Scratch::new("matching-stamp");
        for map in PINNED_MAPS {
            scratch.touch(map);
        }
        let reused = pre_flight_over_stamp(
            &scratch.0,
            detect_pinned_maps(&scratch.0),
            Ok(Some(built_stamp())),
        )
        .expect("a matching stamp reuses the pin set");
        let detected: std::collections::HashSet<_> = reused.into_iter().collect();
        let expected: std::collections::HashSet<_> = PINNED_MAPS.iter().copied().collect();
        assert_eq!(detected, expected, "every pin survives a matching stamp");
        let prefix = format!("{}-pre-", scratch.0.file_name().unwrap().to_string_lossy());
        let parked = scratch
            .0
            .parent()
            .unwrap()
            .read_dir()
            .expect("reading the siblings")
            .any(|entry| {
                entry
                    .expect("reading a sibling")
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&prefix)
            });
        assert!(!parked, "a matching stamp moves nothing");
    }
}
