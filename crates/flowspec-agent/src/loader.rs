use std::ffi::{CStr, CString};
use std::path::Path;
use std::thread;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use aya::maps::ProgramArray;
use aya::programs::tc::{self, TcAttachType, TcError, TcHandle};
use aya::programs::{SchedClassifier, Xdp, XdpMode};
use aya::{Ebpf, EbpfLoader, VerifierLogLevel};
use flowspec_common::fib::{MAP_TIERS_TC, MAP_TIERS_XDP, TIER_COUNT};

use crate::args::XdpModeChoice;
use crate::pins;
use crate::vrf::AttachPlan;

pub(crate) static EBPF_ELF: &[u8] = aya::include_bytes_aligned!(env!("FLOWSPEC_EBPF_ELF"));

/// The digest of the bytes [`EBPF_ELF`] carries, in hex: the identity this
/// process reports at startup.
pub(crate) fn elf_md5() -> String {
    crate::md5::hex(EBPF_ELF)
}

pub(crate) const XDP_PROGRAM: &str = "flowspec_xdp";
pub(crate) const TC_PROGRAM: &str = "flowspec_tc";

const LOG_FLUSH_INTERVAL: Duration = Duration::from_millis(250);

/// One instance's loaded object plus what the pin probe saw before the load.
pub(crate) struct Loaded {
    pub(crate) bpf: Ebpf,
    /// The pins the loader reused. Empty means a fresh boot, where the loader
    /// created every map empty and there is nothing to reconcile.
    pub(crate) reused: Vec<&'static str>,
}

/// Load one VRF instance: its pinned maps, its tier wiring and its entry
/// programs, all verified before anything is attached.
pub(crate) fn load(pin_dir: &Path, vrf: &str) -> Result<Loaded> {
    // The pre-flight runs before any pin is reopened: a pin set whose layout
    // stamp is missing or differs from this build's is parked beside the pin
    // directory under a versioned name, and the load continues as a fresh
    // boot with an empty rule set. What the parked set enforced is gone by
    // design; the BGP adapter republishes the policy at its next poll.
    let reused = pins::pre_flight(pin_dir)?;
    // A parked pin set moved the directory away under its versioned name:
    // recreate it so the loader pins fresh maps into an empty one.
    pins::ensure_pin_dir(pin_dir)?;
    if reused.is_empty() {
        tracing::info!(
            vrf,
            dir = %pin_dir.display(),
            "fresh boot: creating the FS-FIB map pins"
        );
    } else {
        tracing::info!(
            vrf,
            dir = %pin_dir.display(),
            maps = ?reused,
            "restart: reusing the pinned FS-FIB maps; the published rule set they hold is reconciled before any interface attaches"
        );
    }
    // Log-free load: any in-verification logging (even LEVEL1) exhausts
    // aya's 16MB retry buffer long before the verifier finishes a
    // ~660k-insn scan and turns a would-be success into ENOSPC. A rejected
    // program then surfaces as a bare EINVAL; FLOWSPEC_VERIFIER_LOG=debug
    // flips this to VerifierLogLevel::DEBUG for a diagnostic round.
    let log_level = match std::env::var("FLOWSPEC_VERIFIER_LOG").as_deref() {
        Ok("debug") => VerifierLogLevel::DEBUG,
        _ => VerifierLogLevel::empty(),
    };
    let mut builder = EbpfLoader::new();
    let loader = builder.verifier_log_level(log_level);
    // Per-map pin paths: aya reopens an existing pin (validating it against
    // the ELF's definition) or creates and pins a fresh map. A pin left by
    // a build whose map layout differs would fail the load with aya's
    // IncompatiblePinnedMap; the layout stamp written beside the maps parks
    // such a set before the loader gets here, so this only fires for a pin
    // that the stamp vouched for but that does not open (a stray non-map
    // file at a pin path aborts with EEXIST just the same).
    for (map, path) in pins::pin_paths(pin_dir) {
        loader.map_pin_path(map, path);
    }
    let mut bpf = loader.load(EBPF_ELF).with_context(|| {
        format!(
            "loading the embedded eBPF object over the pins under {}",
            pin_dir.display()
        )
    })?;
    // Stamp the layout the pins now hold: the next start's pre-flight reads
    // this instead of guessing what wrote the pins, and a future layout
    // change parks cleanly.
    pins::write_stamp(pin_dir)
        .with_context(|| format!("writing the layout stamp under {}", pin_dir.display()))?;
    start_log_flusher(&mut bpf);
    // Every tier program is loaded and wired before the entry programs
    // attach: an empty TIERS slot would silently pass traffic past the rest
    // of the walk, and a tier that fails to verify must abort the startup
    // instead of degrading the policy.
    wire_tiers(&mut bpf).context("wiring the tier program arrays")?;
    load_entries(&mut bpf)?;
    Ok(Loaded { bpf, reused })
}

/// Attach every instance's programs to the interfaces of its VRF.
///
/// All-or-nothing: a failure detaches the egress filters this process already
/// attached and leaves the `Ebpf` objects to their owner, whose drop removes
/// the XDP and TCX links; a partial attach must never outlive the process that
/// made it.
pub(crate) fn attach_all(
    instances: &mut [(String, Ebpf)],
    plan: &AttachPlan,
    choice: XdpModeChoice,
) -> Result<()> {
    let mut attached: Vec<&CString> = Vec::new();
    for (vrf, bpf) in instances.iter_mut() {
        for iface in plan.ifaces_of(vrf) {
            if let Err(err) = attach_interface(bpf, iface, choice) {
                detach_attached(&attached);
                return Err(err).with_context(|| {
                    format!(
                        "attaching the {vrf} instance to {}",
                        iface.to_string_lossy()
                    )
                });
            }
            attached.push(iface);
        }
    }
    Ok(())
}

fn attach_interface(bpf: &mut Ebpf, iface: &CStr, choice: XdpModeChoice) -> Result<()> {
    attach_xdp(bpf, iface, choice)?;
    attach_tc(bpf, iface)
}

/// Remove the cls_bpf egress filters this process attached. On kernels
/// without TCX such a filter survives its process, so a failed startup would
/// otherwise leave an interface enforced by a program with no agent behind it;
/// a filter that cannot be removed is named so an operator can clear it.
fn detach_attached(ifaces: &[&CString]) {
    for iface in ifaces {
        match tc::qdisc_detach_program(iface, TcHandle::from(TcAttachType::Egress), TC_PROGRAM) {
            Ok(()) => tracing::warn!(
                iface = %iface.to_string_lossy(),
                "a failed attach left this egress filter behind; it is detached"
            ),
            Err(TcError::IoError(err)) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => tracing::error!(
                iface = %iface.to_string_lossy(),
                %err,
                "cannot detach the egress filter of the failed attach; clear it before starting the agent again"
            ),
        }
    }
}

/// Verify and load the two entry programs. They are loaded for every instance
/// before any interface is attached, so the verifier work of a later instance
/// cannot run while an earlier one already polices traffic.
fn load_entries(bpf: &mut Ebpf) -> Result<()> {
    let program: &mut Xdp = bpf
        .program_mut(XDP_PROGRAM)
        .ok_or_else(|| anyhow!("the eBPF object has no {XDP_PROGRAM} program"))?
        .try_into()
        .with_context(|| format!("{XDP_PROGRAM} is not an XDP program"))?;
    program.load().context("loading flowspec_xdp")?;
    let program: &mut SchedClassifier = bpf
        .program_mut(TC_PROGRAM)
        .ok_or_else(|| anyhow!("the eBPF object has no {TC_PROGRAM} program"))?
        .try_into()
        .with_context(|| format!("{TC_PROGRAM} is not a tc classifier"))?;
    program.load().context("loading flowspec_tc")?;
    Ok(())
}

fn wire_tiers(bpf: &mut Ebpf) -> Result<()> {
    // Two phases: the tier programs load first (their fds collected), then
    // the TIERS arrays are wired — aya's map borrow cannot overlap the
    // program borrows.
    for (hook, map_name, prefix, count) in [
        ("xdp", MAP_TIERS_XDP, "flowspec_xdp_tier", TIER_COUNT),
        ("tc", MAP_TIERS_TC, "flowspec_tc_tier", TIER_COUNT),
    ] {
        let mut fds = Vec::new();
        for i in 0..count as u32 {
            let name = format!("{prefix}{i:02}");
            if hook == "tc" {
                let program: &mut SchedClassifier = bpf
                    .program_mut(&name)
                    .ok_or_else(|| anyhow!("the eBPF object has no {name} program"))?
                    .try_into()
                    .with_context(|| format!("{name} is not a tc classifier"))?;
                program.load().with_context(|| format!("loading {name}"))?;
                fds.push(program.fd()?.try_clone()?);
            } else {
                let program: &mut Xdp = bpf
                    .program_mut(&name)
                    .ok_or_else(|| anyhow!("the eBPF object has no {name} program"))?
                    .try_into()
                    .with_context(|| format!("{name} is not an XDP program"))?;
                program.load().with_context(|| format!("loading {name}"))?;
                fds.push(program.fd()?.try_clone()?);
            }
        }
        let mut tiers: ProgramArray<_> = bpf
            .map_mut(map_name)
            .ok_or_else(|| anyhow!("the eBPF object has no {map_name} map"))?
            .try_into()
            .with_context(|| format!("{map_name} is not a program array"))?;
        for (i, fd) in fds.iter().enumerate() {
            tiers
                .set(i as u32, fd, 0)
                .with_context(|| format!("wiring tier {i} into {map_name}"))?;
        }
    }
    Ok(())
}

fn attach_xdp(bpf: &mut Ebpf, interface: &CStr, choice: XdpModeChoice) -> Result<()> {
    let mode = match choice {
        XdpModeChoice::Generic => XdpMode::Skb,
        XdpModeChoice::Native => XdpMode::Driver,
    };
    let program: &mut Xdp = bpf
        .program_mut(XDP_PROGRAM)
        .ok_or_else(|| anyhow!("the eBPF object has no {XDP_PROGRAM} program"))?
        .try_into()
        .with_context(|| format!("{XDP_PROGRAM} is not an XDP program"))?;
    program
        .attach(interface, mode)
        .context("attaching flowspec_xdp")?;
    tracing::info!(
        program = XDP_PROGRAM,
        iface = %interface.to_string_lossy(),
        mode = ?mode,
        "xdp program attached"
    );
    Ok(())
}

fn attach_tc(bpf: &mut Ebpf, interface: &CStr) -> Result<()> {
    ensure_clsact(interface)?;
    detach_stale_filter(interface)?;
    let program: &mut SchedClassifier = bpf
        .program_mut(TC_PROGRAM)
        .ok_or_else(|| anyhow!("the eBPF object has no {TC_PROGRAM} program"))?
        .try_into()
        .with_context(|| format!("{TC_PROGRAM} is not a tc classifier"))?;
    // Ingress enforcement is XDP's job: a TC ingress hook on the same
    // interface would see every RX packet a second time after XDP passed it,
    // applying each rule's actions twice (rate-limit double-charged, sample
    // and marked counters doubled). XDP (native or generic/SKB) runs before
    // TC on the receive path and sees every RX packet, so TC only adds the
    // egress direction here.
    program
        .attach(interface, TcAttachType::Egress)
        .context("attaching flowspec_tc")?;
    tracing::info!(
        program = TC_PROGRAM,
        iface = %interface.to_string_lossy(),
        "tc program attached at egress (ingress is XDP's)"
    );
    Ok(())
}

fn ensure_clsact(interface: &CStr) -> Result<()> {
    match tc::qdisc_add_clsact(interface) {
        Ok(()) => Ok(()),
        Err(TcError::NetlinkError(err)) if err.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        Err(err) => Err(err).context("adding the clsact qdisc"),
    }
}

// On kernels without TCX (< 6.6) the TC attachment is a netlink cls_bpf
// filter that survives the process that attached it, so a crashed prior
// agent leaves its filter on the egress hook and a plain re-attach would
// run two flowspec_tc filters side by side (double counting, double
// policing). Detaching by name before the attach replaces it.
//
// What the scan can and cannot detect: aya records the program name
// (TCA_BPF_NAME = "flowspec_tc") on the filters it attaches, so the scan
// finds exactly what an aya-attached prior agent left. It cannot tell that
// filter's owner from a filter a second, still-running agent attached (the
// replacement takes over the hook), it cannot see filters attached under
// any other name, and it cannot tell whether the stale filter carries a
// different program build. On TCX kernels (>= 6.6) the attachment is a BPF
// link that dies with the process, so the scan finds nothing and this is a
// harmless no-op.
fn detach_stale_filter(interface: &CStr) -> Result<()> {
    match tc::qdisc_detach_program(interface, TcHandle::from(TcAttachType::Egress), TC_PROGRAM) {
        Ok(()) => tracing::warn!(
            program = TC_PROGRAM,
            iface = %interface.to_string_lossy(),
            "detached a stale egress filter left by a prior agent; it is replaced below"
        ),
        Err(TcError::IoError(err)) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(anyhow!(err)).context("scanning the egress hook for a stale filter")
        }
    }
    Ok(())
}

fn start_log_flusher(bpf: &mut Ebpf) {
    let mut logger = match aya_log::EbpfLogger::init(bpf) {
        Ok(logger) => logger,
        Err(err) => {
            tracing::debug!(%err, "the eBPF object has no AYA_LOGS map");
            return;
        }
    };
    let spawned = thread::Builder::new()
        .name("flowspec-log".to_owned())
        .spawn(move || loop {
            logger.flush();
            thread::sleep(LOG_FLUSH_INTERVAL);
        });
    if let Err(err) = spawned {
        tracing::warn!(%err, "cannot start the eBPF log flusher");
    }
}
