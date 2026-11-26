use std::ffi::CStr;
use std::thread;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use aya::maps::ProgramArray;
use aya::programs::tc::{self, TcAttachType, TcError};
use aya::programs::{SchedClassifier, Xdp, XdpMode};
use aya::{Ebpf, EbpfLoader, VerifierLogLevel};
use flowspec_common::fib::{MAP_TIERS_TC, MAP_TIERS_XDP, TIER_COUNT};

use crate::args::XdpModeChoice;

pub(crate) static EBPF_ELF: &[u8] = aya::include_bytes_aligned!(env!("FLOWSPEC_EBPF_ELF"));

pub(crate) const XDP_PROGRAM: &str = "flowspec_xdp";
pub(crate) const TC_PROGRAM: &str = "flowspec_tc";

const LOG_FLUSH_INTERVAL: Duration = Duration::from_millis(250);

pub(crate) fn load_and_attach(interface: &CStr, xdp_mode: XdpModeChoice) -> Result<Ebpf> {
    // Log-free load: any in-verification logging (even LEVEL1) exhausts
    // aya's 16MB retry buffer long before the verifier finishes a
    // ~660k-insn scan and turns a would-be success into ENOSPC. A rejected
    // program then surfaces as a bare EINVAL; FLOWSPEC_VERIFIER_LOG=debug
    // flips this to VerifierLogLevel::DEBUG for a diagnostic round.
    let log_level = match std::env::var("FLOWSPEC_VERIFIER_LOG").as_deref() {
        Ok("debug") => VerifierLogLevel::DEBUG,
        _ => VerifierLogLevel::empty(),
    };
    let mut bpf = EbpfLoader::new()
        .verifier_log_level(log_level)
        .load(EBPF_ELF)
        .context("loading the embedded eBPF object")?;
    start_log_flusher(&mut bpf);
    // Every tier program is loaded and wired before the entry programs
    // attach: an empty TIERS slot would silently pass traffic past the rest
    // of the walk, and a tier that fails to verify must abort the startup
    // instead of degrading the policy.
    wire_tiers(&mut bpf).context("wiring the tier program arrays")?;
    attach_xdp(&mut bpf, interface, xdp_mode)?;
    attach_tc(&mut bpf, interface)?;
    Ok(bpf)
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
    program.load().context("loading flowspec_xdp")?;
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
    let program: &mut SchedClassifier = bpf
        .program_mut(TC_PROGRAM)
        .ok_or_else(|| anyhow!("the eBPF object has no {TC_PROGRAM} program"))?
        .try_into()
        .with_context(|| format!("{TC_PROGRAM} is not a tc classifier"))?;
    program.load().context("loading flowspec_tc")?;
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
