use std::ffi::{CString, OsString};
use std::path::PathBuf;

use anyhow::{anyhow, bail, Context, Result};

pub(crate) const DEFAULT_SOCKET: &str = "/run/flowspec/agent.sock";

/// Seconds between the hook watchdog's liveness checks; the default catches a
/// detached interface within one scrape interval of the exporter (10s) while
/// staying far below the operator's page threshold.
pub(crate) const DEFAULT_HOOK_WATCH_SECS: u64 = 5;

/// Where the watchdog publishes its per-interface verdicts; the exporter
/// reads the same path by default.
pub(crate) const DEFAULT_HOOK_STATE: &str = "/run/flowspec/hooks.json";

pub(crate) const USAGE: &str = "\
usage: flowspec-agent --iface <IF> [--iface <IF> ...] [--vrf-table PATH] [--xdp-mode native|generic] [--socket PATH] [--pin-dir PATH] [--hook-watch-secs SECS] [--hook-state PATH] [--redirect-table PATH] [--log-level LEVEL]

  --iface <IF>           interface carrying the XDP and TC programs (required, repeatable)
  --vrf-table <PATH>     JSON VRF inventory: iface-to-VRF and RD-to-VRF; see README
  --xdp-mode <MODE>      native (driver XDP) or generic (SKB XDP); default generic
  --socket <PATH>        control socket; default /run/flowspec/agent.sock
  --pin-dir <PATH>       bpffs directory the FS-FIB maps are pinned under; default /sys/fs/bpf/flowspec
  --hook-watch-secs <SECS>  seconds between hook liveness checks; 0 disables the watchdog; default 5
  --hook-state <PATH>    JSON file the watchdog publishes its per-interface verdicts to; default /run/flowspec/hooks.json
  --redirect-table <PATH> JSON route-target table for redirect actions; see README
  --log-level <LEVEL>    tracing filter or level; default info (RUST_LOG wins)
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum XdpModeChoice {
    Generic,
    Native,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Args {
    /// The attach list; every interface gets one XDP and one TC program.
    pub(crate) ifaces: Vec<String>,
    pub(crate) xdp_mode: XdpModeChoice,
    pub(crate) socket: PathBuf,
    /// The pin root this agent owns; None keeps the packaged default.
    pub(crate) pin_dir: Option<PathBuf>,
    /// Seconds between the hook watchdog's liveness checks; 0 disables it.
    pub(crate) hook_watch_secs: u64,
    /// Where the watchdog publishes its per-interface verdicts.
    pub(crate) hook_state: PathBuf,
    pub(crate) vrf_table: Option<PathBuf>,
    pub(crate) redirect_table: Option<PathBuf>,
    pub(crate) log_level: String,
}

impl Args {
    pub(crate) fn parse(raw: impl IntoIterator<Item = OsString>) -> Result<Self> {
        let mut ifaces = Vec::new();
        let mut args = Args {
            ifaces: Vec::new(),
            xdp_mode: XdpModeChoice::Generic,
            socket: PathBuf::from(DEFAULT_SOCKET),
            pin_dir: None,
            hook_watch_secs: DEFAULT_HOOK_WATCH_SECS,
            hook_state: PathBuf::from(DEFAULT_HOOK_STATE),
            vrf_table: None,
            redirect_table: None,
            log_level: "info".to_owned(),
        };
        let mut raw = raw.into_iter();
        while let Some(flag) = raw.next() {
            match flag.to_str() {
                Some("--iface") => ifaces.push(value(&mut raw, "--iface")?),
                Some("--xdp-mode") => args.xdp_mode = parse_mode(&value(&mut raw, "--xdp-mode")?)?,
                Some("--socket") => args.socket = PathBuf::from(value(&mut raw, "--socket")?),
                Some("--pin-dir") => {
                    args.pin_dir = Some(PathBuf::from(value(&mut raw, "--pin-dir")?))
                }
                Some("--hook-watch-secs") => {
                    args.hook_watch_secs = parse_secs(&value(&mut raw, "--hook-watch-secs")?)?
                }
                Some("--hook-state") => {
                    args.hook_state = PathBuf::from(value(&mut raw, "--hook-state")?)
                }
                Some("--vrf-table") => {
                    args.vrf_table = Some(PathBuf::from(value(&mut raw, "--vrf-table")?))
                }
                Some("--redirect-table") => {
                    args.redirect_table = Some(PathBuf::from(value(&mut raw, "--redirect-table")?))
                }
                Some("--log-level") => args.log_level = value(&mut raw, "--log-level")?,
                Some(other) => bail!("unknown argument {other}\n\n{USAGE}"),
                None => bail!("argument {flag:?} is not valid UTF-8\n\n{USAGE}"),
            }
        }
        if ifaces.is_empty() {
            bail!("--iface is required\n\n{USAGE}");
        }
        args.ifaces = ifaces;
        Ok(args)
    }
}

fn value(raw: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<String> {
    let raw_value = raw
        .next()
        .ok_or_else(|| anyhow!("{flag} needs a value\n\n{USAGE}"))?;
    raw_value
        .into_string()
        .map_err(|_| anyhow!("{flag} value is not valid UTF-8"))
}

fn parse_mode(text: &str) -> Result<XdpModeChoice> {
    match text {
        "generic" => Ok(XdpModeChoice::Generic),
        "native" => Ok(XdpModeChoice::Native),
        other => bail!("unknown --xdp-mode {other:?}: expected native or generic"),
    }
}

fn parse_secs(text: &str) -> Result<u64> {
    text.parse::<u64>()
        .map_err(|_| anyhow!("--hook-watch-secs {text:?} is not a whole number of seconds"))
}

/// A path an operator configures through the environment, as the packaged
/// units do (an empty value, which `Environment=NAME=` sets, is unset).
pub(crate) fn env_path(name: &str) -> Option<PathBuf> {
    path_from_env(std::env::var_os(name))
}

fn path_from_env(value: Option<OsString>) -> Option<PathBuf> {
    value.filter(|value| !value.is_empty()).map(PathBuf::from)
}

/// Fail fast on a mistyped `--iface`: without this the daemon loads and
/// verifies the embedded eBPF object (seconds of verifier work) before
/// `attach` reports the missing interface.
pub(crate) fn check_interface(iface: &str) -> Result<()> {
    let name = CString::new(iface).context("--iface contains a NUL byte")?;
    if ifindex_of_c(&name).is_none() {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("--iface {iface:?} is not a local interface"));
    }
    Ok(())
}

/// The interface's current ifindex (None: the name is not local). The hook
/// watchdog compares this against the index the startup attach bound.
pub(crate) fn ifindex_of(iface: &str) -> Option<u32> {
    ifindex_of_c(&CString::new(iface).ok()?)
}

fn ifindex_of_c(name: &CString) -> Option<u32> {
    // SAFETY: `name` is a valid NUL-terminated string for the duration of
    // the call, which is the only requirement of if_nametoindex.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(argv: &[&str]) -> Result<Args> {
        Args::parse(argv.iter().map(OsString::from))
    }

    #[test]
    fn defaults_are_generic_xdp_and_the_run_socket() {
        let args = parse(&["--iface", "eth0"]).unwrap();
        assert_eq!(args.ifaces, vec!["eth0"]);
        assert_eq!(args.xdp_mode, XdpModeChoice::Generic);
        assert_eq!(args.socket, PathBuf::from(DEFAULT_SOCKET));
        assert_eq!(args.vrf_table, None);
        assert_eq!(args.redirect_table, None);
        assert_eq!(args.pin_dir, None);
        assert_eq!(args.log_level, "info");
        assert_eq!(args.hook_watch_secs, DEFAULT_HOOK_WATCH_SECS);
        assert_eq!(args.hook_state, PathBuf::from(DEFAULT_HOOK_STATE));
    }

    #[test]
    fn iface_is_repeatable_and_the_vrf_table_takes_a_path() {
        let args = parse(&[
            "--iface",
            "fs-a",
            "--iface",
            "fs-e",
            "--iface",
            "fs-g",
            "--vrf-table",
            "/etc/flowspec/vrf-table.json",
        ])
        .unwrap();
        assert_eq!(args.ifaces, vec!["fs-a", "fs-e", "fs-g"]);
        assert_eq!(
            args.vrf_table,
            Some(PathBuf::from("/etc/flowspec/vrf-table.json"))
        );
    }

    #[test]
    fn redirect_table_takes_a_path() {
        let args = parse(&[
            "--iface",
            "eth0",
            "--redirect-table",
            "/etc/flowspec/redirect-table.json",
        ])
        .unwrap();
        assert_eq!(
            args.redirect_table,
            Some(PathBuf::from("/etc/flowspec/redirect-table.json"))
        );
    }

    #[test]
    fn native_mode_and_socket_override_the_defaults() {
        let args = parse(&[
            "--iface",
            "veth0",
            "--xdp-mode",
            "native",
            "--socket",
            "/tmp/agent.sock",
            "--log-level",
            "debug",
        ])
        .unwrap();
        assert_eq!(args.xdp_mode, XdpModeChoice::Native);
        assert_eq!(args.socket, PathBuf::from("/tmp/agent.sock"));
        assert_eq!(args.log_level, "debug");
    }

    #[test]
    fn pin_dir_overrides_the_pin_root() {
        let args = parse(&["--iface", "eth0", "--pin-dir", "/sys/fs/bpf/flowspec-blue"]).unwrap();
        assert_eq!(
            args.pin_dir,
            Some(PathBuf::from("/sys/fs/bpf/flowspec-blue"))
        );
    }

    #[test]
    fn missing_iface_is_rejected() {
        let err = parse(&["--xdp-mode", "native"]).unwrap_err();
        assert!(err.to_string().contains("--iface is required"), "{err}");
    }

    #[test]
    fn unknown_xdp_mode_is_rejected() {
        let err = parse(&["--iface", "eth0", "--xdp-mode", "offload"]).unwrap_err();
        assert!(
            err.to_string().contains("unknown --xdp-mode"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn flag_without_value_is_rejected() {
        let err = parse(&["--iface"]).unwrap_err();
        assert!(err.to_string().contains("--iface needs a value"), "{err}");
    }

    #[test]
    fn an_environment_path_is_unset_when_empty() {
        assert_eq!(path_from_env(None), None);
        assert_eq!(path_from_env(Some(OsString::new())), None);
        assert_eq!(
            path_from_env(Some(OsString::from("/tmp/vrf.json"))),
            Some(PathBuf::from("/tmp/vrf.json"))
        );
    }

    #[test]
    fn check_interface_accepts_the_loopback_interface() {
        check_interface("lo").expect("lo exists on every Linux host");
    }

    #[test]
    fn check_interface_rejects_a_name_that_is_not_local() {
        let err = check_interface("flowspec-no-such-interface").unwrap_err();
        assert!(
            format!("{err:#}").contains("is not a local interface"),
            "{err:#}"
        );
    }

    #[test]
    fn check_interface_rejects_an_embedded_nul() {
        let err = check_interface("eth\0").unwrap_err();
        assert!(err.to_string().contains("NUL byte"), "{err}");
    }

    #[test]
    fn the_hook_watchdog_defaults_to_five_seconds_and_the_run_state_file() {
        let args = parse(&["--iface", "eth0"]).unwrap();
        assert_eq!(args.hook_watch_secs, 5);
        assert_eq!(args.hook_state, PathBuf::from(DEFAULT_HOOK_STATE));
    }

    #[test]
    fn the_hook_watchdog_flags_take_values() {
        let args = parse(&[
            "--iface",
            "eth0",
            "--hook-watch-secs",
            "1",
            "--hook-state",
            "/tmp/hooks.json",
        ])
        .unwrap();
        assert_eq!(args.hook_watch_secs, 1);
        assert_eq!(args.hook_state, PathBuf::from("/tmp/hooks.json"));
    }

    #[test]
    fn a_non_numeric_hook_watch_secs_is_rejected() {
        let err = parse(&["--iface", "eth0", "--hook-watch-secs", "soon"]).unwrap_err();
        assert!(
            err.to_string().contains("not a whole number of seconds"),
            "{err}"
        );
    }

    #[test]
    fn zero_disables_the_hook_watchdog() {
        let args = parse(&["--iface", "eth0", "--hook-watch-secs", "0"]).unwrap();
        assert_eq!(args.hook_watch_secs, 0);
    }
}
