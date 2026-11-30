//! Builds the `flowspec-ebpf` BPF binary and points the daemon at the resulting
//! ELF, which `src/loader.rs` embeds with `include_bytes_aligned!`.
//!
//! The eBPF build runs on the channel pinned in `rust-toolchain.toml`, not on
//! whatever `rustup run nightly` resolves to: a distro build installs rust-src
//! for the pinned channel only, and a release must not drift with the latest
//! nightly.

use std::{
    env,
    path::{Path, PathBuf},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The eBPF sources must trigger this build script: rerun-if-changed on
    // the (content-stable) OUT_DIR artifact alone would leave the agent
    // embedding a stale ELF after edits under crates/flowspec-ebpf/src.
    println!("cargo:rerun-if-changed=../flowspec-ebpf/src");
    println!("cargo:rerun-if-changed=../flowspec-ebpf/Cargo.toml");
    println!("cargo:rerun-if-changed=../../rust-toolchain.toml");
    let channel = pinned_channel();
    let toolchain = channel
        .as_deref()
        .map(aya_build::Toolchain::Custom)
        .unwrap_or_default();
    aya_build::build_ebpf(
        [aya_build::Package {
            name: "flowspec-ebpf",
            ..Default::default()
        }],
        toolchain,
    )?;

    let elf = locate_elf()?;
    // qa/vm.sh compares the identity the agent logs against this build's ELF.
    // The embedded copy lives in cargo's hashed OUT_DIR, which the script
    // would have to guess, so the build publishes it under a stable path.
    publish_for_qa(&elf)?;
    println!("cargo::rustc-env=FLOWSPEC_EBPF_ELF={}", elf.display());
    println!("cargo:rerun-if-changed={}", elf.display());
    Ok(())
}

/// Copy the ELF this build embeds to `<target>/qa/<profile>/flowspec-ebpf`.
fn publish_for_qa(elf: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let target = match env::var_os("CARGO_TARGET_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => {
            let manifest_dir =
                env::var_os("CARGO_MANIFEST_DIR").ok_or("CARGO_MANIFEST_DIR is not set")?;
            Path::new(&manifest_dir).join("../../target")
        }
    };
    let profile = env::var("PROFILE").unwrap_or_else(|_| "debug".to_owned());
    let dir = target.join("qa").join(profile);
    std::fs::create_dir_all(&dir)?;
    std::fs::copy(elf, dir.join("flowspec-ebpf"))?;
    Ok(())
}

/// The toolchain channel pinned at the workspace root, if the build runs in a
/// checkout. A package that carries no workspace falls back to aya-build's
/// default (the latest `nightly`), which is why releases are built from the
/// workspace.
fn pinned_channel() -> Option<String> {
    let manifest_dir = env::var_os("CARGO_MANIFEST_DIR")?;
    let text =
        std::fs::read_to_string(Path::new(&manifest_dir).join("../../rust-toolchain.toml")).ok()?;
    text.lines().find_map(|line| {
        let value = line
            .trim()
            .strip_prefix("channel")?
            .trim_start()
            .strip_prefix('=')?
            .trim();
        let value = value.strip_prefix('"')?.split('"').next()?;
        (!value.is_empty()).then(|| value.to_owned())
    })
}

/// aya-build copies every built bin target into `OUT_DIR`; the workspace gate
/// (`scripts/gate.sh`) builds the same target straight into `target/`.
fn locate_elf() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let out_dir = env::var_os("OUT_DIR").ok_or("OUT_DIR is not set")?;
    let artifact = PathBuf::from(out_dir).join("flowspec-ebpf");
    if artifact.is_file() {
        return Ok(artifact);
    }

    let manifest_dir = env::var_os("CARGO_MANIFEST_DIR").ok_or("CARGO_MANIFEST_DIR is not set")?;
    let profile = if env::var("PROFILE").as_deref() == Ok("release") {
        "release"
    } else {
        "debug"
    };
    let workspace_artifact = Path::new(&manifest_dir)
        .join("../../target/bpfel-unknown-none")
        .join(profile)
        .join("flowspec-ebpf");
    if workspace_artifact.is_file() {
        return Ok(workspace_artifact);
    }

    Err(format!(
        "no flowspec-ebpf ELF: neither {} nor {} exists. The eBPF crate must \
         expose a `[[bin]]` target named `flowspec-ebpf` for aya-build to build it.",
        artifact.display(),
        workspace_artifact.display()
    )
    .into())
}
