//! Builds the `flowspec-ebpf` BPF binary and points the daemon at the resulting
//! ELF, which `src/loader.rs` embeds with `include_bytes_aligned!`.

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
    aya_build::build_ebpf(
        [aya_build::Package {
            name: "flowspec-ebpf",
            ..Default::default()
        }],
        aya_build::Toolchain::default(),
    )?;

    let elf = locate_elf()?;
    println!("cargo::rustc-env=FLOWSPEC_EBPF_ELF={}", elf.display());
    println!("cargo:rerun-if-changed={}", elf.display());
    Ok(())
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
