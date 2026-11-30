fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto");
    // gobgpd's api.proto uses debug_redact, which older distro protoc builds
    // reject (Debian 12 carries 3.21). The vendored protoc and its well-known
    // type includes make the build identical on Arch, Debian and the release
    // container, without a system protobuf package.
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    let include = protoc_bin_vendored::include_path()?;
    let include = include
        .to_str()
        .ok_or("vendored protoc include path is not UTF-8")?;
    std::env::set_var("PROTOC", &protoc);
    tonic_build::configure().compile_protos(&["proto/api/gobgp.proto"], &["proto", include])?;
    Ok(())
}
