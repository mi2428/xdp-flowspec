#!/usr/bin/env bash
# Build the QA initramfs: a busybox userland plus the release binaries, their
# shared-library closure, and the kernel modules the data plane needs.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
out=${1:-$here/out}
stage=$out/stage
release=$root/target/release
busybox=${BUSYBOX:-/usr/bin/busybox}
gobgpd=${GOBGPD_BIN:-/home/teo/io/gocode/bin/gobgpd}
applets="sh mount umount mkdir echo sleep cat ls mknod ln poweroff grep head tail wc cut tr ip uname id date wget"
binaries="flowspec-agent flowspecctl flowspec-qa flowspec-gobgpd flowspec-gobgp-inject flowspec-metrics"

rm -rf "$stage"
mkdir -p "$stage"/{bin,sbin,app,lib,etc,tmp,kmod,proc,sys,dev,run}

install -m 0755 "$busybox" "$stage/bin/busybox"
for applet in $applets; do
    ln -sf busybox "$stage/bin/$applet"
done

install -m 0755 "$(command -v ip)" "$stage/sbin/ip"
if command -v bpftool >/dev/null 2>&1; then
    install -m 0755 "$(command -v bpftool)" "$stage/sbin/bpftool"
    collect_libs "$(command -v bpftool)" 2>/dev/null || true
fi

for binary in $binaries; do
    if [ ! -x "$release/$binary" ]; then
        echo "mkinitramfs: $release/$binary is missing; run cargo build --release first" >&2
        exit 1
    fi
    install -m 0755 "$release/$binary" "$stage/app/$binary"
done
install -m 0755 "$gobgpd" "$stage/app/gobgpd"

install_lib() {
    local at=$1 from=$2
    mkdir -p "$stage$(dirname "$at")"
    if [ ! -e "$stage$at" ]; then
        cp -L "$from" "$stage$at"
    fi
}

collect_libs() {
    local binary=$1 line requested lib
    ldd "$binary" 2>/dev/null | while IFS= read -r line; do
        requested=""
        case "$line" in
        *"=> "*)
            requested=$(printf '%s' "${line%%=>*}" | tr -d '[:space:]')
            lib=${line#*=> }
            lib=${lib%% (*}
            ;;
        /*)
            lib=${line%% (*}
            ;;
        *)
            continue
            ;;
        esac
        [ -n "$lib" ] || continue
        case "$lib" in
        *vdso*) continue ;;
        esac
        case "$requested" in
        /*) install_lib "$requested" "$lib" ;;
        *) install_lib "$lib" "$lib" ;;
        esac
    done
}

for binary in $binaries; do
    collect_libs "$stage/app/$binary"
done
collect_libs "$stage/app/gobgpd"
collect_libs "$stage/sbin/ip"
if [ -f "$root/target/bpfel-unknown-none/release/flowspec-ebpf" ]; then
    install -m 0644 "$root/target/bpfel-unknown-none/release/flowspec-ebpf" "$stage/app/flowspec-ebpf"
fi

for module in veth cls_bpf sch_ingress; do
    path=$(modinfo -n "$module")
    install -m 0644 "$path" "$stage/kmod/$(basename "$path")"
done

install -m 0755 "$here/init.sh" "$stage/init"
install -m 0755 "$here/qa-run.sh" "$stage/app/qa-run.sh"
install -m 0755 "$here/probe-run.sh" "$stage/app/probe-run.sh"
install -m 0644 "$here/qa-scenarios.sh" "$stage/app/qa-scenarios.sh"

mkdir -p "$out"
rm -f "$out/initramfs.cpio.gz"
(cd "$stage" && find . -print0 | cpio --null --create --format=newc 2>/dev/null | gzip -9) \
    >"$out/initramfs.cpio.gz"

echo "mkinitramfs: $out/initramfs.cpio.gz ($(du -h "$out/initramfs.cpio.gz" | cut -f1))"
