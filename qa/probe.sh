#!/usr/bin/env bash
# Host driver for one load-only verifier probe: build the release binaries,
# pack the initramfs, boot the QA VM with the probe named on the kernel
# command line, and report the PROBE_RESULT line from the serial log.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
cd "$root"

probe=${PROBE:-}
if [ -z "$probe" ]; then
    echo "qa/probe.sh: set PROBE=<program-name> (e.g. flowspec_probe_contain_v2)" >&2
    exit 2
fi

kernel=${KERNEL:-/boot/vmlinuz-linux-aurora}
out=qa/out
serial=$out/serial.log
deadline=${QA_TIMEOUT:-900}

cargo build --release --workspace --exclude flowspec-ebpf
bash qa/mkinitramfs.sh "$out"

rm -f "$serial"
status=0
timeout --foreground --kill-after=15 "$deadline" \
    qemu-system-aarch64 \
    -machine accel=kvm:tcg -M virt,gic-version=host -cpu host \
    -m 4096 -smp 4 \
    -kernel "$kernel" \
    -initrd "$out/initramfs.cpio.gz" \
    -append "console=ttyAMA0 earlycon=pl011,0x9000000 loglevel=7 panic=-1 flowspec.probe=$probe" \
    -display none -vga none -parallel none \
    -serial "file:$serial" -no-reboot || status=$?

if [ "$status" -ne 0 ]; then
    echo "qa/probe.sh: qemu exited with status $status" >&2
fi

grep -E '^(PROBE_RESULT|PROBE_EXIT)' "$serial" || true

result=$(grep -E '^PROBE_RESULT=' "$serial" | tail -1 | tr -d '\r' || true)
case "$result" in
*" outcome=loaded"*) exit 0 ;;
esac

echo "qa/probe.sh: no loaded PROBE_RESULT for $probe in $serial" >&2
exit 1
