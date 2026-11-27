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
*" outcome=loaded"*) ;;
*)
    echo "qa/probe.sh: no loaded PROBE_RESULT for $probe in $serial" >&2
    exit 1
    ;;
esac

# The 800,000-instruction guard (README, Capacity and Boundaries) is enforced
# here, not left to whoever reads the serial log: a program that still loads
# but has grown past the guard fails the probe. The wall is the kernel's
# 1,000,000; the guard keeps the shipped entries far enough below it that the
# next data-plane change has room to land.
guard=800000
verified=$(printf '%s\n' "$result" | sed -n 's/.* verified_insns=\([0-9][0-9]*\).*/\1/p')
if [ -z "$verified" ]; then
    echo "qa/probe.sh: $probe reported no verified_insns: $result" >&2
    exit 1
fi
if [ "$verified" -gt "$guard" ]; then
    echo "qa/probe.sh: $probe verifies at $verified processed instructions, over the $guard guard (the kernel wall is 1000000)" >&2
    exit 1
fi
echo "qa/probe.sh: $probe verifies at $verified processed instructions ($guard guard)"
exit 0
