#!/usr/bin/env bash
# Host driver for the load-only verifier probes: build the release binaries
# once, pack the initramfs once, then boot the QA VM with each selected probe
# named on the kernel command line and report its PROBE_RESULT line from the
# serial log.
#
# PROBE names one program (the CI probe job's shape, one boot per entry);
# PROBE=release selects the release set defined below. scripts/probe-release.sh
# is the runner-independent wrapper around that selection.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
cd "$root"

probe=${PROBE:-}
if [ -z "$probe" ]; then
    echo "qa/probe.sh: set PROBE=<program-name> (e.g. flowspec_probe_contain_v2) or PROBE=release for the release set" >&2
    exit 2
fi

# The release probe set: both shipped entries (the containment entry and the TC
# classifier) plus the walk-only XDP fallback tier the containment entry
# tail-calls into when a packet overflows its candidate cap -- the three
# numbers README's Capacity and Boundaries section quotes. scripts/probe-release.sh
# selects this set, so the programs and the guard they are measured against
# stay defined in one place.
release_probes=(flowspec_xdp flowspec_tc flowspec_xdp_tier01)
if [ "$probe" = release ]; then
    probes=("${release_probes[@]}")
else
    probes=("$probe")
fi

kernel=${KERNEL:-/boot/vmlinuz-linux-aurora}
out=qa/out
serial=$out/serial.log
deadline=${QA_TIMEOUT:-900}

cargo build --release --workspace --exclude flowspec-ebpf
bash qa/mkinitramfs.sh "$out"

# The 800,000-instruction guard (README, Capacity and Boundaries) is enforced
# here, not left to whoever reads the serial log: a program that still loads
# but has grown past the guard fails the probe. The wall is the kernel's
# 1,000,000; the guard keeps the shipped entries far enough below it that the
# next data-plane change has room to land.
guard=800000
failed=0

for probe in "${probes[@]}"; do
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
        echo "qa/probe.sh: $probe: qemu exited with status $status" >&2
    fi

    grep -E '^(PROBE_RESULT|PROBE_EXIT)' "$serial" || true

    result=$(grep -E '^PROBE_RESULT=' "$serial" | tail -1 | tr -d '\r' || true)
    case "$result" in
    *" outcome=loaded"*) ;;
    *)
        echo "qa/probe.sh: no loaded PROBE_RESULT for $probe in $serial" >&2
        failed=1
        continue
        ;;
    esac

    verified=$(printf '%s\n' "$result" | sed -n 's/.* verified_insns=\([0-9][0-9]*\).*/\1/p')
    if [ -z "$verified" ]; then
        echo "qa/probe.sh: $probe reported no verified_insns: $result" >&2
        failed=1
        continue
    fi
    if [ "$verified" -gt "$guard" ]; then
        echo "qa/probe.sh: $probe verifies at $verified processed instructions, over the $guard guard (the kernel wall is 1000000)" >&2
        failed=1
        continue
    fi
    # Every program's number is printed, not only the last one's: a release
    # measurement is read as one set, and one over-guard program must not hide
    # the others' receipts.
    echo "qa/probe.sh: $probe verifies at $verified processed instructions ($guard guard)"
done

exit "$failed"
