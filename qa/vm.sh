#!/usr/bin/env bash
# Host driver: build the release binaries, pack the initramfs, boot the VM with
# the proven qemu invocation, then report the SCENARIO/QA_RESULT lines.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
cd "$root"

# A probe round reuses the same build/pack/boot steps but checks the
# PROBE_RESULT line instead of the QA_RESULT verdict, so `PROBE=<name>
# qa/vm.sh` delegates to the probe driver.
if [ -n "${PROBE:-}" ]; then
    exec bash "$here/probe.sh"
fi

kernel=${KERNEL:-/boot/vmlinuz-linux-aurora}
out=qa/out
serial=$out/serial.log
# The 16,384-rule capacity scenarios (S32/S33/S34) stage every add over the
# ctl socket before their single commit, and those fill loops dominate the
# run: 3,600 s covers all three plus the rest of the suite in the guest.
deadline=${QA_TIMEOUT:-3600}

cargo build --release --workspace --exclude flowspec-ebpf
bash qa/mkinitramfs.sh "$out"

rm -f "$serial"
status=0
# 4 GiB: the verifier's state exploration for the scaled rule table
# (bpf_copy_verifier_state per visited state) needs more memory than the
# 1 GiB this harness used to give the guest.
timeout --foreground --kill-after=15 "$deadline" \
    qemu-system-aarch64 \
    -machine accel=kvm:tcg -M virt,gic-version=host -cpu host \
    -m 4096 -smp 4 \
    -kernel "$kernel" \
    -initrd "$out/initramfs.cpio.gz" \
    -append "console=ttyAMA0 earlycon=pl011,0x9000000 loglevel=7 panic=-1 flowspec_scenarios=${QA_SCENARIOS:-}" \
    -display none -vga none -parallel none \
    -serial "file:$serial" -no-reboot || status=$?

if [ "$status" -ne 0 ]; then
    echo "qa/vm.sh: qemu exited with status $status" >&2
fi

grep -E '^(SCENARIO|QA_RESULT)' "$serial" || true

result=$(grep -E '^QA_RESULT ' "$serial" | tail -1 | tr -d '\r' || true)
pass=$(printf '%s\n' "$result" | sed -n 's/^QA_RESULT pass=\([0-9][0-9]*\) fail=\([0-9][0-9]*\)$/\1/p')
fail=$(printf '%s\n' "$result" | sed -n 's/^QA_RESULT pass=\([0-9][0-9]*\) fail=\([0-9][0-9]*\)$/\2/p')

if [ -z "$pass" ] || [ -z "$fail" ]; then
    echo "qa/vm.sh: no QA_RESULT line in $serial" >&2
    exit 1
fi

# The guest ELF identity is part of the verdict: the guest prints the md5 of
# /app/flowspec-ebpf and it must equal the host build this round was meant to
# test. A mismatch or a missing line fails the round even when scenarios
# pass, so a stale binary can never report green.
guest_md5=$(grep 'FLOWSPEC_ELF_MD5:' "$serial" | tail -1 | cut -d' ' -f2 | tr -d '\r')
host_md5=$(md5sum target/qa/release/flowspec-ebpf 2>/dev/null | cut -d' ' -f1)
if [ -z "$guest_md5" ] || [ -z "$host_md5" ] || [ "$guest_md5" != "$host_md5" ]; then
    echo "qa/vm.sh: ELF identity mismatch (guest='${guest_md5:-none}' host='${host_md5:-none}')" >&2
    echo "qa/vm.sh: the host side is the ELF the release build embedded (target/qa/release/flowspec-ebpf); the guest side is the object the agent reports loading" >&2
    exit 1
fi

if [ "$pass" -gt 0 ] && [ "$fail" -eq 0 ]; then
    exit 0
fi
echo "qa/vm.sh: QA_RESULT pass=$pass fail=$fail" >&2
exit 1
