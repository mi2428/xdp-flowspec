#!/usr/bin/env bash
# scripts/probe-release.sh -- the runner-independent release measurement.
#
# Measures the release probe set (qa/probe.sh's PROBE=release: the containment
# entry, the TC classifier and the walk-only XDP fallback tier) against the
# release build, one QA VM boot per program. It exists because the CI probe job
# needs a registered self-hosted runner and the release numbers must be
# reproducible without one: this target runs the same driver, the same build
# and the same 800,000-instruction guard on the local machine, so a local
# release check cannot be greener than the CI one.
#
# The guard lives in qa/probe.sh, not here: this wrapper only selects the set,
# and a program over the guard fails with the same message the CI probe gives.
# Prerequisites are qa/vm.sh's (qemu-system-aarch64, KERNEL, busybox, gobgpd,
# bpf-linker); the same overrides apply (KERNEL, QA_TIMEOUT).
#
#   scripts/probe-release.sh                     # the full release set
#   PROBE=flowspec_xdp scripts/probe-release.sh  # one program, passed through
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)

export PROBE=${PROBE:-release}
exec bash "$here/../qa/probe.sh"
