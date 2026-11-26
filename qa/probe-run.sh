#!/bin/sh
# Guest driver for a single load-only verifier probe. PID 1 hands over here
# when the kernel command line carries flowspec.probe=<name>: run the agent
# once in probe mode with the verifier log on, put its PROBE_RESULT line on
# the console (serial.log on the host), and power off.
PATH=/bin:/sbin
export PATH

name=$1
if [ -z "$name" ]; then
    printf 'PROBE_RESULT=<none> outcome=error reason=no flowspec.probe on the kernel command line\n' > /dev/console
    poweroff -f
fi

result=$(FLOWSPEC_PROBE="$name" FLOWSPEC_VERIFIER_LOG=debug /app/flowspec-agent 2>/dev/null)
rc=$?
if [ -n "$result" ]; then
    printf '%s\n' "$result" > /dev/console
else
    printf 'PROBE_RESULT=%s outcome=error reason=the agent printed nothing (rc=%s)\n' "$name" "$rc" > /dev/console
fi
printf 'PROBE_EXIT=%s\n' "$rc" > /dev/console
sleep 1
poweroff -f
