#!/bin/sh
# Driver for the flowspec data plane QA VM: builds the topology, starts the agent,
# runs the scenarios from qa-scenarios.sh, and prints the QA_RESULT line.
# busybox ash compatible.
#
# The veth peer fs-b lives in its own network namespace: with both ends in the
# init namespace every datagram to 192.168.100.2 matches the kernel's local
# route and never crosses the pair, so the agent on fs-a would see nothing.
# Putting fs-b in `fsb` keeps 192.168.100.2 non-local for the sender, which
# routes the flow out of fs-a (where the agent's XDP/TC hooks run) and delivers
# it to the receiver bound inside the namespace.

PATH=/bin:/sbin
export PATH

IP=/sbin/ip
CTL=/app/flowspecctl
QA=/app/flowspec-qa
AGENT=/app/flowspec-agent

SOCK=/tmp/flowspec.sock
AGENT_LOG=/tmp/agent.log
NETNS=fsb
A_IP=192.168.100.1
B_IP=192.168.100.2
A_IP6=fd00:100::1
B_IP6=fd00:100::2
B_NET6=fd00:100::

PASSED=0
FAILED=0

pass() { printf 'SCENARIO %s PASS\n' "$1"; PASSED=$((PASSED + 1)); }
fail() { printf 'SCENARIO %s FAIL: %s\n' "$1" "$2"; FAILED=$((FAILED + 1)); }
hint() { printf '# %s\n' "$*"; }

ctl() { "$CTL" --socket "$SOCK" "$@"; }
recv_in_netns() { "$IP" netns exec "$NETNS" "$QA" recv "$@"; }
send_flow() { "$QA" send --dst "$B_IP" --bind "$A_IP" "$@"; }

add_rule() {
    out=$(ctl add --match "$1" --action "$2" --commit 2>&1) || {
        printf '%s\n' "$out" >&2
        return 1
    }
    printf '%s\n' "$out" | sed -n 's/^rule \([0-9][0-9]*\) added$/\1/p'
}

rule_stat() {
    ctl stats 2>/dev/null | awk -v id="$1" -v col="$2" '$1 == id { print $col; exit }'
}

dump_count() { ctl dump 2>/dev/null | grep -c '"rule_id"' || true; }

log_count() { grep -c "$1" "$2" 2>/dev/null || true; }

last_recv() { sed -n 's/^\(RECV .*\)$/\1/p' "$1" | tail -1; }

setup_topology() {
    $IP link add fs-a type veth peer name fs-b || return 1
    $IP addr add "$A_IP/24" dev fs-a || return 1
    $IP link set fs-a up || return 1
    $IP netns add "$NETNS" || return 1
    $IP link set fs-b netns "$NETNS" || return 1
    $IP netns exec "$NETNS" $IP addr add "$B_IP/24" dev fs-b || return 1
    $IP netns exec "$NETNS" $IP link set fs-b up || return 1
    $IP netns exec "$NETNS" $IP link set lo up || return 1
    # IPv6 addresses for the RFC 8956 data-path scenario
    $IP -6 addr add "$A_IP6/64" dev fs-a || return 1
    $IP netns exec "$NETNS" $IP -6 addr add "$B_IP6/64" dev fs-b || return 1
    # A second veth pair into the same namespace: the redirect scenario
    # re-routes the flow through fs-c and proves delivery on fs-d.
    $IP link add fs-c type veth peer name fs-d || return 1
    $IP link set fs-c up || return 1
    $IP link set fs-d netns "$NETNS" || return 1
    $IP netns exec "$NETNS" $IP link set fs-d up || return 1
    # /sys/class/net is per-netns: fs-c is queried from the root namespace,
    # fs-d from inside fsb where it was moved
    FS_C_IFINDEX=$(cat /sys/class/net/fs-c/ifindex 2>/dev/null)
    FS_D_IFINDEX=$($IP netns exec "$NETNS" cat /sys/class/net/fs-d/ifindex 2>/dev/null)
    # sysfs is the primary source; busybox ip output as a fallback
    [ -n "$FS_C_IFINDEX" ] || FS_C_IFINDEX=$($IP link show fs-c 2>/dev/null | head -n1 | cut -d: -f1)
    [ -n "$FS_D_IFINDEX" ] || FS_D_IFINDEX=$($IP netns exec "$NETNS" $IP link show fs-d 2>/dev/null | head -n1 | cut -d: -f1)
    hint "redirect pair ifindex: fs-c=$FS_C_IFINDEX fs-d=$FS_D_IFINDEX"
    return 0
}

warm_arp() {
    send_flow --port 9998 --count 5 --pps 50 >/dev/null 2>&1
    $IP neigh show "$B_IP" | grep -q lladdr
}

start_agent() {
    RUST_LOG=debug FLOWSPEC_VERIFIER_LOG=debug "$AGENT" --iface fs-a --xdp-mode native --socket "$SOCK" "$@" >"$AGENT_LOG" 2>&1 &
    AGENT_PID=$!
    tries=0
    while [ ! -S "$SOCK" ]; do
        tries=$((tries + 1))
        if [ "$tries" -gt 90 ]; then
            return 1
        fi
        if ! kill -0 "$AGENT_PID" 2>/dev/null; then
            wait "$AGENT_PID"
            echo "agent exited rc=$?"
            return 1
        fi
        sleep 1
    done
    return 0
}

finish() {
    # The verdict must survive the poweroff: a plain printf could still sit in
    # a serial buffer when poweroff -f fires (a failed round once lost its
    # QA_RESULT line - gate-review blocker B1). Write it straight to the
    # console and let the kernel drain for a second before powering off.
    printf 'QA_RESULT pass=%s fail=%s\n' "$PASSED" "$FAILED" > /dev/console
    sync
    sleep 1
    poweroff -f
}

# The guest ELF identity is a hard gate: run it after the pass/fail/finish
# helpers exist (an earlier placement made the fail branch a silent no-op in
# busybox ash) and fail on both a missing md5sum and a missing ELF, so an
# unverifiable identity can never print an all-green QA_RESULT.
md5=$(md5sum /app/flowspec-ebpf 2>/dev/null | cut -d' ' -f1)
if command -v md5sum >/dev/null 2>&1 && [ -n "$md5" ]; then
    echo "FLOWSPEC_ELF_MD5: $md5"
else
    fail "agent" "the guest ELF identity is unavailable (md5sum or /app/flowspec-ebpf missing)"
    finish
fi

here=${0%/*}
[ "$here" = "$0" ] && here=.
# shellcheck source-path=SCRIPTDIR
# shellcheck source=qa-scenarios.sh
. "$here/qa-scenarios.sh"

if ! setup_topology; then
    fail "setup" "the veth pair and $NETNS namespace did not come up"
    finish
fi
hint "interface: $($IP -br link show fs-a 2>/dev/null)"

if warm_arp; then
    hint "arp: $($IP neigh show "$B_IP")"
else
    hint "arp warm-up did not resolve $B_IP"
fi
# Warm IPv6 neighbor discovery so the v6 scenario does not race the NS/NA
"$QA" send --dst "$B_IP6" --bind "$A_IP6" --port 9998 --count 5 --pps 50 >/dev/null 2>&1

if ! start_agent; then
    echo "=== agent.log (full) ==="
    cat "$AGENT_LOG"
    echo "=== end agent.log ==="
    fail "agent" "the flowspec-agent socket $SOCK never appeared: $(tail -2 "$AGENT_LOG")"
    finish
fi
hint "agent: $SOCK ready"

scenario_s3
scenario_s4
scenario_s5c
cleanup_s4_rules
scenario_s5
scenario_s5b
scenario_s6
scenario_s7
scenario_s8
scenario_s9
scenario_s10
scenario_s11
scenario_s12
scenario_s13
scenario_s14
scenario_s15
scenario_s16
scenario_s17
scenario_s18
scenario_s19
scenario_s20
scenario_s21
scenario_s22
scenario_s23
scenario_s24
scenario_s24b
scenario_s24c
scenario_s25
scenario_s26
scenario_s27
scenario_s28
scenario_s29
scenario_s30
scenario_s31
scenario_s32
scenario_s33
scenario_s34
scenario_s35
scenario_s36
scenario_s37
scenario_s38
scenario_s39
scenario_s40
scenario_s41
scenario_s43
scenario_s44
scenario_s45
scenario_s46
scenario_s47

finish
