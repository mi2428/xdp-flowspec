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
# The Phase C topology (design 7.1) adds a second namespace and two source
# addresses. One sender address per path is what makes two flows with the same
# destination leave through two different hooked interfaces.
NETNS2=fsb2
A2_IP=192.168.101.1
A3_IP=192.168.102.1
B3_IP=192.168.100.3

# The agent's attach list and extra flags. The defaults keep the 0.5.0
# single-interface, single-VRF shape; the batch overrides both after
# setup_topology (design 7.3). Each value is a whitespace-separated flag list
# and is expanded unquoted at the call site.
AGENT_IFACES=${AGENT_IFACES:---iface fs-a}
AGENT_OPTS=${AGENT_OPTS:-}

PASSED=0
FAILED=0

pass() { printf 'SCENARIO %s PASS\n' "$1"; PASSED=$((PASSED + 1)); }
fail() { printf 'SCENARIO %s FAIL: %s\n' "$1" "$2"; FAILED=$((FAILED + 1)); }
hint() { printf '# %s\n' "$*"; }

ctl() { "$CTL" --socket "$SOCK" "$@"; }
recv_in_netns() { "$IP" netns exec "$NETNS" "$QA" recv "$@"; }
send_flow() { "$QA" send --dst "$B_IP" --bind "$A_IP" "$@"; }
# The receive direction: the packet enters fs-a on the XDP hook, so a rule that
# matches its source decides whether the local stack ever sees it.
send_flow_inbound() { "$IP" netns exec "$NETNS" "$QA" send --dst "$A_IP" --bind "$B_IP" "$@"; }
# The checksumless variant of the same flow: raw-send leaves the UDP checksum
# field zero (RFC 9293 4.1.1), which udp_rcv accepts unconditionally. The S79
# native redirect proof rides it because this kernel's ring-frame rebuild
# drops checksummed UDP frames at udp_rcv (the tracepoint names UDP_CSUM)
# while the same bytes deliver over the generic path.
send_flow_inbound_raw() { "$IP" netns exec "$NETNS" "$QA" raw-send --dst "$A_IP" --bind "$B_IP" "$@"; }
# The two blue paths of the Phase C topology (design 7.3): the same inner
# destination ($B_IP) reached through fs-e, and $B3_IP reached through fs-g,
# each from its own source address so the source-based rule picks the pair.
send_flow_blue() { "$QA" send --dst "$B_IP" --bind "$A2_IP" "$@"; }
send_flow_blue2() { "$QA" send --dst "$B3_IP" --bind "$A3_IP" "$@"; }
recv_in_fsb2() { "$IP" netns exec "$NETNS2" "$QA" recv "$@"; }
# Spend the ARP exchange of both blue paths before a scenario measures exact
# delivery counts on them; the ports are none of the measured ones.
warm_blue() {
    send_flow_blue --port 9997 --count 5 --pps 50 >/dev/null 2>&1
    send_flow_blue2 --port 9996 --count 5 --pps 50 >/dev/null 2>&1
}

add_rule() {
    out=$(ctl add --match "$1" --action "$2" --commit 2>&1) || {
        printf '%s\n' "$out" >&2
        return 1
    }
    printf '%s\n' "$out" | sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p'
}

rule_stat() {
    ctl stats 2>/dev/null | awk -v id="$1" -v col="$2" '$1 == id { print $col; exit }'
}

# How many rules a dump reports as PUBLISHED. The dump carries the published
# set under `rules` and the rules a commit has not published yet under
# `staged:`, so a staged rule is not counted as an installed one.
dump_count() { ctl dump 2>/dev/null | sed -n '1,/^staged:$/p' | grep -c '"rule_id"' || true; }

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
    # Phase C (design 7.1): the same inner destination must be policed per VRF,
    # so two more paths reach 192.168.100.2 and 192.168.100.3 through their own
    # hooked interface. The source-based rule is what lets one sender pick its
    # egress: the connected 192.168.100.0/24 route on fs-a would otherwise win
    # for every flow, whatever its source address.
    $IP link add fs-e type veth peer name fs-f || return 1
    $IP addr add "$A2_IP/24" dev fs-e || return 1
    $IP link set fs-e up || return 1
    $IP netns add "$NETNS2" || return 1
    $IP link set fs-f netns "$NETNS2" || return 1
    $IP netns exec "$NETNS2" $IP addr add "$B_IP/24" dev fs-f || return 1
    $IP netns exec "$NETNS2" $IP link set fs-f up || return 1
    $IP netns exec "$NETNS2" $IP link set lo up || return 1
    $IP rule add from "$A2_IP" lookup 100 || return 1
    $IP route add 192.168.100.0/24 dev fs-e table 100 || return 1
    $IP netns exec "$NETNS2" $IP route add 192.168.101.0/24 dev fs-f || return 1
    # fs-h carries a host address on purpose: a second /24 inside fsb would
    # compete with fs-b's connected route and replies from $B3_IP could leave
    # through the wrong interface.
    $IP link add fs-g type veth peer name fs-h || return 1
    $IP addr add "$A3_IP/24" dev fs-g || return 1
    $IP link set fs-g up || return 1
    $IP link set fs-h netns "$NETNS" || return 1
    $IP netns exec "$NETNS" $IP addr add "$B3_IP/32" dev fs-h || return 1
    $IP netns exec "$NETNS" $IP link set fs-h up || return 1
    $IP rule add from "$A3_IP" lookup 101 || return 1
    $IP route add 192.168.100.0/24 dev fs-g table 101 || return 1
    $IP netns exec "$NETNS" $IP route add 192.168.102.0/24 dev fs-h || return 1
    # /sys/class/net is per-netns: fs-c is queried from the root namespace,
    # fs-d from inside fsb where it was moved
    FS_C_IFINDEX=$(cat /sys/class/net/fs-c/ifindex 2>/dev/null)
    FS_D_IFINDEX=$($IP netns exec "$NETNS" cat /sys/class/net/fs-d/ifindex 2>/dev/null)
    # sysfs is the primary source; busybox ip output as a fallback
    [ -n "$FS_C_IFINDEX" ] || FS_C_IFINDEX=$($IP link show fs-c 2>/dev/null | head -n1 | cut -d: -f1)
    [ -n "$FS_D_IFINDEX" ] || FS_D_IFINDEX=$($IP netns exec "$NETNS" $IP link show fs-d 2>/dev/null | head -n1 | cut -d: -f1)
    hint "redirect pair ifindex: fs-c=$FS_C_IFINDEX fs-d=$FS_D_IFINDEX"
    # One VRF table for the whole batch (design 7.2), so no Phase C scenario
    # restarts the agent: fs-a in `default` keeps every 0.5.0 scenario's
    # single-VRF view, fs-e and fs-g share `blue`, and RD 65000:1 is the route
    # distinguisher S39 installs its VPN rule through.
    cat >/tmp/qa-vrf.json <<'EOF'
{
  "ifaces": [
    {"iface": "fs-a", "vrf": "default"},
    {"iface": "fs-e", "vrf": "blue"},
    {"iface": "fs-g", "vrf": "blue"}
  ],
  "rds": [
    {"rd-as2": {"asn": 65000, "assigned": 1}, "vrf": "blue"}
  ]
}
EOF
    return 0
}

warm_arp() {
    send_flow --port 9998 --count 5 --pps 50 >/dev/null 2>&1
    $IP neigh show "$B_IP" | grep -q lladdr
}

start_agent() {
    # --iface is repeatable in 0.6.0 (design 1.1), so a hard-coded one here
    # would be the only value for the whole batch and would collide with an
    # extra --iface passed through "$@". The two lists word-split on purpose.
    # shellcheck disable=SC2086
    RUST_LOG=debug FLOWSPEC_VERIFIER_LOG=debug "$AGENT" $AGENT_IFACES $AGENT_OPTS --xdp-mode native --socket "$SOCK" "$@" >"$AGENT_LOG" 2>&1 &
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

here=${0%/*}
[ "$here" = "$0" ] && here=.
# shellcheck source-path=SCRIPTDIR
# shellcheck source=qa-scenarios.sh
. "$here/qa-scenarios.sh"

# The accelerator is part of the rate receipt: S34's pps is only comparable
# within one (every release receipt is a KVM run), and this arm64 QEMU guest
# carries the same linux,dummy-virt device tree under KVM and TCG. Host CPU
# passthrough tells them apart: TCG refuses -cpu host ("Invalid CPU model:
# host"), so the harness's -cpu host boot shows an arm,armv8 CPU node only
# under KVM, and a dummy-virt guest whose CPU is a named model is logged as
# qemu rather than guessed. /sys/hypervisor/type and the kvm module cover the
# other shapes this driver may boot on.
accel=unknown
if [ -r /sys/hypervisor/type ]; then
    accel=$(cat /sys/hypervisor/type)
elif grep -q '^kvm ' /proc/modules 2>/dev/null; then
    accel=kvm
elif grep -q 'arm,armv8' /proc/device-tree/cpus/cpu@0/compatible 2>/dev/null; then
    accel="kvm (arm64 -cpu host passthrough)"
elif grep -q 'dummy-virt' /proc/device-tree/compatible 2>/dev/null; then
    accel="qemu (non-passthrough CPU: TCG, or KVM with an explicit model)"
fi
hint "accelerator: $accel"

if ! setup_topology; then
    fail "setup" "the veth pairs and the $NETNS/$NETNS2 namespaces did not come up"
    finish
fi
hint "interface: $($IP -br link show fs-a 2>/dev/null)"
# The batch attaches three interfaces under one VRF table: fs-a is `default`,
# fs-e and fs-g share `blue` (design 7.2/7.3).
AGENT_IFACES="--iface fs-a --iface fs-e --iface fs-g"
AGENT_OPTS="--vrf-table /tmp/qa-vrf.json"

if warm_arp; then
    hint "arp: $($IP neigh show "$B_IP")"
else
    hint "arp warm-up did not resolve $B_IP"
fi
# Warm IPv6 neighbor discovery so the v6 scenario does not race the NS/NA
"$QA" send --dst "$B_IP6" --bind "$A_IP6" --port 9998 --count 5 --pps 50 >/dev/null 2>&1
# Warm both blue paths as well: their first datagram is spent on ARP, and S48
# and S49 assert exact delivery counts on them. Each of those scenarios warms
# its own paths again right before measuring, because the neighbour entry can
# be garbage-collected during the long scenario batch.
warm_blue

if ! start_agent; then
    echo "=== agent.log (full) ==="
    cat "$AGENT_LOG"
    echo "=== end agent.log ==="
    fail "agent" "the flowspec-agent socket $SOCK never appeared: $(tail -2 "$AGENT_LOG")"
    finish
fi
hint "agent: $SOCK ready"

# The identity of the object the agent embedded is the gate: the agent logs it
# at startup and this line carries that value onto the serial, which is where
# qa/vm.sh reads it. Hashing a file shipped in the initramfs used to stand in
# for it and stayed green over an embedded copy nobody had rebuilt.
md5=$(sed -n 's/.*FLOWSPEC_ELF_MD5: \([0-9a-f]\{32\}\).*/\1/p' "$AGENT_LOG" 2>/dev/null | tail -1)
if [ -n "$md5" ]; then
    echo "FLOWSPEC_ELF_MD5: $md5"
else
    fail "agent" "the agent never logged the identity of the ELF it loads: $(tail -2 "$AGENT_LOG" 2>/dev/null)"
    finish
fi

# Every scenario starts from an empty published set and leaves no daemon
# behind: a scenario that failed mid-way used to hand its leftover rules, its
# gobgpd and a listening exporter to the next one, which then failed for a
# reason that had nothing to do with it. The reset is a flush+commit per
# instance; the trap covers the exit paths that never reach a later scenario.
reset_instances() {
    for vrf in default blue; do
        ctl --vrf "$vrf" flush >/dev/null 2>&1
        ctl --vrf "$vrf" commit >/dev/null 2>&1
    done
}

stop_tracked_children() {
    for pid in $METRICS_PID $adapter_pid $gobgpd_pid; do
        [ -n "$pid" ] || continue
        kill "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
    done
    METRICS_PID=""
    adapter_pid=""
    gobgpd_pid=""
}

# A debug round can run a subset: SCENARIOS="S79 S81" (labels, case-blind, or
# "all") runs only those; unset or "all" runs every scenario, so the battery
# is unchanged. The direct s5c call below guards itself with the same check
# because it must run inside S5's published state.
SCENARIOS=${SCENARIOS:-all}
# The kernel cmdline is the only host-to-guest carrier that survives the VM
# boundary: vm.sh appends flowspec_scenarios=... for a single-scenario round.
# The cmdline is one space-separated line, so splitting it into words is the
# parser here; SC2013's line-reader rewrite would turn it into one item.
# shellcheck disable=SC2013
for _arg in $(cat /proc/cmdline); do
    case "$_arg" in
        flowspec_scenarios=*) _v=${_arg#flowspec_scenarios=} && [ -n "$_v" ] && SCENARIOS=$_v ;;
    esac
done
want_scenario() {
    case ",$(printf '%s' "$SCENARIOS" | tr '[:upper:]' '[:lower:]')," in
        *,all,*|*,"${1#scenario_}",*) return 0 ;;
        *) return 1 ;;
    esac
}

run_scenario() {
    want_scenario "$1" || return 0
    reset_instances
    "$1"
    stop_tracked_children
}

trap 'stop_tracked_children' EXIT INT TERM

run_scenario scenario_s3
run_scenario scenario_s4
# S5c reads the sample counter of the rule S4 published, so it runs in the same
# published state: the isolation reset at its entry would unpublish that rule
# before it is read.
want_scenario scenario_s5c && scenario_s5c
cleanup_s4_rules
run_scenario scenario_s5
run_scenario scenario_s5b
run_scenario scenario_s6
run_scenario scenario_s7
run_scenario scenario_s8
run_scenario scenario_s9
run_scenario scenario_s10
run_scenario scenario_s11
run_scenario scenario_s12
run_scenario scenario_s13
run_scenario scenario_s14
run_scenario scenario_s15
run_scenario scenario_s16
run_scenario scenario_s17
run_scenario scenario_s18
run_scenario scenario_s19
run_scenario scenario_s20
run_scenario scenario_s21
run_scenario scenario_s22
run_scenario scenario_s23
run_scenario scenario_s24
run_scenario scenario_s24b
run_scenario scenario_s24c
run_scenario scenario_s24d
run_scenario scenario_s24e
run_scenario scenario_s24f
run_scenario scenario_s24g
run_scenario scenario_s25
run_scenario scenario_s26
run_scenario scenario_s27
run_scenario scenario_s28
run_scenario scenario_s29
run_scenario scenario_s30
run_scenario scenario_s31
run_scenario scenario_s32
run_scenario scenario_s33
run_scenario scenario_s34
run_scenario scenario_s35
run_scenario scenario_s36
run_scenario scenario_s37
run_scenario scenario_s38
run_scenario scenario_s39
run_scenario scenario_s39b
run_scenario scenario_s39c
run_scenario scenario_s40
run_scenario scenario_s41
run_scenario scenario_s43
run_scenario scenario_s44
run_scenario scenario_s45
run_scenario scenario_s46
run_scenario scenario_s47
run_scenario scenario_s48
run_scenario scenario_s49
run_scenario scenario_s50
run_scenario scenario_s51
run_scenario scenario_s52
run_scenario scenario_s53
run_scenario scenario_s54
run_scenario scenario_s55
run_scenario scenario_s56
run_scenario scenario_s57
run_scenario scenario_s58
run_scenario scenario_s59
run_scenario scenario_s60
run_scenario scenario_s61
run_scenario scenario_s62
run_scenario scenario_s63
run_scenario scenario_s64
run_scenario scenario_s65
run_scenario scenario_s66
run_scenario scenario_s67
run_scenario scenario_s68
run_scenario scenario_s69
run_scenario scenario_s70
run_scenario scenario_s71
run_scenario scenario_s72
run_scenario scenario_s73
run_scenario scenario_s74
run_scenario scenario_s75
run_scenario scenario_s76
run_scenario scenario_s77
run_scenario scenario_s78
run_scenario scenario_s79
# S80 restarts the agent into generic mode and restores native at its end, so it
# runs last: every scenario after it would otherwise depend on that restore.
run_scenario scenario_s80
run_scenario scenario_s81
run_scenario scenario_s82
run_scenario scenario_s83
run_scenario scenario_s84
run_scenario scenario_s85
run_scenario scenario_s86
run_scenario scenario_s87
run_scenario scenario_s88

finish
