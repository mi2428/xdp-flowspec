#!/bin/sh
# Scenarios of the flowspec data-plane QA run. Sourced by qa-run.sh, which owns the
# topology, the shared helpers and the final QA_RESULT line.

ADAPTER=/app/flowspec-gobgpd
INJECT=/app/flowspec-gobgp-inject
GOBGPD=/app/gobgpd
METRICS=/app/flowspec-metrics

# The agent's tracing output wraps field names and their '=' in ANSI SGR
# sequences, so a grep that pins "field=value" never matches the raw log;
# every field-pattern grep goes through this strip first.
strip_ansi() { sed 's/[^[:print:]]\[[0-9;]*m//g' "$1" 2>/dev/null; }
SAMPLE_ID=""

# receiver in the root namespace (the netns receiver crosses into fsb)
recv_local() { "$QA" recv "$@"; }

# raw senders for the RFC 8955/8956 wire-coverage scenarios
icmp_send() { "$QA" icmp-send --dst "$B_IP" --bind "$A_IP" "$@"; }
# the ICMP receiver runs in the root namespace: the kernel's echo replies to
# requests sent at $B_IP come back to $A_IP on fs-a
icmp_recv_local() { "$QA" icmp-recv "$@"; }
tcp_send() { "$QA" tcp-send --dst "$B_IP" --bind "$A_IP" "$@"; }
# IPv6 twins of the two above: the same subcommands over IPv6 forge an ICMPv6
# or TCPv6 datagram (checksum over the IPv6 pseudo-header). The guest's ICMPv6
# echo replies come back to $A_IP6 on fs-a in the root namespace, so the
# matching receiver binds there.
icmp6_send() { "$QA" icmp-send --dst "$B_IP6" --bind "$A_IP6" "$@"; }
icmp6_recv_local() { "$QA" icmp-recv --bind "$A_IP6" "$@"; }
tcp6_send() { "$QA" tcp-send --dst "$B_IP6" --bind "$A_IP6" "$@"; }
frag_send() { "$QA" frag-send --dst "$B_IP" --bind "$A_IP" "$@"; }
# IPv6 fragment pairs, and with --mode tail the lone non-first fragment: the
# shapes the type-3 attribution direction is decided on (0.7.0 dp F1).
frag6_send() { "$QA" frag-send --dst "$B_IP6" --bind "$A_IP6" "$@"; }
raw6_send() { "$QA" raw6-send --dst "$B_IP6" --bind "$A_IP6" "$@"; }
# Hand-built L2 frames (QinQ / MPLS / PPPoE): the QA initramfs ships no
# 8021q/MPLS/PPPoE kernel module, so the parser's encapsulation coverage is
# driven by forged Ethernet frames sent raw out the hooked interface (fs-a).
forge_send() { "$QA" forge-send --iface fs-a --dst "$B_IP" --bind "$A_IP" "$@"; }

# capture a rule id from a staged (non-committing) `ctl add` output
staged_id() { printf '%s\n' "$1" | sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p'; }
# the last ICMPRECV verdict line (icmp-recv runs in the root namespace)
last_icmprecv() { sed -n 's/^\(ICMPRECV .*\)$/\1/p' "$1" | tail -1; }
# one ctl stats snapshot taken to a file -> "<dropped of rule $1> <sampled of
# rule $2>", both 0 when the row is absent. The columns follow STAT_COLUMNS
# (flowspec-ctl/src/client.rs): rule_id, matched, passed, sampled, dropped,
# marked, so sampled is the 4th field and dropped the 5th.
pair_counts() {
    awk -v a="$1" -v b="$2" '
        $1 == a { dropped = $5 }
        $1 == b { sampled = $4 }
        END { printf "%s %s\n", (dropped == "" ? 0 : dropped), (sampled == "" ? 0 : sampled) }
    ' "$3"
}

# One VRF's `ctl add`: the same contract as add_rule (the rule id on stdout,
# non-zero on rejection), with the client's answer kept in the file named by
# the second argument so a failure reason can quote it instead of hiding it.
add_rule_vrf() {
    vrf=$1
    err=$2
    out=$(ctl --vrf "$vrf" add --match "$3" --action "$4" --commit 2>&1) || {
        printf '%s\n' "$out" >"$err"
        return 1
    }
    printf '%s\n' "$out" | sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p'
}

# One IPv6 rule through `ctl add --family ipv6`: the same contract as
# add_rule (the rule id on stdout, non-zero on rejection).
add_rule6() {
    out=$(ctl add --match "$1" --action "$2" --family ipv6 --commit 2>&1) || {
        printf '%s\n' "$out" >&2
        return 1
    }
    printf '%s\n' "$out" | sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p'
}

# How many interfaces this batch attaches. A scenario that pins "one XDP
# attach per interface at startup" follows the batch's own attach list instead
# of hard-coding the 0.5.0 single-interface count.
# shellcheck disable=SC2086
agent_iface_count() { printf '%s\n' $AGENT_IFACES | grep -c '^--iface$'; }

# Stop the running agent and start a fresh process on the same pinned maps.
# A scenario that needs different daemon flags uses this; the restart itself is
# what the pinning scenario (S36) verifies, so the helpers stay separate.
restart_agent() {
    kill "$AGENT_PID" 2>/dev/null
    wait "$AGENT_PID" 2>/dev/null
    start_agent "$@"
}

# --- containment walk observation ------------------------------------------
# The shipped entry runs the containment walk for every packet, so the Phase B
# scenarios (S44-S47) have to say which branch a packet took: the capped
# candidate walk, or the whole-or-nothing fallback into the shipped tier chain.
# By construction both branches agree on the verdict, so a verdict cannot tell
# them apart; the counters the entry advances per packet are the observation.
# flowspecctl's stats table carries only the per-rule rows, so these come from
# the metrics endpoint S38 already drives. Row order is
# flowspec-common/src/fib.rs: capped, fallbacks, then the candidate total.
METRICS_PID=""

start_metrics() {
    # The batch-wide VRF table, the same one the agent runs with: the exporter
    # polls every instance the table names, and the `default`-only shape this
    # used to start with could not tell a regression that dropped named VRFs
    # from an intentional single-instance deployment (0.7.0 test F5).
    "$METRICS" --listen 127.0.0.1:9106 --socket "$SOCK" --poll-secs 1 \
        --vrf-table /tmp/qa-vrf.json >/tmp/contain-metrics.log 2>&1 &
    METRICS_PID=$!
    tries=0
    while [ "$tries" -lt 15 ]; do
        if wget -q -O /tmp/contain-metrics.txt http://127.0.0.1:9106/metrics 2>/dev/null &&
            grep -q '^flowspec_agent_up 1$' /tmp/contain-metrics.txt; then
            return 0
        fi
        kill -0 "$METRICS_PID" 2>/dev/null || return 1
        tries=$((tries + 1))
        sleep 1
    done
    return 1
}

stop_metrics() {
    [ -n "$METRICS_PID" ] || return 0
    kill "$METRICS_PID" 2>/dev/null
    wait "$METRICS_PID" 2>/dev/null
    METRICS_PID=""
}

# The value of one series for the `default` VRF out of a scrape file. Phase C
# gives every rule and containment series a vrf label that is always emitted
# (decisions 8.2-8.4), and every containment scenario here drives the
# `default` instance only, so the blue instance's counters (S48/S49 traffic)
# must never be read here.
metric_default() { # <scrape> <metric>
    awk -v name="$2" '
        index($1, name "{") == 1 && index($1, "vrf=\"default\"") { print $2; exit }
    ' "$1"
}

# The value of one per-rule series for the `default` VRF, in either label
# order.
metric_rule_default() { # <scrape> <metric> <rule-id>
    awk -v name="$2" -v id="$3" '
        index($1, name "{") == 1 && index($1, "vrf=\"default\"") &&
            index($1, "rule_id=\"" id "\"") { print $2; exit }
    ' "$1"
}

# The value of one per-rule series for one VRF, in either label order.
metric_rule_vrf() { # <scrape> <metric> <vrf> <rule-id>
    awk -v name="$2" -v vrf="$3" -v id="$4" '
        index($1, name "{") == 1 && index($1, "vrf=\"" vrf "\"") &&
            index($1, "rule_id=\"" id "\"") { print $2; exit }
    ' "$1"
}

# one scrape as "<capped> <fallbacks> <candidates>"; nothing until the endpoint
# has served the containment series
contain_counters() {
    wget -q -O /tmp/contain-metrics.txt http://127.0.0.1:9106/metrics 2>/dev/null || return 1
    capped=$(metric_default /tmp/contain-metrics.txt flowspec_contain_capped_packets)
    fallbacks=$(metric_default /tmp/contain-metrics.txt flowspec_contain_fallback_packets)
    candidates=$(metric_default /tmp/contain-metrics.txt flowspec_contain_candidate_total)
    if [ -z "$capped" ] || [ -z "$fallbacks" ] || [ -z "$candidates" ]; then
        return 1
    fi
    printf '%s %s %s\n' "$capped" "$fallbacks" "$candidates"
}

# one field of a "<capped> <fallbacks> <candidates>" triple
counter_at() { printf '%s\n' "$1" | cut -d' ' -f"$2"; }

# the capped+fallbacks sum of a triple: every counted packet took one branch
branch_total() { echo $(($(counter_at "$1" 1) + $(counter_at "$1" 2))); }

# The three deltas between two "<capped> <fallbacks> <candidates>" triples, in
# the same order, or "missing missing missing" when the advance never arrived:
# one line per shape, so a scenario compares each branch against its own count.
contain_deltas() {
    if [ -z "$1" ] || [ -z "$2" ]; then
        printf 'missing missing missing\n'
        return 1
    fi
    printf '%s %s %s\n' \
        "$(($(counter_at "$2" 1) - $(counter_at "$1" 1)))" \
        "$(($(counter_at "$2" 2) - $(counter_at "$1" 2)))" \
        "$(($(counter_at "$2" 3) - $(counter_at "$1" 3)))"
}

# Wait until capped+fallbacks has advanced by at least $1 over $2, then print
# the triple: the metrics poll is one second, so a scrape can trail the traffic.
contain_advance() {
    want=$1
    base=$2
    tries=0
    triple=""
    while [ "$tries" -lt 10 ]; do
        triple=$(contain_counters) || triple=""
        if [ -n "$triple" ] && [ "$(branch_total "$triple")" -ge $((base + want)) ]; then
            printf '%s\n' "$triple"
            return 0
        fi
        tries=$((tries + 1))
        sleep 1
    done
    [ -n "$triple" ] && printf '%s\n' "$triple"
    return 1
}

scenario_s3() {
    name="S3 discard"
    discard_match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]'
    id=$(add_rule "$discard_match" '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the discard rule"
        return
    }
    if [ -z "$id" ]; then
        fail "$name" "the agent returned no rule id"
        return
    fi

    recv_in_netns --port 9999 --timeout 3 --expect 0 >/tmp/s3-dropped.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 9999 --count 50 >/tmp/s3-send-dropped.log 2>&1
    if wait "$recv_pid"; then phase1=ok; else phase1=bad; fi
    dropped=$(rule_stat "$id" 5)

    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    recv_in_netns --port 9999 --timeout 3 --expect 50 >/tmp/s3-passed.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 9999 --count 50 >/tmp/s3-send-passed.log 2>&1
    if wait "$recv_pid"; then phase2=ok; else phase2=bad; fi

    reason=""
    [ "$phase1" = ok ] || reason="$reason discard-phase-leaked:$(last_recv /tmp/s3-dropped.log)"
    case "$dropped" in
    '' | 0) reason="$reason dropped=$dropped" ;;
    esac
    [ "$phase2" = ok ] || reason="$reason pass-phase-lost:$(last_recv /tmp/s3-passed.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s4() {
    name="S4 atomic"
    commits_before=$(log_count 'commit: published the staged rule set' "$AGENT_LOG")

    recv_in_netns --port 7000 --timeout 15 --expect 1000 >/tmp/s4-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7000 --count 1000 --pps 100 >/tmp/s4-send.log 2>&1 &
    send_pid=$!

    sleep 1
    SAMPLE_ID=$(add_rule '[{"type":"src-prefix","addr":"'"$A_IP"'","prefix_len":32}]' \
        '[{"kind":"traffic-action","sample":true,"terminal":false}]') || SAMPLE_ID=""
    sleep 1
    port_id=$(add_rule '[{"type":"dst-port","op":"eq","value":7001}]' '[{"kind":"discard"}]') || port_id=""

    wait "$send_pid"
    if wait "$recv_pid"; then received=ok; else received=bad; fi

    commits_after=$(log_count 'commit: published the staged rule set' "$AGENT_LOG")
    commits=$((commits_after - commits_before))
    attaches=$(log_count 'xdp program attached' "$AGENT_LOG")

    reason=""
    [ -n "$SAMPLE_ID" ] || reason="$reason sample-rule-rejected"
    [ -n "$port_id" ] || reason="$reason port-rule-rejected"
    [ "$received" = ok ] || reason="$reason delivery-gap:$(last_recv /tmp/s4-recv.log)"
    [ "$commits" -ge 2 ] || reason="$reason commits=$commits"
    [ "$attaches" -eq "$(agent_iface_count)" ] ||
        reason="$reason xdp-attaches=$attaches-want=$(agent_iface_count)-one-per-attach-interface"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s5c() {
    name="S5c sample"
    if [ -z "$SAMPLE_ID" ]; then
        fail "$name" "the S4 sample rule was never installed"
        return
    fi
    sampled=$(rule_stat "$SAMPLE_ID" 4)
    if [ -n "$sampled" ] && [ "$sampled" -gt 0 ]; then
        pass "$name"
    else
        fail "$name" "sampled=$sampled"
    fi
}

cleanup_s4_rules() {
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
}

scenario_s5() {
    name="S5 rate"
    id=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]' \
        '[{"kind":"rate-limit","bytes_per_sec":2000.0}]') || {
        fail "$name" "the agent rejected the rate rule"
        return
    }
    if [ -z "$id" ]; then
        fail "$name" "the agent returned no rule id"
        return
    fi

    recv_in_netns --port 9999 --timeout 4 >/tmp/s5-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 9999 --count 200 --size 1000 --pps 100 >/tmp/s5-send.log 2>&1
    wait "$recv_pid"
    received=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s5-recv.log)

    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    if [ -n "$received" ] && [ "$received" -gt 0 ] && [ "$received" -lt 120 ]; then
        pass "$name"
    else
        fail "$name" "received=$received $(last_recv /tmp/s5-recv.log)"
    fi
}

scenario_s5b() {
    name="S5b mark"
    id=$(add_rule '[{"type":"src-prefix","addr":"'"$A_IP"'","prefix_len":32}]' \
        '[{"kind":"mark","dscp":46}]') || {
        fail "$name" "the agent rejected the mark rule"
        return
    }
    if [ -z "$id" ]; then
        fail "$name" "the agent returned no rule id"
        return
    fi

    recv_in_netns --port 9999 --timeout 3 >/tmp/s5b-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 9999 --count 10 >/tmp/s5b-send.log 2>&1
    wait "$recv_pid"
    tos=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=\(0x[0-9a-f][0-9a-f]\) .*/\1/p' /tmp/s5b-recv.log)

    if [ "$tos" = "0xb8" ]; then
        pass "$name"
    else
        fail "$name" "tos_first=$tos $(last_recv /tmp/s5b-recv.log)"
    fi
}

scenario_s6() {
    name="S6 validation"
    # The battery needs a positive control: a malformed frame must be refused by
    # the same agent that accepts a well-formed one, and the refusal has to name
    # the reason. Without both, a dead agent passes the whole battery - a
    # connection error matches the error branch and a failed dump counts as 0.
    good=$(ctl add-nlri --nlri 060120c0a86402 --commit 2>/tmp/s6-good.err |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    shown=0
    if [ -n "$good" ]; then
        shown=$(ctl dump 2>/dev/null | grep -c "\"$B_IP\"")
    fi
    ctl del "${good:-0}" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    before=$(dump_count)
    out=$(ctl add-nlri --nlri deadbeef 2>&1)
    status=$?
    after=$(dump_count)

    reason=""
    [ -n "$good" ] || reason="$reason positive-control-rejected:[$(cat /tmp/s6-good.err 2>/dev/null)]"
    [ "$shown" = 1 ] || reason="$reason positive-control-not-in-dump=$shown"
    if [ -z "$before" ] || [ -z "$after" ]; then
        reason="$reason dump-unreadable"
    fi
    [ "$status" -ne 0 ] || reason="$reason add-nlri-accepted-the-malformed-frame"
    case "$out" in
    *"error: invalid_rule"*) ;;
    *) reason="$reason refusal-did-not-name-invalid_rule:[$out]" ;;
    esac
    [ "$before" = "$after" ] || reason="$reason dump-count-changed:$before->$after"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s9() {
    name="S9 v6-discard"
    # A /32 IPv6 prefix (the network address, host bits clear) deliberately:
    # the rule family must come from the NLRI family, not from the prefix
    # length — a length-based inference would read this rule as IPv4 and the
    # discard phase would leak.
    discard_match='[{"type":"dst-prefix","addr":"'"$B_NET6"'","prefix_len":32}]'
    id=$(add_rule "$discard_match" '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the v6 discard rule"
        return
    }
    if [ -z "$id" ]; then
        fail "$name" "the agent returned no rule id"
        return
    fi

    "$IP" netns exec "$NETNS" "$QA" recv --bind "$B_IP6" --port 9900 --timeout 3 --expect 0 >/tmp/s9-dropped.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" send --dst "$B_IP6" --bind "$A_IP6" --port 9900 --count 50 >/tmp/s9-send-dropped.log 2>&1
    if wait "$recv_pid"; then phase1=ok; else phase1=bad; fi

    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    "$IP" netns exec "$NETNS" "$QA" recv --bind "$B_IP6" --port 9900 --timeout 3 --expect 50 >/tmp/s9-passed.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" send --dst "$B_IP6" --bind "$A_IP6" --port 9900 --count 50 >/tmp/s9-send-passed.log 2>&1
    if wait "$recv_pid"; then phase2=ok; else phase2=bad; fi

    reason=""
    [ "$phase1" = ok ] || reason="$reason discard-phase-leaked:$(last_recv /tmp/s9-dropped.log)"
    [ "$phase2" = ok ] || reason="$reason pass-phase-lost:$(last_recv /tmp/s9-passed.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s10() {
    name="S10 ingress-sample-single-charge"
    # Traffic from fsb into fs-a crosses the XDP ingress hook; the sample
    # counter must advance exactly once per packet. A TC ingress hook (or
    # any double application) would report twice the count.
    sample_match='[{"type":"src-prefix","addr":"'"$B_IP"'","prefix_len":32}]'
    id=$(add_rule "$sample_match" '[{"kind":"traffic-action","sample":true,"terminal":false}]') || {
        fail "$name" "the agent rejected the sample rule"
        return
    }
    if [ -z "$id" ]; then
        fail "$name" "the agent returned no rule id"
        return
    fi

    recv_local --bind "$A_IP" --port 7200 --timeout 3 --expect 50 >/tmp/s10-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$IP" netns exec "$NETNS" "$QA" send --dst "$A_IP" --bind "$B_IP" --port 7200 --count 50 --pps 100 >/tmp/s10-send.log 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    sampled=$(rule_stat "$id" 4)

    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$delivered" = ok ] || reason="$reason delivery-gap:$(last_recv /tmp/s10-recv.log)"
    [ "$sampled" = 50 ] || reason="$reason sampled=$sampled want-exactly-50 (double application would report 100)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s11() {
    name="S11 redirect"
    # Redirect the dst-B_IP flow to fs-c: the datagrams then enter fsb via
    # fs-d, which the in_ifindex of the first received datagram proves. The
    # natural path (fs-b) would show fs-b's ifindex instead.
    if [ -z "$FS_C_IFINDEX" ] || [ -z "$FS_D_IFINDEX" ]; then
        fail "$name" "fs-c/fs-d ifindex unavailable (fs-c=[$FS_C_IFINDEX] fs-d=[$FS_D_IFINDEX])"
        return
    fi
    redirect_match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]'
    id=$(add_rule "$redirect_match" \
        "[{\"kind\":\"redirect\",\"redirect_id\":1,\"ifindex\":$FS_C_IFINDEX}]") || {
        fail "$name" "the agent rejected the redirect rule"
        return
    }
    if [ -z "$id" ]; then
        fail "$name" "the agent returned no rule id"
        return
    fi

    "$IP" netns exec "$NETNS" "$QA" recv --bind "$B_IP" --port 9901 --timeout 3 --expect 50 >/tmp/s11-redirected.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" send --dst "$B_IP" --bind "$A_IP" --port 9901 --count 50 >/tmp/s11-send.log 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    arrived_on=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=[^ ]* tos_set=[^ ]* in_ifindex=\([0-9]*\).*/\1/p' /tmp/s11-redirected.log)

    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$delivered" = ok ] || reason="$reason redirect-lost:$(last_recv /tmp/s11-redirected.log)"
    [ "$arrived_on" = "$FS_D_IFINDEX" ] || reason="$reason arrived-on=$arrived_on want=$FS_D_IFINDEX (REDIR map not applied?)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s12() {
    name="S12 validation-battery"
    before=$(dump_count)
    reason=""
    # The positive control: the same agent must accept a well-formed rule
    # between these refusals, so a dead agent cannot pass the battery.
    good=$(ctl add --match '[{"type":"dst-prefix","addr":"192.0.2.14","prefix_len":32}]' \
        --action '[{"kind":"discard"}]' 2>/tmp/s12-good.err |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    [ -n "$good" ] || reason="$reason positive-control-rejected:[$(cat /tmp/s12-good.err 2>/dev/null)]"
    ctl del "${good:-0}" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    # unknown component type 0x63
    ctl add-nlri --nlri 634005 >/tmp/s12-1.log 2>&1 && reason="$reason unknown-type-accepted"
    # duplicate component type (IP protocol twice)
    ctl add-nlri --nlri 038106038111 >/tmp/s12-2.log 2>&1 && reason="$reason duplicate-type-accepted"
    # IPv6 prefix offset (0x80) exceeds the length (0x40)
    ctl add-nlri --nlri 01408000 --family ipv6 >/tmp/s12-3.log 2>&1 && reason="$reason offset-over-len-accepted"
    # five components exceed the FIB component budget
    ctl add-nlri --nlri 03810604811905811b06811b0b812e >/tmp/s12-4.log 2>&1 && reason="$reason five-components-accepted"
    # a prefix slot plus four pairs exceeds the flattened-slot budget
    ctl add --match '[{"type":"dst-prefix","addr":"192.0.2.0","prefix_len":24},{"type":"port","pairs":[{"op":"eq","value":1},{"op":"eq","value":2},{"op":"eq","value":3},{"op":"eq","value":4}]}]' \
        --action '[{"kind":"discard"}]' >/tmp/s12-5.log 2>&1 && reason="$reason five-slots-accepted"
    # RFC 8955 7.4: a redirect target carries no local interface. Since the
    # route-target table landed (073bc4b) an ifindex-less redirect is accepted
    # at staging and resolves at commit; with no --redirect-table the commit
    # must skip it instead of publishing a redirect to a guessed link.
    ctl add --match '[{"type":"dst-prefix","addr":"192.0.2.4","prefix_len":32}]' \
        --action '[{"kind":"redirect","redirect_id":1}]' >/tmp/s12-7.log 2>&1 || reason="$reason ifindexless-redirect-refused-at-staging"
    ctl commit >/dev/null 2>&1
    # The unresolved redirect must not reach the data plane, and must still be
    # visible: the dump holds the published set under `rules` and the pending
    # ones under `staged`, so the rule has to be in the second and not the first.
    ctl dump >/tmp/s12-dump.txt 2>/dev/null
    pending_published=$(sed -n '1,/^staged:$/p' /tmp/s12-dump.txt | grep -c '"redirect_id": 1' || true)
    [ "$pending_published" = 0 ] || reason="$reason unresolved-redirect-published"
    pending_staged=$(sed -n '/^staged:$/,$p' /tmp/s12-dump.txt | grep -c '"redirect_id": 1' || true)
    [ "$pending_staged" = 1 ] || reason="$reason unresolved-redirect-not-visible-as-staged"
    # a DSCP value above 63 cannot be encoded
    ctl add --match '[{"type":"dst-prefix","addr":"192.0.2.5","prefix_len":32}]' \
        --action '[{"kind":"mark","dscp":64}]' >/tmp/s12-8.log 2>&1 && reason="$reason dscp-64-accepted"
    # a component-less rule would match every packet
    ctl add --match '[]' --action '[{"kind":"discard"}]' >/tmp/s12-9.log 2>&1 && reason="$reason empty-match-accepted"
    # The flow label is IPv6-only (RFC 8956 §3.7), but the family must be
    # pinned to ipv4 for that rule to be rejected: detect_family
    # (crates/flowspec-agent/src/convert/mod.rs) infers IPv6 from a
    # flow-label component, so without --family this same rule installs as a
    # legitimate IPv6 rule and the rejection never runs (the sub-test used to
    # fail against the correct inference). With --family ipv4,
    # validate_type_family (convert/component.rs) refuses it.
    ctl add --family ipv4 --match '[{"type":"flow-label","op":"eq","value":5}]' --action '[{"kind":"discard"}]' >/tmp/s12-10.log 2>&1 && reason="$reason v4-flow-label-accepted"
    # a rate below 1 B/s decodes to discard on the data plane and is refused
    ctl add --match '[{"type":"dst-prefix","addr":"192.0.2.6","prefix_len":32}]' \
        --action '[{"kind":"rate-limit","bytes_per_sec":0.5}]' >/tmp/s12-11.log 2>&1 && reason="$reason sub-byte-rate-accepted"
    # a numeric component without a value would silently compare against 0
    ctl add --match '[{"type":"packet-length","op":"gte"}]' --action '[{"kind":"discard"}]' >/tmp/s12-12.log 2>&1 && reason="$reason valueless-numeric-accepted"
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    after=$(dump_count)

    # Every refusal above is a validation refusal, so the code is
    # `invalid_rule`. Accepting any stderr let a dead agent's connection error
    # (or any other failure) read as "the agent refused it correctly".
    for log in /tmp/s12-1.log /tmp/s12-2.log /tmp/s12-3.log /tmp/s12-4.log \
        /tmp/s12-5.log /tmp/s12-8.log /tmp/s12-9.log /tmp/s12-10.log \
        /tmp/s12-11.log /tmp/s12-12.log; do
        case "$(cat "$log" 2>/dev/null)" in
        *"error: invalid_rule"*) ;;
        *) reason="$reason $log-not-refused-as-invalid_rule:[$(cat "$log" 2>/dev/null)]" ;;
        esac
    done

    [ "$before" = "$after" ] || reason="$reason dump-count-changed:$before->$after"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

write_gobgpd_conf() {
    cat >/tmp/gobgpd.conf <<'EOF'
[global.config]
  as = 65001
  router-id = "192.168.100.1"
  port = 179

[[global.afi-safis]]
  [global.afi-safis.config]
    afi-safi-name = "ipv4-flowspec"
EOF
}

scenario_s7() {
    name="S7 gobgp"
    write_gobgpd_conf
    "$GOBGPD" -f /tmp/gobgpd.conf --api-hosts 127.0.0.1:50051 --pprof-disable \
        --metrics-path= >/tmp/gobgpd.log 2>&1 &
    gobgpd_pid=$!

    ready=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        if "$INJECT" --gobgp 127.0.0.1:50051 --family v4 list >/tmp/s7-list.log 2>&1; then
            ready=yes
            break
        fi
        kill -0 "$gobgpd_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    if [ "$ready" != yes ]; then
        fail "$name" "the gobgpd API never answered: $(tail -1 /tmp/gobgpd.log)"
        return
    fi

    # S7 pins the inject --agent install path with no adapter running: with
    # both writers up they raced the same NLRI and the loser hit the agent's
    # duplicate-rule rejection (the 1-of-3 flaky the gate review's B1 cites).
    # S31 owns the adapter install path.
    "$INJECT" --gobgp 127.0.0.1:50051 --family v4 add \
        --nlri 060120c0a86402 --action '[{"kind":"discard"}]' --agent "$SOCK" \
        >/tmp/s7-inject.log 2>&1
    injected=$?

    shown=no
    tries=0
    while [ "$tries" -lt 8 ]; do
        if ctl dump 2>/dev/null | grep -q "\"$B_IP\""; then
            shown=yes
            break
        fi
        tries=$((tries + 1))
        sleep 1
    done

    recv_in_netns --port 9999 --timeout 3 --expect 0 >/tmp/s7-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 9999 --count 50 >/tmp/s7-send.log 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi

    reason=""
    [ "$injected" -eq 0 ] || reason="$reason inject-failed:$(tail -1 /tmp/s7-inject.log)"
    [ "$shown" = yes ] || reason="$reason injected-rule-missing-from-dump"
    [ "$delivered" = ok ] || reason="$reason discard-not-applied:$(last_recv /tmp/s7-recv.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
    # Later scenarios start from a clean table: the injected discard rule is
    # flushed here, and no adapter runs in S7 to re-sync it; S31 starts its
    # own adapter on a fresh gobgpd.
    kill "$gobgpd_pid" 2>/dev/null
    wait "$gobgpd_pid" 2>/dev/null
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
}

scenario_s8() {
    name="S8 mark-options"
    # A raw IPv4 datagram carrying IP options (IHL=6) must still be marked
    # and leave the data plane with a checksum recomputed over the optioned
    # header: the receiving kernel drops bad IP checksums, so delivery with
    # the marked TOS byte is the proof.
    id=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]' \
        '[{"kind":"mark","dscp":46}]') || {
        fail "$name" "the agent rejected the mark rule"
        return
    }
    recv_in_netns --port 7100 --timeout 3 >/tmp/s8-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" raw-send --dst "$B_IP" --bind "$A_IP" --port 7100 --count 10 --pps 50 \
        >/tmp/s8-send.log 2>&1
    wait "$recv_pid"
    tos=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=\(0x[0-9a-f][0-9a-f]\) .*/\1/p' /tmp/s8-recv.log)
    count=$(sed -n 's/^RECV count=\([0-9][0-9]*\).*/\1/p' /tmp/s8-recv.log)
    if [ "$tos" = "0xb8" ] && [ "${count:-0}" -ge 1 ]; then
        pass "$name"
    else
        fail "$name" "tos_first=$tos count=$count $(last_recv /tmp/s8-recv.log)"
    fi
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
}

# --- S13-S31: RFC 8955/8956 wire coverage and audit regressions (QA-hardening wave) ---

scenario_s13() {
    name="S13 ip-protocol"
    id=$(add_rule '[{"type":"ip-protocol","op":"eq","value":17}]' '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the ip-protocol rule"
        return
    }
    recv_in_netns --port 7301 --timeout 3 --expect 0 >/tmp/s13-dropped.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7301 --count 50 >/tmp/s13-send.log 2>&1
    wait "$recv_pid"
    dropped=ok
    counter=$(rule_stat "$id" 5)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    id2=$(add_rule '[{"type":"ip-protocol","op":"eq","value":6}]' '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the tcp ip-protocol rule"
        return
    }
    recv_in_netns --port 7301 --timeout 3 --expect 50 >/tmp/s13-passed.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7301 --count 50 >/dev/null 2>&1
    if wait "$recv_pid"; then passed=ok; else passed=bad; fi
    ctl del "$id2" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$dropped" = ok ] || reason="$reason udp-leaked:$(last_recv /tmp/s13-dropped.log)"
    case "$counter" in
    '' | 0) reason="$reason dropped-counter=$counter" ;;
    esac
    [ "$passed" = ok ] || reason="$reason tcp-rule-hit-udp:$(last_recv /tmp/s13-passed.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s14() {
    name="S14 dst-port-and-range"
    # RFC 8955 section 4.2.1: a range is two pairs where the second carries
    # the AND bit. Wire bytes for dst-port {gte 7350} AND {lte 7360}:
    # type 05, op 13 (gt|eq, 2 octets) 1cb6, op d5 (END|AND|lt|eq, 2 octets) 1cc0.
    id=$(ctl add-nlri --nlri 0705131cb6d51cc0 --family ipv4 --action '[{"kind":"discard"}]' --commit 2>/dev/null | sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    if [ -z "$id" ]; then
        fail "$name" "the agent rejected the AND-bit range NLRI"
        return
    fi
    recv_in_netns --port 7350 --timeout 3 --expect 0 >/tmp/s14-in.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7350 --count 50 --pps 100 >/dev/null 2>&1
    send_flow --port 7350 --count 0 >/dev/null 2>&1
    wait "$recv_pid"
    in_dropped=$(rule_stat "$id" 5)
    # 7390 is outside the range: the same rule must pass it
    recv_in_netns --port 7390 --timeout 3 --expect 50 >/tmp/s14-out.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7390 --count 50 >/dev/null 2>&1
    if wait "$recv_pid"; then outside=ok; else outside=bad; fi
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    case "$in_dropped" in
    '' | 0) reason="$reason in-range-dropped=$in_dropped (AND bit not enforced?)" ;;
    esac
    [ "$outside" = ok ] || reason="$reason out-range-hit:$(last_recv /tmp/s14-out.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s15() {
    name="S15 src-port"
    id=$(add_rule '[{"type":"src-port","op":"eq","value":65000}]' '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the src-port rule"
        return
    }
    recv_in_netns --port 7310 --timeout 3 --expect 0 >/tmp/s15-drop.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" raw-send --dst "$B_IP" --bind "$A_IP" --port 7310 --count 20 --pps 100 >/tmp/s15-send.log 2>&1
    wait "$recv_pid"
    dropped=$(rule_stat "$id" 5)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    id2=$(add_rule '[{"type":"src-port","op":"eq","value":64999}]' '[{"kind":"discard"}]') || id2=""
    recv_in_netns --port 7310 --timeout 3 --expect 20 >/tmp/s15-pass.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" raw-send --dst "$B_IP" --bind "$A_IP" --port 7310 --count 20 --pps 100 >/dev/null 2>&1
    if wait "$recv_pid"; then passed=ok; else passed=bad; fi
    ctl del "$id2" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    case "$dropped" in
    '' | 0) reason="$reason dropped=$dropped" ;;
    esac
    [ "$passed" = ok ] || reason="$reason wrong-src-port-rule-hit:$(last_recv /tmp/s15-pass.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s16() {
    name="S16 port-src-or-dst"
    id=$(add_rule '[{"type":"port","pairs":[{"op":"eq","value":65000},{"op":"eq","value":7311}]}]' '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the port rule"
        return
    }
    recv_in_netns --port 7311 --timeout 3 --expect 0 >/tmp/s16a.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" raw-send --dst "$B_IP" --bind "$A_IP" --port 7311 --count 20 --pps 100 >/dev/null 2>&1
    wait "$recv_pid"
    leg1=$(rule_stat "$id" 5)
    # an ephemeral source port and an unlisted destination must pass
    recv_in_netns --port 7312 --timeout 3 --expect 20 >/tmp/s16b.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7312 --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then leg2=ok; else leg2=bad; fi
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    case "$leg1" in
    '' | 0) reason="$reason listed-dst-dropped=$leg1" ;;
    esac
    [ "$leg2" = ok ] || reason="$reason unlisted-flow-hit:$(last_recv /tmp/s16b.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s17() {
    name="S17 icmp-type-code"
    "$QA" icmp-recv --bind "$A_IP" --timeout 4 --expect 10 >/tmp/s17-base.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" icmp-send --dst "$B_IP" --bind "$A_IP" --type 8 --count 10 >/dev/null 2>&1
    if wait "$recv_pid"; then base=ok; else base=bad; fi

    id=$(add_rule '[{"type":"icmp-type","op":"eq","value":8}]' '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the icmp-type rule"
        return
    }
    "$QA" icmp-recv --bind "$A_IP" --timeout 4 --expect 0 >/tmp/s17-drop.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" icmp-send --dst "$B_IP" --bind "$A_IP" --type 8 --count 10 >/dev/null 2>&1
    if wait "$recv_pid"; then drop=ok; else drop=bad; fi
    dropped=$(rule_stat "$id" 5)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    id2=$(add_rule '[{"type":"icmp-code","op":"eq","value":7}]' '[{"kind":"discard"}]') || id2=""
    "$QA" icmp-recv --bind "$A_IP" --timeout 4 --expect 10 >/tmp/s17-code.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" icmp-send --dst "$B_IP" --bind "$A_IP" --type 8 --code 0 --count 10 >/dev/null 2>&1
    if wait "$recv_pid"; then code=ok; else code=bad; fi
    ctl del "$id2" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$base" = ok ] || reason="$reason echo-replies-lost:$(cat /tmp/s17-base.log 2>/dev/null | tail -1)"
    [ "$drop" = ok ] || reason="$reason echo-request-leaked:$(cat /tmp/s17-drop.log 2>/dev/null | tail -1)"
    case "$dropped" in
    '' | 0) reason="$reason dropped=$dropped" ;;
    esac
    [ "$code" = ok ] || reason="$reason code7-rule-hit-code0:$(cat /tmp/s17-code.log 2>/dev/null | tail -1)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s18() {
    name="S18 tcp-flags"
    id=$(add_rule '[{"type":"tcp-flags","op":"match","mask":2}]' '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the tcp-flags rule"
        return
    }
    "$QA" tcp-send --dst "$B_IP" --bind "$A_IP" --port 7320 --flags 0x02 --count 20 --pps 100 >/tmp/s18-syn.log 2>&1
    dropped=$(rule_stat "$id" 5)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    # RFC 8955 section 4.2.1.2: an all-of mask of SYN|ACK (18) must match
    # neither the SYN packets (0x02), the ACK packets (0x10), nor the
    # kernel's RST|ACK replies (0x14 & 0x12 = 0x10): matched==0 under the
    # same rule, while phase 1 proved mask 0x02 matches the SYNs exactly.
    id2=$(add_rule '[{"type":"tcp-flags","op":"match","mask":18}]' '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the SYN|ACK mask rule"
        return
    }
    "$QA" tcp-send --dst "$B_IP" --bind "$A_IP" --port 7320 --flags 0x02 --count 10 --pps 100 >/dev/null 2>&1
    "$QA" tcp-send --dst "$B_IP" --bind "$A_IP" --port 7320 --flags 0x10 --count 10 --pps 100 >/dev/null 2>&1
    matched2=$(rule_stat "$id2" 2)
    dropped2=$(rule_stat "$id2" 5)
    ctl del "$id2" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    case "$dropped" in
    '' | 0) reason="$reason syn-dropped=$dropped" ;;
    esac
    case "$matched2" in
    0) ;;
    '') reason="$reason mask12-matched-unreadable" ;;
    *) reason="$reason mask12-matched=$matched2 (flags mask not discriminated?)" ;;
    esac
    case "$dropped2" in
    0) ;;
    '') reason="$reason mask12-dropped-unreadable" ;;
    *) reason="$reason mask12-dropped=$dropped2" ;;
    esac
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s19() {
    name="S19 fragment-reassembly"
    id=$(add_rule '[{"type":"fragment","op":"match","mask":2}]' '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the fragment rule"
        return
    }
    recv_in_netns --port 7330 --timeout 3 --expect 0 >/tmp/s19-drop.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" frag-send --dst "$B_IP" --bind "$A_IP" --port 7330 --count 10 --pps 50 >/tmp/s19-send.log 2>&1
    if wait "$recv_pid"; then drop=ok; else drop=bad; fi
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    recv_in_netns --port 7330 --timeout 4 --expect 10 >/tmp/s19-pass.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" frag-send --dst "$B_IP" --bind "$A_IP" --port 7330 --count 10 --pps 50 >/dev/null 2>&1
    if wait "$recv_pid"; then pass2=ok; else pass2=bad; fi

    reason=""
    [ "$drop" = ok ] || reason="$reason fragments-leaked:$(last_recv /tmp/s19-drop.log)"
    [ "$pass2" = ok ] || reason="$reason reassembly-lost:$(last_recv /tmp/s19-pass.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s20() {
    name="S20 packet-length"
    id=$(add_rule '[{"type":"packet-length","op":"gte","value":1000}]' '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the packet-length rule"
        return
    }
    recv_in_netns --port 7340 --timeout 3 --expect 0 >/tmp/s20-big.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7340 --count 50 --size 1400 --pps 100 >/dev/null 2>&1
    if wait "$recv_pid"; then big=ok; else big=bad; fi
    # small datagrams must pass under the SAME rule
    recv_in_netns --port 7340 --timeout 3 --expect 50 >/tmp/s20-small.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7340 --count 50 --size 64 --pps 100 >/dev/null 2>&1
    if wait "$recv_pid"; then small=ok; else small=bad; fi
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$big" = ok ] || reason="$reason big-leaked:$(last_recv /tmp/s20-big.log)"
    [ "$small" = ok ] || reason="$reason small-hit:$(last_recv /tmp/s20-small.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s21() {
    name="S21 dscp-match"
    id=$(add_rule '[{"type":"dscp","op":"eq","value":46}]' '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the dscp rule"
        return
    }
    recv_in_netns --port 7341 --timeout 3 --expect 0 >/tmp/s21-ef.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7341 --count 50 --tos 0xb8 --pps 100 >/dev/null 2>&1
    if wait "$recv_pid"; then ef=ok; else ef=bad; fi
    # default-tos traffic must pass under the same rule
    recv_in_netns --port 7341 --timeout 3 --expect 50 >/tmp/s21-def.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7341 --count 50 --pps 100 >/dev/null 2>&1
    if wait "$recv_pid"; then def=ok; else def=bad; fi
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$ef" = ok ] || reason="$reason ef-leaked:$(last_recv /tmp/s21-ef.log)"
    [ "$def" = ok ] || reason="$reason default-hit:$(last_recv /tmp/s21-def.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s22() {
    name="S22 terminal-sample-order"
    # RFC 8955 section 7.3: evaluation stops at a rule whose terminal bit is
    # CLEAR and continues past one with the bit SET (S52 covers the walk that
    # continues past a T-set rule). The sample rule therefore states both flags
    # in one action list, in that order: the sample collects the packet and the
    # traffic-action with the CLEAR bit ends the walk at this rule. A second rule
    # on this match is refused as conflicting_action (RFC 8955 §5.1 has no
    # precedence between two rules with the same components), so what the
    # scenario can witness is the delivery of the matched flow and the sample
    # count of the one rule; the second add below pins the refusal, which is
    # what now keeps a discard off this match.
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]'
    id=$(add_rule "$match" '[{"kind":"traffic-action","sample":true},{"kind":"traffic-action","terminal":false}]') || id=""
    id_behind=$(add_rule "$match" '[{"kind":"discard"}]' 2>/tmp/s22-conflict.err) || id_behind=""
    if [ -z "$id" ] || [ -n "$id_behind" ]; then
        ctl flush >/dev/null 2>&1
        ctl commit >/dev/null 2>&1
        fail "$name" "sample=${id:-none} discard=${id_behind:-none} (the sample rule must stage, the discard on its match must not)"
        return
    fi
    offered=50
    recv_in_netns --port 7342 --timeout 3 --expect "$offered" >/tmp/s22-live.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7342 --count "$offered" >/dev/null 2>&1
    if wait "$recv_pid"; then live=ok; else live=bad; fi
    matched=$(rule_stat "$id" 2)
    sampled=$(rule_stat "$id" 4)
    conflict=$(cat /tmp/s22-conflict.err 2>/dev/null)
    hint "S22 counters: matched=${matched:-0} sampled=${sampled:-0} refusal=[$conflict]"
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    matched=${matched:-0}
    sampled=${sampled:-0}

    reason=""
    [ "$live" = ok ] || reason="$reason delivered-nothing:$(last_recv /tmp/s22-live.log)"
    [ -n "$id_behind" ] && reason="$reason same-match-discard-accepted=$id_behind"
    case "$conflict" in
    *conflicting_action*) ;;
    '') reason="$reason same-match-discard-refused-without-a-reason" ;;
    *) reason="$reason same-match-discard-refused-with-the-wrong-code:[$conflict]" ;;
    esac
    [ "$matched" = "$offered" ] || reason="$reason matched=$matched-want=$offered"
    [ "$sampled" = "$offered" ] || reason="$reason sampled=$sampled-want=$offered (the walk did not collect every packet the rule matched)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s23() {
    name="S23 rate-limit-packets"
    id=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]' '[{"kind":"rate-limit-packets","pps":50.0}]') || {
        fail "$name" "the agent rejected the packet rate rule"
        return
    }
    recv_in_netns --port 7343 --timeout 4 >/tmp/s23-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7343 --count 200 --pps 250 >/tmp/s23-send.log 2>&1
    wait "$recv_pid"
    received=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s23-recv.log)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    if [ -n "$received" ] && [ "$received" -gt 0 ] && [ "$received" -lt 150 ]; then
        pass "$name"
    else
        fail "$name" "received=$received $(last_recv /tmp/s23-recv.log)"
    fi
}

scenario_s24() {
    name="S24 v6-flow-label"
    id=$(ctl add --match '[{"type":"flow-label","op":"eq","value":12345}]' --action '[{"kind":"discard"}]' --family ipv6 --commit 2>/dev/null | sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    if [ -z "$id" ]; then
        fail "$name" "the agent rejected the v6 flow-label rule"
        return
    fi
    # the matching label is dropped
    recv_in_netns --bind "$B_IP6" --port 7344 --timeout 3 --expect 0 >/tmp/s24-drop.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" raw6-send --dst "$B_IP6" --bind "$A_IP6" --port 7344 --count 20 --pps 100 --flow-label 12345 >/tmp/s24-send.log 2>&1
    if wait "$recv_pid"; then drop=ok; else drop=bad; fi
    dropped=$(rule_stat "$id" 5)
    # a different label must pass under the same rule
    recv_in_netns --bind "$B_IP6" --port 7344 --timeout 3 --expect 20 >/tmp/s24-other.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" raw6-send --dst "$B_IP6" --bind "$A_IP6" --port 7344 --count 20 --pps 100 --flow-label 999 >/dev/null 2>&1
    if wait "$recv_pid"; then other=ok; else other=bad; fi
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$drop" = ok ] || reason="$reason labeled-leaked:$(last_recv /tmp/s24-drop.log)"
    case "$dropped" in
    '' | 0) reason="$reason dropped=$dropped" ;;
    esac
    [ "$other" = ok ] || reason="$reason other-label-hit:$(last_recv /tmp/s24-other.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s24b() {
    name="S24b v6-mark"
    id=$(ctl add --match '[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128}]' --action '[{"kind":"mark","dscp":46}]' --family ipv6 --commit 2>/dev/null | sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    if [ -z "$id" ]; then
        fail "$name" "the agent rejected the v6 mark rule"
        return
    fi
    recv_in_netns --bind "$B_IP6" --port 7345 --timeout 3 --expect 20 >/tmp/s24b.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" raw6-send --dst "$B_IP6" --bind "$A_IP6" --port 7345 --count 20 --pps 100 >/dev/null 2>&1
    wait "$recv_pid"
    tos=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=\(0x[0-9a-f][0-9a-f]\) .*/\1/p' /tmp/s24b.log)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    if [ "$tos" = "0xb8" ]; then
        pass "$name"
    else
        fail "$name" "tos_first=$tos $(last_recv /tmp/s24b.log)"
    fi
}

scenario_s24c() {
    name="S24c v6-ext-header-protocol"
    id=$(ctl add --match '[{"type":"ip-protocol","op":"eq","value":17}]' --action '[{"kind":"discard"}]' --family ipv6 --commit 2>/dev/null | sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    if [ -z "$id" ]; then
        fail "$name" "the agent rejected the v6 ip-protocol rule"
        return
    fi
    # RFC 8956 3.3: the next-header component matches the first non-extension
    # header, so a hop-by-hop header must not hide the UDP datagram
    recv_in_netns --bind "$B_IP6" --port 7346 --timeout 3 --expect 0 >/tmp/s24c-drop.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" raw6-send --dst "$B_IP6" --bind "$A_IP6" --port 7346 --count 20 --pps 100 --ext-hdr >/tmp/s24c-send.log 2>&1
    if wait "$recv_pid"; then drop=ok; else drop=bad; fi
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    recv_in_netns --bind "$B_IP6" --port 7346 --timeout 3 --expect 20 >/tmp/s24c-pass.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" raw6-send --dst "$B_IP6" --bind "$A_IP6" --port 7346 --count 20 --pps 100 --ext-hdr >/dev/null 2>&1
    if wait "$recv_pid"; then pass2=ok; else pass2=bad; fi

    reason=""
    [ "$drop" = ok ] || reason="$reason ext-hdr-leaked:$(last_recv /tmp/s24c-drop.log)"
    [ "$pass2" = ok ] || reason="$reason after-del-lost:$(last_recv /tmp/s24c-pass.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s24d() {
    name="S24d v6-frag-protocol-scoped"
    # 0.7.0 dp F1: the Fragment header is identical in every fragment (RFC 8200
    # §4.5), so a non-first fragment decodes the datagram's protocol even though
    # the transport header itself is absent. A rule naming TCP must therefore
    # leave a UDP datagram's fragments alone; the pre-0.7.0 parser cleared
    # proto_ok for every non-first fragment, the skipped type-3 group counted as
    # satisfied, and the TCP rule dropped them.
    id=$(add_rule6 '[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128},{"type":"ip-protocol","op":"eq","value":6}]' '[{"kind":"discard"}]') || id=""
    if [ -z "$id" ]; then
        fail "$name" "the agent rejected the v6 protocol-scoped rule"
        return
    fi
    recv_in_netns --bind "$B_IP6" --port 7365 --timeout 4 --expect 20 >/tmp/s24d-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    frag6_send --port 7365 --count 20 --pps 100 >/tmp/s24d-send.log 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    dropped=$(rule_stat "$id" 5)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$delivered" = ok ] || reason="$reason udp-fragments-policed-by-a-tcp-rule:$(last_recv /tmp/s24d-recv.log)"
    case "$dropped" in
    '' | 0) ;;
    *) reason="$reason dropped=$dropped-want=0" ;;
    esac
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s24e() {
    name="S24e v6-frag-same-protocol"
    # The other half of S24d: a rule naming the datagram's own protocol (UDP)
    # still matches BOTH fragments, so the fix is not bought by clearing the
    # protocol of non-first fragments. Two fragments per pair, 20 pairs, so the
    # rule's Dropped must reach 40 and the reassembled datagrams must be gone.
    id=$(add_rule6 '[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128},{"type":"ip-protocol","op":"eq","value":17}]' '[{"kind":"discard"}]') || id=""
    if [ -z "$id" ]; then
        fail "$name" "the agent rejected the v6 UDP fragment rule"
        return
    fi
    recv_in_netns --bind "$B_IP6" --port 7366 --timeout 3 --expect 0 >/tmp/s24e-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    frag6_send --port 7366 --count 20 --pps 100 >/tmp/s24e-send.log 2>&1
    if wait "$recv_pid"; then leaked=ok; else leaked=bad; fi
    dropped=$(rule_stat "$id" 5)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$leaked" = ok ] || reason="$reason udp-fragments-leaked:$(last_recv /tmp/s24e-recv.log)"
    [ "$dropped" = 40 ] || reason="$reason dropped=$dropped-want=40 (both fragments of each pair must match the UDP rule)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s24f() {
    name="S24f v6-frag-tail-protocol-unknown"
    # A non-first fragment whose Fragment header names destination options (60)
    # cannot decode its protocol: the header it names lives in the first
    # fragment alone. RFC 8956 §7 leaves the type-3 component unenforced for
    # such a packet, so the group is satisfied and the prefix decides - the tail
    # fragment IS policed by a rule naming TCP. One rule covers both halves of
    # that reading through its action list: the sample first (every matched
    # packet charges Sampled, so a zero Dropped cannot pass for "the frame never
    # arrived") and the discard behind it, which ends the list at that action
    # and charges Dropped. A second rule on this match is refused as
    # conflicting_action (RFC 8955 §5.1 has no precedence between two rules with
    # the same components), which the second add below pins; the terminal bit
    # the pair's front rule carried has no work left once the discard sits in
    # the same list.
    match='[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128},{"type":"ip-protocol","op":"eq","value":6}]'
    id=$(add_rule6 "$match" '[{"kind":"traffic-action","sample":true},{"kind":"discard"}]') || id=""
    id_behind=$(add_rule6 "$match" '[{"kind":"discard"}]' 2>/tmp/s24f-conflict.err) || id_behind=""
    if [ -z "$id" ] || [ -n "$id_behind" ]; then
        ctl flush >/dev/null 2>&1
        ctl commit >/dev/null 2>&1
        fail "$name" "rule=${id:-none} second=${id_behind:-none} (the sample+discard rule must stage, a second rule on its match must not)"
        return
    fi
    frag6_send --port 7367 --count 20 --pps 100 --mode tail --inner-next 60 >/tmp/s24f-send.log 2>&1
    sampled=$(rule_stat "$id" 4)
    dropped=$(rule_stat "$id" 5)
    conflict=$(cat /tmp/s24f-conflict.err 2>/dev/null)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ -n "$id_behind" ] && reason="$reason same-match-second-rule-accepted=$id_behind"
    case "$conflict" in
    *conflicting_action*) ;;
    '') reason="$reason same-match-second-rule-refused-without-a-reason" ;;
    *) reason="$reason same-match-second-rule-refused-with-the-wrong-code:[$conflict]" ;;
    esac
    [ "$sampled" = 20 ] || reason="$reason sampled=$sampled-want=20 (the tail fragment must reach the walk: $(tail -1 /tmp/s24f-send.log 2>/dev/null))"
    [ "$dropped" = 20 ] || reason="$reason dropped=$dropped-want=20 (the unattributable type-3 group must stay satisfied)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s24g() {
    name="S24g v6-ext-chain-budget"
    # Five destination-options headers are a legal chain (RFC 8200 §4.3/§4.6)
    # but one past the data plane's four-header walk budget: the protocol cannot
    # be attributed, the type-3 group is satisfied (RFC 8956 §7), and a rule
    # naming TCP polices the UDP datagram behind the chain. The control is the
    # same datagram after the rule is removed - the chain is deliverable, so the
    # drop above is the rule's decision, not the receiver's judgement.
    id=$(add_rule6 '[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128},{"type":"ip-protocol","op":"eq","value":6}]' '[{"kind":"discard"}]') || id=""
    if [ -z "$id" ]; then
        fail "$name" "the agent rejected the extension-chain rule"
        return
    fi
    recv_in_netns --bind "$B_IP6" --port 7368 --timeout 3 --expect 0 >/tmp/s24g-drop.log 2>&1 &
    recv_pid=$!
    sleep 1
    raw6_send --port 7368 --count 20 --pps 100 --dst-chain 5 >/tmp/s24g-send.log 2>&1
    if wait "$recv_pid"; then drop=ok; else drop=bad; fi
    dropped=$(rule_stat "$id" 5)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    recv_in_netns --bind "$B_IP6" --port 7368 --timeout 4 --expect 20 >/tmp/s24g-pass.log 2>&1 &
    recv_pid=$!
    sleep 1
    raw6_send --port 7368 --count 20 --pps 100 --dst-chain 5 >/dev/null 2>&1
    if wait "$recv_pid"; then pass2=ok; else pass2=bad; fi

    reason=""
    [ "$drop" = ok ] || reason="$reason over-budget-chain-leaked:$(last_recv /tmp/s24g-drop.log)"
    [ "$dropped" = 20 ] || reason="$reason dropped=$dropped-want=20 (the unattributable type-3 group must stay satisfied)"
    [ "$pass2" = ok ] || reason="$reason chain-not-deliverable-after-del:$(last_recv /tmp/s24g-pass.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s25() {
    name="S25 validation-battery-2"
    before=$(dump_count)
    reason=""
    # The positive control: a known-good rule must install between the
    # refusals, or a dead agent passes the battery through the error branch.
    good=$(ctl add --match '[{"type":"dst-prefix","addr":"192.0.2.20","prefix_len":32}]' \
        --action '[{"kind":"discard"}]' 2>/tmp/s25-good.err |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    [ -n "$good" ] || reason="$reason positive-control-rejected:[$(cat /tmp/s25-good.err 2>/dev/null)]"
    ctl del "${good:-0}" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    ctl add-nlri --nlri 60120c0a 2>/tmp/s25-1.log && reason="$reason odd-length-accepted"
    ctl add-nlri --nlri zzzz 2>/tmp/s25-2.log && reason="$reason non-hex-accepted"
    ctl add-nlri --nlri 060120c0a86402 --family ipv6 2>/tmp/s25-3.log && reason="$reason v4-hex-reinterpreted"
    ctl add --match '[{"type":"dst-prefix","addr":"192.0.2.9","prefix_len":32}]' --action '[{"kind":"teleport"}]' 2>/tmp/s25-4.log && reason="$reason unknown-action-accepted"
    ctl add --match '[{"type":"dst-prefix","addr":"192.0.2.10","prefix_len":32}]' --action '[{"kind":"rate-limit","bytes_per_sec":-1.0}]' 2>/tmp/s25-5.log && reason="$reason negative-rate-accepted"
    ctl add --match '[{"type":"dst-prefix","addr":"192.0.2.11","prefix_len":32}]' --action '[{"kind":"rate-limit","bytes_per_sec":0.0}]' 2>/tmp/s25-6.log && reason="$reason zero-rate-accepted"
    ctl add --match '[{"type":"dst-prefix","addr":"192.0.2.12","prefix_len":32}]' --action '[{"kind":"rate-limit-packets","pps":-5.0}]' 2>/tmp/s25-7.log && reason="$reason negative-pps-accepted"
    ctl add --match '[{"type":"icmp-type","op":"eq","value":256}]' --action '[{"kind":"discard"}]' 2>/tmp/s25-8.log && reason="$reason icmp-256-accepted"
    ctl add --match '[{"type":"fragment","op":"match","mask":16}]' --action '[{"kind":"discard"}]' 2>/tmp/s25-9.log && reason="$reason fragment-mask-16-accepted"
    held=$(ctl add --match '[{"type":"dst-prefix","addr":"192.0.2.13","prefix_len":32}]' --action '[{"kind":"discard"}]' --commit 2>/tmp/s25-held.err |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    [ -n "$held" ] || reason="$reason conflicting-pair-head-rejected:[$(cat /tmp/s25-held.err 2>/dev/null)]"
    dup=$(ctl add --match '[{"type":"dst-prefix","addr":"192.0.2.13","prefix_len":32}]' --action '[{"kind":"discard"}]' 2>&1) && reason="$reason duplicate-accepted"
    # The same components with another action would tie in the RFC 8955 §5.1
    # precedence, leaving the effective action to arrival order, so the agent
    # refuses it under its own code, names the rule that holds the match, and
    # stages nothing: the commit below publishes only the first rule.
    ctl add --match '[{"type":"dst-prefix","addr":"192.0.2.13","prefix_len":32}]' --action '[{"kind":"rate-limit","bytes_per_sec":1000000.0}]' \
        >/tmp/s25-conflict.out 2>/tmp/s25-conflict.err
    conflict_status=$?
    ctl commit >/dev/null 2>&1
    ctl dump >/tmp/s25-published.txt 2>/dev/null
    published=$(sed -n '1,/^staged:$/p' /tmp/s25-published.txt | grep -c '"rule_id"' || true)
    published_match=$(sed -n '1,/^staged:$/p' /tmp/s25-published.txt | grep -c '"addr": "192.0.2.13"' || true)
    published_rate=$(sed -n '1,/^staged:$/p' /tmp/s25-published.txt | grep -c 'bytes_per_sec' || true)
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    after=$(dump_count)

    [ "$before" = "$after" ] || reason="$reason dump-count-changed:$before->$after"
    case "$dup" in
    *"error: invalid_rule"*) ;;
    '' | *error*) reason="$reason duplicate-refused-without-invalid_rule:[$dup]" ;;
    esac
    [ "$conflict_status" -ne 0 ] || reason="$reason conflicting-action-accepted:[$(cat /tmp/s25-conflict.out 2>/dev/null)]"
    case "$(cat /tmp/s25-conflict.err 2>/dev/null)" in
    *"error: conflicting_action"*) ;;
    *) reason="$reason conflicting-action-refused-without-its-code:[$(cat /tmp/s25-conflict.err 2>/dev/null)]" ;;
    esac
    case "$(cat /tmp/s25-conflict.err 2>/dev/null)" in
    *"rule $held"*) ;;
    *) reason="$reason conflicting-action-refusal-names-no-holding-rule(want=[$held]):[$(cat /tmp/s25-conflict.err 2>/dev/null)]" ;;
    esac
    if [ -z "$published" ] || [ -z "$before" ]; then
        reason="$reason published-dump-unreadable"
    elif [ "$published" != "$((before + 1))" ]; then
        reason="$reason commit-published=$published-want=$((before + 1)) (the refused rule must not publish)"
    fi
    [ "$published_match" = 1 ] || reason="$reason published-192.0.2.13=$published_match-want=1"
    [ "$published_rate" = 0 ] || reason="$reason refused-rate-limit-published=$published_rate-want=0"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s26() {
    name="S26 concurrent-commit-race"
    commits_before=$(log_count 'commit: published the staged rule set' "$AGENT_LOG")
    recv_in_netns --port 7347 --timeout 12 --expect 1000 >/tmp/s26-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7347 --count 1000 --pps 100 >/tmp/s26-send.log 2>&1 &
    send_pid=$!
    sleep 1
    (
        ctl add --match '[{"type":"dst-prefix","addr":"192.0.2.77","prefix_len":32}]' --action '[{"kind":"discard"}]' >/dev/null 2>&1
        ctl commit >/dev/null 2>&1
    ) &
    race1=$!
    (
        ctl add --match '[{"type":"src-prefix","addr":"192.0.2.88","prefix_len":32}]' --action '[{"kind":"discard"}]' >/dev/null 2>&1
        ctl commit >/dev/null 2>&1
    ) &
    race2=$!
    wait "$send_pid"
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    wait "$race1"
    wait "$race2"
    commits_after=$(log_count 'commit: published the staged rule set' "$AGENT_LOG")
    commits=$((commits_after - commits_before))
    attaches=$(log_count 'xdp program attached' "$AGENT_LOG")
    rules=$(ctl dump 2>/dev/null | grep -c '"rule_id"')
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$delivered" = ok ] || reason="$reason delivery-gap:$(last_recv /tmp/s26-recv.log)"
    [ "$commits" -ge 2 ] || reason="$reason commits=$commits"
    [ "$attaches" -eq "$(agent_iface_count)" ] ||
        reason="$reason xdp-attaches=$attaches-want=$(agent_iface_count)-one-per-attach-interface"
    [ "$rules" -ge 2 ] || reason="$reason race-rules=$rules"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s27() {
    name="S27 redirect-fail-open"
    # A TC redirect whose target cannot forward (no neighbor resolution on
    # the loopback target) is dropped by the kernel after the data plane
    # passed it on: the rule's passed counter still advances, nothing is
    # delivered, and the REDIR-miss fail-open itself stays a code-review
    # property (the agent programs every published id into the map).
    id=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]' '[{"kind":"redirect","redirect_id":9,"ifindex":1}]') || {
        fail "$name" "the agent rejected the loopback redirect rule"
        return
    }
    recv_in_netns --port 7351 --timeout 4 --expect 50 >/tmp/s27.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7351 --count 50 >/dev/null 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    arrived_on=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=[^ ]* tos_set=[^ ]* in_ifindex=\([0-9]*\).*/\1/p' /tmp/s27.log)
    # The fail-open's data-plane half, asserted: the comment above says the
    # rule's passed counter still advances - without the assertion the
    # scenario could pass with a rule that never matched at all (the delivered
    # count alone cannot tell a kernel drop from a rule that never saw the
    # packet, because nothing delivers in either case).
    passed=$(rule_stat "$id" 3)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$delivered" = bad ] || reason="$reason unreachable-target-delivered:$(last_recv /tmp/s27.log)"
    [ "${passed:-0}" -eq 50 ] 2>/dev/null ||
        reason="$reason the-passed-counter-never-advanced=${passed:-unreadable}-want=50 (the data plane must have passed every packet the kernel then dropped)"
    case "$arrived_on" in
    '' | 0) ;;
    *) reason="$reason arrived-on=$arrived_on (kernel forwarded the unresolvable redirect?)" ;;
    esac
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s28() {
    name="S28 terminal-redirect-collect"
    # RFC 8955 7.3/§7.4: a redirect and a mark on one packet both land - the
    # packet leaves redirected AND marked. A second rule on this match is
    # refused as conflicting_action (RFC 8955 §5.1 has no precedence between two
    # rules with the same components), so the mark the walk collects sits in the
    # same action list, where the data plane defers both the mark and the
    # redirect past the walk: the pending DSCP is written before the verdict
    # redirects the frame, so the redirected packet carries DSCP 46 whatever
    # order the two actions arrived in.
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]'
    id=$(add_rule "$match" '[{"kind":"mark","dscp":46},{"kind":"redirect","redirect_id":1,"ifindex":'"$FS_C_IFINDEX"'}]') || id=""
    id_behind=$(add_rule "$match" '[{"kind":"mark","dscp":46}]' 2>/tmp/s28-conflict.err) || id_behind=""
    if [ -z "$id" ] || [ -n "$id_behind" ]; then
        ctl flush >/dev/null 2>&1
        ctl commit >/dev/null 2>&1
        fail "$name" "redirect=${id:-none} second=${id_behind:-none} (the mark+redirect rule must stage, a second rule on its match must not)"
        return
    fi
    offered=50
    recv_in_netns --bind "$B_IP" --port 7352 --timeout 4 --expect "$offered" >/tmp/s28.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7352 --count "$offered" >/dev/null 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    tos=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=\(0x[0-9a-f][0-9a-f]\) .*/\1/p' /tmp/s28.log)
    arrived_on=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=[^ ]* tos_set=[^ ]* in_ifindex=\([0-9]*\).*/\1/p' /tmp/s28.log)
    matched=$(rule_stat "$id" 2)
    conflict=$(cat /tmp/s28-conflict.err 2>/dev/null)
    hint "S28 counters: matched=${matched:-0} arrived_on=$arrived_on want=$FS_D_IFINDEX tos=$tos refusal=[$conflict]"
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    matched=${matched:-0}

    reason=""
    [ "$delivered" = ok ] || reason="$reason redirected-lost:$(last_recv /tmp/s28.log)"
    [ -n "$id_behind" ] && reason="$reason same-match-second-rule-accepted=$id_behind"
    case "$conflict" in
    *conflicting_action*) ;;
    '') reason="$reason same-match-second-rule-refused-without-a-reason" ;;
    *) reason="$reason same-match-second-rule-refused-with-the-wrong-code:[$conflict]" ;;
    esac
    [ "$matched" = "$offered" ] || reason="$reason matched=$matched-want=$offered"
    [ "$tos" = "0xb8" ] || reason="$reason mark-not-collected:$tos (the pending mark must be written before the redirect)"
    [ "$arrived_on" = "$FS_D_IFINDEX" ] || reason="$reason arrived-on=$arrived_on want=$FS_D_IFINDEX"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s29() {
    name="S29 steady-state-rate"
    # E1 regression: a continuous flow must reach the configured rate instead
    # of draining the burst once and dropping forever. 200000 B/s = 200
    # packets/s at the 1000-octet cost; the demand is 200 pps for 2 s, so a
    # correct refill passes nearly everything and the old bug stalls at ~200.
    id=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]' '[{"kind":"rate-limit","bytes_per_sec":200000.0}]') || {
        fail "$name" "the agent rejected the steady-state rate rule"
        return
    }
    recv_in_netns --port 7353 --timeout 5 >/tmp/s29.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7353 --count 400 --size 1000 --pps 200 >/tmp/s29-send.log 2>&1
    wait "$recv_pid"
    received=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s29.log)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    if [ -n "$received" ] && [ "$received" -ge 340 ]; then
        pass "$name"
    else
        fail "$name" "received=$received want>=340 (stalled refill?) $(last_recv /tmp/s29.log)"
    fi
}

scenario_s30() {
    name="S30 commit-no-burst-regrant"
    # E6 regression: a commit that publishes no rule change must not zero
    # the rule's STATS/TOKENS rows. zero_rule_state resets both rows of a
    # slot together, so the Matched counter is the deterministic no-reset
    # probe: all 600 offered packets match the /32 rule, and a reset at
    # the mid-stream commit would leave only the post-commit arrivals
    # counted. The delivery window below is the secondary policer bound,
    # derived from the fractional-refill model (flowspec-common/src/rate.rs):
    # the burst is one second of the rate = 100 packets and the refill is now
    # continuous at 100 packets/s, so the 600-packet, 3 s offer delivers the
    # burst plus ~100 packets/s against the 200 pps demand, i.e. ~400 from the
    # [340, 480] band below (the old whole-second model delivered ~300). The
    # floor sits under the old whole-second delivery; the ceiling stays under
    # the ~500 a mid-stream re-grant would reach (a fresh 100-packet burst on
    # top of the steady stream) while leaving room for a scheduling stall.
    # Matched==600 remains the deterministic reset detector, and S41 is the
    # controlled bucket-migration test.
    id=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]' '[{"kind":"rate-limit","bytes_per_sec":100000.0}]') || {
        fail "$name" "the agent rejected the regrant rate rule"
        return
    }
    recv_in_netns --port 7354 --timeout 6 --expect 600 >/tmp/s30.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --cpu 1 --port 7354 --count 600 --size 1000 --pps 200 >/tmp/s30-send.log 2>&1 &
    send_pid=$!
    sleep 2
    ctl commit >/dev/null 2>&1
    wait "$send_pid"
    wait "$recv_pid"
    received=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s30.log)
    matched=$(rule_stat "$id" 2)
    passed=$(rule_stat "$id" 3)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    # supply = the 100-packet burst plus the continuous 100 packets/s refill
    # over the ~3 s offer (~400). A reset would zero Matched alongside the
    # bucket, so the deterministic detector is the matched check above; this
    # band only catches a re-grant large enough to leave the model ceiling.
    if [ -z "$matched" ]; then
        fail "$name" "no stats row for rule $id (matched unreadable) $(last_recv /tmp/s30.log)"
        return
    fi
    if [ "$matched" -ne 600 ]; then
        fail "$name" "matched=$matched want 600 (the commit reset the rule's counters?) $(last_recv /tmp/s30.log)"
        return
    fi
    if [ -n "$received" ] && [ "$received" -ge 340 ] && [ "$received" -le 480 ]; then
        pass "$name"
    else
        fail "$name" "received=$received matched=$matched passed=$passed want received in [340,480] with matched=600 (policer open or counters reset?) $(last_recv /tmp/s30.log)"
    fi
}

scenario_s31() {
    name="S31 gobgp-adapter-installs"
    # G1 regression: the adapter itself must pick the route up from gobgpd's
    # global table (no inject --agent shortcut)
    write_gobgpd_conf
    "$GOBGPD" -f /tmp/gobgpd.conf --api-hosts 127.0.0.1:50051 --pprof-disable \
        --metrics-path= >/tmp/s31-gobgpd.log 2>&1 &
    gobgpd_pid=$!
    ready=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        if "$INJECT" --gobgp 127.0.0.1:50051 --family v4 list >/tmp/s31-list.log 2>&1; then
            ready=yes
            break
        fi
        kill -0 "$gobgpd_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    if [ "$ready" != yes ]; then
        fail "$name" "the gobgpd API never answered: $(tail -1 /tmp/s31-gobgpd.log)"
        return
    fi
    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family v4 --poll-secs 1 >/tmp/s31-adapter.log 2>&1 &
    adapter_pid=$!
    "$INJECT" --gobgp 127.0.0.1:50051 --family v4 add \
        --nlri 060120c0a86402 --action '[{"kind":"discard"}]' >/tmp/s31-inject.log 2>&1
    injected=$?
    shown=no
    tries=0
    while [ "$tries" -lt 8 ]; do
        if ctl dump 2>/dev/null | grep -q "\"$B_IP\""; then
            shown=yes
            break
        fi
        tries=$((tries + 1))
        sleep 1
    done
    recv_in_netns --port 9999 --timeout 3 --expect 0 >/tmp/s31-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 9999 --count 50 >/dev/null 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    kill "$adapter_pid" "$gobgpd_pid" 2>/dev/null
    wait "$adapter_pid" 2>/dev/null
    wait "$gobgpd_pid" 2>/dev/null
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$injected" -eq 0 ] || reason="$reason inject-failed:$(tail -1 /tmp/s31-inject.log)"
    [ "$shown" = yes ] || reason="$reason adapter-never-installed:$(tail -1 /tmp/s31-adapter.log)"
    [ "$delivered" = ok ] || reason="$reason discard-not-applied:$(last_recv /tmp/s31-recv.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s32() {
    name="S32 rule-capacity"
    # Capacity regression (MAX_RULES=16384 = 16 tiers x 1024 slots,
    # flowspec-common/src/fib.rs): the interpreter walk chains one tier
    # program per 1,024 slots by tail call, so all 16,384 slots must install,
    # match independently and keep their per-rule counters apart.
    # dst-port 2000/7461/12922/18383 put the targeted rules in slots 0, 5461,
    # 10922 and 16383 - the first, two middle and the final stretch of the
    # 16-tier walk - so a dropped walk step or a slot alias shows as a short
    # sample on a targeted rule or a non-zero sample on an untargeted one.
    # The sample action passes traffic (RFC 8955 7.3), so the receiver proves
    # the matched flow is still delivered.
    send_n=25
    staged=0
    t0=""
    t5461=""
    t10922=""
    t16383=""
    i=0
    while [ "$i" -lt 16384 ]; do
        port=$((2000 + i))
        match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":'"$port"'}]'
        id=$(ctl add --match "$match" --action '[{"kind":"traffic-action","sample":true}]' 2>/dev/null |
            sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
        if [ -z "$id" ]; then
            fail "$name" "the agent rejected capacity rule $i (dst-port $port)"
            ctl flush >/dev/null 2>&1
            ctl commit >/dev/null 2>&1
            return
        fi
        staged=$((staged + 1))
        case "$i" in
        0) t0=$id ;;
        5461) t5461=$id ;;
        10922) t10922=$id ;;
        16383) t16383=$id ;;
        esac
        i=$((i + 1))
    done
    ctl commit >/dev/null 2>&1
    installed=$(dump_count)

    recv_in_netns --port 2000 --timeout 5 --expect "$send_n" >/tmp/s32-recv-2000.log 2>&1 &
    recv0=$!
    recv_in_netns --port 7461 --timeout 5 --expect "$send_n" >/tmp/s32-recv-7461.log 2>&1 &
    recv5461=$!
    recv_in_netns --port 12922 --timeout 5 --expect "$send_n" >/tmp/s32-recv-12922.log 2>&1 &
    recv10922=$!
    recv_in_netns --port 18383 --timeout 5 --expect "$send_n" >/tmp/s32-recv-18383.log 2>&1 &
    recv16383=$!
    sleep 1
    send_flow --port 2000 --count "$send_n" >/tmp/s32-send-2000.log 2>&1
    send_flow --port 7461 --count "$send_n" >/tmp/s32-send-7461.log 2>&1
    send_flow --port 12922 --count "$send_n" >/tmp/s32-send-12922.log 2>&1
    send_flow --port 18383 --count "$send_n" >/tmp/s32-send-18383.log 2>&1
    if wait "$recv0"; then d0=ok; else d0=bad; fi
    if wait "$recv5461"; then d5461=ok; else d5461=bad; fi
    if wait "$recv10922"; then d10922=ok; else d10922=bad; fi
    if wait "$recv16383"; then d16383=ok; else d16383=bad; fi

    # One stats read for the whole scenario: rule_stat re-runs ctl stats per
    # id, which is quadratic in the rule count (16,384 reads x 16,385 rows),
    # and the untargeted sweep below is a single pass over the same snapshot.
    ctl stats >/tmp/s32-stats.txt 2>/dev/null
    s0=$(awk -v id="$t0" '$1 == id { print $4; exit }' /tmp/s32-stats.txt)
    s5461=$(awk -v id="$t5461" '$1 == id { print $4; exit }' /tmp/s32-stats.txt)
    s10922=$(awk -v id="$t10922" '$1 == id { print $4; exit }' /tmp/s32-stats.txt)
    s16383=$(awk -v id="$t16383" '$1 == id { print $4; exit }' /tmp/s32-stats.txt)
    orphans=$(awk -v t0="$t0" -v t5461="$t5461" -v t10922="$t10922" -v t16383="$t16383" '
        $1 == t0 || $1 == t5461 || $1 == t10922 || $1 == t16383 || $1 == "GLOBAL" { next }
        $1 ~ /^[0-9]+$/ && $4 != 0 { printf " rule-%s-sampled=%s", $1, $4 }
    ' /tmp/s32-stats.txt)
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$staged" -eq 16384 ] || reason="$reason staged=$staged"
    [ "$installed" = 16384 ] || reason="$reason installed=$installed"
    [ "$d0" = ok ] || reason="$reason port-2000-lost:$(last_recv /tmp/s32-recv-2000.log)"
    [ "$d5461" = ok ] || reason="$reason port-7461-lost:$(last_recv /tmp/s32-recv-7461.log)"
    [ "$d10922" = ok ] || reason="$reason port-12922-lost:$(last_recv /tmp/s32-recv-12922.log)"
    [ "$d16383" = ok ] || reason="$reason port-18383-lost:$(last_recv /tmp/s32-recv-18383.log)"
    [ "$s0" = "$send_n" ] || reason="$reason slot0-sampled=$s0 want=$send_n"
    [ "$s5461" = "$send_n" ] || reason="$reason slot5461-sampled=$s5461 want=$send_n"
    [ "$s10922" = "$send_n" ] || reason="$reason slot10922-sampled=$s10922 want=$send_n"
    [ "$s16383" = "$send_n" ] || reason="$reason slot16383-sampled=$s16383 want=$send_n"
    [ -z "$orphans" ] || reason="$reason untargeted-sampled:$orphans"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s34() {
    name="S34 measured-rate"
    # The capacity boundary as a measurement, not prose (the design review's
    # L5): with the table full (16,383 discard rules on dst-port 2000-18382
    # plus one sample rule on dst-port 18383 that the sort places in the last
    # slot), packets to a port no earlier rule matches drive the worst-case
    # 16-tier walk over all 16,384 slots. The rate source is the sample
    # rule's Sampled counter — the sample rule sits in the last slot, so
    # every counted packet completed the full 16-tier walk — and the window
    # is the send's own SENDCLOCK clock. The 0.7.0 reading divided the
    # counter by a hardcoded 5 s and published 100,000 pps; the honest
    # window is ~202 s — at 16,384 slots the fallback walk costs ~0.4 ms per
    # packet, the qdisc backpressure throttles every sender to that rate, and
    # ~2,500 pps is the fallback tier's measured floor. The containment fast
    # path's 100,000 pps (S66) is the other side of the candidate cap. The
    # offer stays paced so the clock is the paced loop's, but the achieved
    # rate is the walk's, not the sender's: each sendto blocks behind the
    # walk, so the assertions are the two that hold at this shape — the walk
    # absorbs every offered packet (sampled == offered, zero drops) and the
    # measured floor stays above 1,000 pps (a wedged walk stalls the counter
    # and fails here).
    i=0
    while [ "$i" -lt 16383 ]; do
        port=$((2000 + i))
        match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":'"$port"'}]'
        id=$(ctl add --match "$match" --action '[{"kind":"discard"}]' 2>/tmp/s34-add.err |
            sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
        if [ -z "$id" ]; then
            fail "$name" "the agent rejected fill rule $i (dst-port $port): $(cat /tmp/s34-add.err)"
            ctl flush >/dev/null 2>&1
            ctl commit >/dev/null 2>&1
            return
        fi
        i=$((i + 1))
    done
    id=$(ctl add --match '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":18383}]' \
        --action '[{"kind":"traffic-action","sample":true}]' 2>/dev/null |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    if [ -z "$id" ]; then
        fail "$name" "the agent rejected the probe-rate rule"
        ctl flush >/dev/null 2>&1
        ctl commit >/dev/null 2>&1
        return
    fi
    ctl commit >/dev/null 2>&1
    installed=$(dump_count)

    recv_in_netns --port 18383 --timeout 5 --expect 1000000 >/tmp/s34-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    # The Sampled counter counts only the packets the walk actually processed,
    # and a walk that fell behind would leave qdisc drops with Sampled below
    # the offer. The delivered count alone cannot measure the walk rate (a
    # 500,000-packet offer fits the socket buffers, and the count reported the
    # offered rate, not the walk rate — 0.3.0's 8,000 pps had the same
    # artifact). The offer is paced at 100,000 pps and the sender is pinned
    # the way S76/S51 and the rate receipts pin theirs; at this shape each
    # sendto blocks behind the walk, so the data plane, not the sender, sets
    # the window.
    offer_count=500000
    offer_pps=100000
    send_flow --cpu 0 --port 18383 --count "$offer_count" --pps "$offer_pps" >/tmp/s34-send.log 2>&1
    # `send` prints `SENDCLOCK elapsed_ms=<n> achieved_pps=<n>` once its paced
    # loop ends (crates/flowspec-qa/src/main.rs), and this measured window is
    # the divisor below; the extraction keeps last_recv's sed shape so the whole
    # measurement is one block (F080-20).
    sendclock=$(sed -n 's/^SENDCLOCK elapsed_ms=\([0-9][0-9]*\) achieved_pps=\([0-9][0-9]*\)$/\1 \2/p' /tmp/s34-send.log | tail -1)
    elapsed_ms=${sendclock%% *}
    achieved_pps=${sendclock##* }
    # The expectation deliberately exceeds what the walk sustains, so the
    # receiver runs its full window and reports the delivered count at exit.
    wait "$recv_pid" 2>/dev/null || true
    delivered=$(last_recv /tmp/s34-recv.log | sed -n 's/^RECV count=\([0-9][0-9]*\).*$/\1/p')
    sampled=$(rule_stat "$id" 4)
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    # The walk's rate is sampled / the send's own clock, and the assertions
    # are the two that hold at this shape: every offered packet was walked
    # and sampled (the qdisc backpressure absorbs the drain without drops),
    # and the measured floor stays above 1,000 pps (a wedged walk stalls the
    # counter and fails here). The measured number itself is published, not
    # held to the nominal offer: it is the fallback tier's cost at 16,384
    # rules, the boundary the README states.
    pps=""
    reason=""
    case "$elapsed_ms" in *[!0-9]* | '') elapsed_ms="" ;; esac
    case "$achieved_pps" in *[!0-9]* | '') achieved_pps="" ;; esac
    if [ -z "$elapsed_ms" ] || [ "$elapsed_ms" -eq 0 ]; then
        reason="$reason no-sendclock:$(tail -1 /tmp/s34-send.log)"
    else
        pps=$((sampled * 1000 / elapsed_ms))
        hint "S34 fallback-tier floor at 16384 rules: $pps pps ($sampled packets walked and sampled in the $elapsed_ms ms send window; offer $offer_count@$offer_pps achieved $achieved_pps pps; $delivered delivered within the receiver's 5 s window)"
    fi
    [ "$installed" = 16384 ] || reason="$reason installed=$installed"
    [ "$sampled" = "$offer_count" ] 2>/dev/null || reason="$reason sampled=$sampled-want=$offer_count (the walk must absorb every offered packet)"
    [ "$pps" -ge 1000 ] 2>/dev/null || reason="$reason rate=$pps below the 1,000-pps fallback floor"
    [ "$delivered" -ge 1000 ] 2>/dev/null || reason="$reason delivered=$delivered below the receiver sanity floor"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s33() {
    name="S33 rule-table-full"
    # Capacity boundary: with MAX_RULES (16,384 slots = 16 tiers x 1,024,
    # flowspec-common/src/fib.rs) rules staged, the store's add path refuses
    # the next one with StoreError::TableFull. The CLI renders that on stderr
    # as "error: rule_table_full: the rule table already holds 16384 rules"
    # (flowspec-common/src/proto.rs Response::err plus the ctl error_line
    # renderer) and exits non-zero, so both the code and the Display text are
    # the observable. The 16,385th rule is valid and not a duplicate on
    # purpose: the store validates a rule and rejects duplicates before it
    # checks the table, so anything else would make invalid_rule fire first.
    i=0
    while [ "$i" -lt 16384 ]; do
        port=$((2100 + i))
        match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":'"$port"'}]'
        id=$(ctl add --match "$match" --action '[{"kind":"discard"}]' 2>/dev/null |
            sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
        if [ -z "$id" ]; then
            fail "$name" "the agent rejected fill rule $i (dst-port $port)"
            ctl flush >/dev/null 2>&1
            ctl commit >/dev/null 2>&1
            return
        fi
        i=$((i + 1))
    done
    ctl commit >/dev/null 2>&1
    installed=$(dump_count)
    ctl add --match '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":18484}]' \
        --action '[{"kind":"discard"}]' >/tmp/s33-overflow.log 2>&1
    status=$?
    overflow=$(cat /tmp/s33-overflow.log 2>/dev/null)
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    empty=$(dump_count)

    reason=""
    [ "$installed" = 16384 ] || reason="$reason installed=$installed"
    [ "$status" -ne 0 ] || reason="$reason the-16385th-rule-was-accepted"
    case "$overflow" in
    *"error: rule_table_full: the rule table already holds 16384 rules"*) ;;
    *) reason="$reason table-full-error-missing:[$overflow]" ;;
    esac
    [ "$empty" = 0 ] || reason="$reason dump-after-flush=$empty"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s35() {
    name="S35 cross-tier-stop"
    # Cross-tier scan stop (flowspec-ebpf/src/engine.rs: the stop flag rides
    # the per-CPU STATE scratch as ScanState::stop, and tier_walk tail-calls
    # the next tier only while it is still Keep). Rule A (discard on
    # dst-port 5000) installs into the last slot of tier 0 and rule B
    # (sample) into the first slot of tier 1, the slot pair a walk crosses
    # the hand-over at (TIER_SLOTS = 1024, flowspec-common/src/fib.rs), which
    # the dump order below pins. B carries only the dst-prefix so it matches
    # every packet to $B_IP: a tier 1 entered after A's drop would bump B's
    # Sampled counter, so "B sampled 0 in the drop window" pins the carry
    # instead of being vacuously true (a port-5001 match could never see a
    # port-5000 packet), while traffic to port 5001 walks both tiers and B
    # samples it (RFC 8955 7.3) before the receiver proves delivery.
    fill=1023
    i=0
    while [ "$i" -lt "$fill" ]; do
        port=$((3000 + i))
        match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":'"$port"'}]'
        id=$(ctl add --match "$match" --action '[{"kind":"discard"}]' 2>/dev/null |
            sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
        if [ -z "$id" ]; then
            fail "$name" "the agent rejected fill rule $i (dst-port $port)"
            ctl flush >/dev/null 2>&1
            ctl commit >/dev/null 2>&1
            return
        fi
        i=$((i + 1))
    done
    rule_a=$(ctl add --match '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":5000}]' \
        --action '[{"kind":"discard"}]' 2>/dev/null |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    rule_b=$(ctl add --match '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]' \
        --action '[{"kind":"traffic-action","sample":true}]' 2>/dev/null |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    if [ -z "$rule_a" ] || [ -z "$rule_b" ]; then
        fail "$name" "the agent rejected the cross-tier rule pair (a=$rule_a b=$rule_b)"
        ctl flush >/dev/null 2>&1
        ctl commit >/dev/null 2>&1
        return
    fi
    ctl commit >/dev/null 2>&1
    # The dump lists the active set in slot order, so a rule's 0-based line
    # index is the slot the walk reaches it in.
    ctl dump >/tmp/s35-dump.txt 2>/dev/null
    slots=$(awk -v a="$rule_a" -v b="$rule_b" '
        /"rule_id":/ {
            id = $2
            sub(/,.*/, "", id)
            if (id == a) slot_a = n
            if (id == b) slot_b = n
            n += 1
        }
        END { print slot_a " " slot_b }
    ' /tmp/s35-dump.txt)
    slot_a=${slots% *}
    slot_b=${slots#* }

    # Port 5000: A drops at the last tier-0 slot, so the walk must never be
    # handed to tier 1 and B's Sampled must not move. Port 5001: nothing
    # matches in tier 0, tier 1 samples it and the receiver proves delivery.
    send_n=25
    ctl stats >/tmp/s35-before.txt 2>/dev/null
    pair=$(pair_counts "$rule_a" "$rule_b" /tmp/s35-before.txt)
    dropped_before=${pair% *}
    sampled_before=${pair#* }
    send_flow --port 5000 --count "$send_n" >/tmp/s35-send-5000.log 2>&1
    ctl stats >/tmp/s35-drop-window.txt 2>/dev/null
    pair=$(pair_counts "$rule_a" "$rule_b" /tmp/s35-drop-window.txt)
    dropped_window=${pair% *}
    sampled_window=${pair#* }
    recv_in_netns --port 5001 --timeout 5 --expect "$send_n" >/tmp/s35-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 5001 --count "$send_n" >/tmp/s35-send-5001.log 2>&1
    if wait "$recv_pid"; then d5001=ok; else d5001=bad; fi
    ctl stats >/tmp/s35-after.txt 2>/dev/null
    pair=$(pair_counts "$rule_a" "$rule_b" /tmp/s35-after.txt)
    sampled_after=${pair#* }
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$slot_a" = "$fill" ] || reason="$reason rule-a-slot=${slot_a:-missing}-want=$fill"
    [ "$slot_b" = "$((fill + 1))" ] || reason="$reason rule-b-slot=${slot_b:-missing}-want=$((fill + 1))"
    [ "$dropped_window" = "$((dropped_before + send_n))" ] || reason="$reason rule-a-dropped=$dropped_before-->$dropped_window want=+$send_n"
    [ "$sampled_window" = "$sampled_before" ] || reason="$reason rule-b-sampled-in-the-drop-window=$sampled_before-->$sampled_window"
    [ "$sampled_after" = "$((sampled_before + send_n))" ] || reason="$reason rule-b-sampled=$sampled_before-->$sampled_after want=+$send_n"
    [ "$d5001" = ok ] || reason="$reason port-5001-lost:$(last_recv /tmp/s35-recv.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s36() {
    name="S36 pinned-restart"
    # Pinning and the startup reconcile (8308b7d, 0.7.0 Phase 1): the FS-FIB
    # maps are pinned under /sys/fs/bpf/flowspec, so a restarted agent reuses
    # the maps its predecessor left live. Reuse alone does not enforce anything:
    # the containment walk reads its plan from CONTAIN_CFG and the tries, which
    # a 0.5.0 deployment does not pin at all, so an upgrade used to attach a
    # walk that planned no rule and passed every packet while the rule table
    # still held the policy. The agent now rebuilds the plan from the rule
    # buffers before it attaches (backend::reconcile_pinned) and rehydrates the
    # store from the same read-back (RuleStore::adopt_pinned).
    #
    # A gobgp-managed deployment recovers on its own: the adapter re-stages its
    # whole RIB at the next poll (5s) and commits it, and S39/S51 cover that
    # install path. A hand-driven flowspecctl deployment has no such poll, which
    # is what this scenario asserts: the reconciled set is visible, keeps
    # enforcing, and survives the operator's next add.
    #
    # The scenario starts from an empty published set so the reconciled count is
    # exact; a flush+commit publishes the empty generation itself.
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    id=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]' '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the discard rule"
        return
    }
    if [ -z "$id" ]; then
        fail "$name" "the agent returned no rule id"
        return
    fi
    # The publish itself must be enforced before the restart, otherwise the
    # post-restart drop would prove nothing.
    recv_in_netns --port 7360 --timeout 3 --expect 0 >/tmp/s36-pre.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7360 --count 20 >/tmp/s36-pre-send.log 2>&1
    if wait "$recv_pid"; then pre=ok; else pre=bad; fi
    dropped_before=$(rule_stat "$id" 5)

    # STATS is a PerCpuArray whose trailing row (slot MAX_RULES) counts the
    # no-match packets (flowspec-ebpf/src/engine.rs bump_global), and it is
    # pinned with the rest of the FS-FIB. No IPv6 rule exists yet (the only rule
    # is IPv4), so these 20 packets move exactly that row, and the README
    # (Availability) says it stays cumulative across a restart.
    "$QA" send --dst "$B_IP6" --bind "$A_IP6" --port 7360 --count 20 --pps 100 >/tmp/s36-global.log 2>&1
    ctl stats >/tmp/s36-before.txt 2>/dev/null
    global_before=$(awk '$1 == "GLOBAL" { print $3; exit }' /tmp/s36-before.txt)

    # Reproduce the 0.5.0 pin shape: keep the six rule-table pins and unlink the
    # seven containment plan maps, so the restart reuses a published rule table
    # and creates the walk's maps empty. CONTAIN_STATS stays pinned: it is a
    # counter map rather than a plan input, and later scenarios read its deltas.
    kill "$AGENT_PID" 2>/dev/null
    wait "$AGENT_PID" 2>/dev/null
    rm -f /sys/fs/bpf/flowspec/LPM4A /sys/fs/bpf/flowspec/LPM4B \
        /sys/fs/bpf/flowspec/LPM6A /sys/fs/bpf/flowspec/LPM6B \
        /sys/fs/bpf/flowspec/BUCKETSA /sys/fs/bpf/flowspec/BUCKETSB \
        /sys/fs/bpf/flowspec/CONTAIN_CFG
    if ! start_agent; then
        fail "$name" "the agent did not come back after the restart: $(tail -2 "$AGENT_LOG")"
        return
    fi
    pins=$(log_count 'restart: reusing the pinned FS-FIB maps' "$AGENT_LOG")
    rebuilt=$(log_count 'rebuilt the containment walk from the pinned rule buffers' "$AGENT_LOG")

    recv_in_netns --port 7360 --timeout 3 --expect 0 >/tmp/s36-post.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7360 --count 20 >/tmp/s36-post-send.log 2>&1
    if wait "$recv_pid"; then post=ok; else post=bad; fi
    ctl stats >/tmp/s36-after.txt 2>/dev/null
    global_after=$(awk '$1 == "GLOBAL" { print $3; exit }' /tmp/s36-after.txt)
    rules_after=$(dump_count)
    dropped_after=$(rule_stat 1 5)
    dumped=$(ctl dump 2>/dev/null)
    dumped_addr=$(printf '%s\n' "$dumped" | grep -c "\"addr\": \"$B_IP\"")
    dumped_discard=$(printf '%s\n' "$dumped" | grep -c '"kind": "discard"')

    # The emergency add a restart tends to be followed by: before the reconcile
    # the new process staged nothing, so this commit published the one new rule
    # and silently dropped the pinned policy.
    second=$(ctl add --match '[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128}]' \
        --action '[{"kind":"discard"}]' --family ipv6 --commit 2>/dev/null |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    rules_added=$(dump_count)
    send_flow --port 7360 --count 20 >/tmp/s36-add-send.log 2>&1
    dropped_added=$(rule_stat 1 5)
    "$QA" send --dst "$B_IP6" --bind "$A_IP6" --port 7360 --count 20 --pps 100 >/tmp/s36-add6.log 2>&1
    dropped_v6=$(rule_stat "$second" 5)

    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$pre" = ok ] || reason="$reason pre-restart-discard-leaked:$(last_recv /tmp/s36-pre.log)"
    case "$dropped_before" in
    '' | 0) reason="$reason dropped-before=$dropped_before" ;;
    esac
    [ -n "$pins" ] && [ "$pins" -ge 1 ] 2>/dev/null || reason="$reason pin-reuse-not-logged=${pins:-unreadable}"
    [ -n "$rebuilt" ] && [ "$rebuilt" -ge 1 ] 2>/dev/null || reason="$reason walk-not-rebuilt=${rebuilt:-unreadable}"
    [ "$post" = ok ] || reason="$reason post-restart-discard-leaked:$(last_recv /tmp/s36-post.log)"
    [ "$rules_after" = 1 ] || reason="$reason dump-after-restart=$rules_after (want 1: the reconciled pinned set)"
    [ "$dumped_addr" = 1 ] || reason="$reason dump-rule=$dumped_addr (the pinned $B_IP/32 rule must be dumped)"
    [ "$dumped_discard" = 1 ] || reason="$reason dump-action=$dumped_discard (the pinned discard must be dumped)"
    [ "$dropped_after" = "$((dropped_before + 20))" ] ||
        reason="$reason dropped=$dropped_before-->$dropped_after (want +20 through the reconciled slot)"
    case "$global_before" in
    '' | 0) reason="$reason global-passed-before=$global_before (the no-match row never moved)" ;;
    esac
    if [ -n "$global_before" ] && [ -n "$global_after" ] && [ "$global_after" -lt "$global_before" ]; then
        reason="$reason global-passed=$global_before-->$global_after (the pinned STATS row was reset)"
    fi
    [ "$second" = 2 ] || reason="$reason post-restart-rule-id=${second:-missing} (ids continue after the reconciled set)"
    [ "$rules_added" = 2 ] || reason="$reason dump-after-add=$rules_added (the reconciled set plus the new rule)"
    [ "$dropped_added" = "$((dropped_before + 40))" ] ||
        reason="$reason reconciled-rule-dropped=$dropped_added (want +40: the add must not replace the policy)"
    case "$dropped_v6" in
    '' | 0) reason="$reason new-rule-dropped=$dropped_v6 (the post-restart rule never matched)" ;;
    esac
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s37() {
    name="S37 redirect-table"
    # Route-target redirect table (073bc4b, RFC 8955 7.4): a redirect action
    # names a route target, which has no local interface, so the operator's
    # table maps each target's local-administrator value (the REDIR key) to an
    # egress ifindex. Two listed targets must resolve to two distinct links
    # while a third, unlisted target stays unpublished instead of inheriting
    # someone else's interface.
    # A transient pair of its own, deliberately NOT named fs-e/fs-f: that pair
    # is part of the Phase C topology created in setup_topology and carries the
    # agent's blue-VRF hook, so borrowing the names would fail the add and a
    # cleanup would delete a live attach point.
    $IP link add fs-r type veth peer name fs-s || {
        fail "$name" "cannot create the second redirect pair"
        return
    }
    $IP link set fs-r up || {
        $IP link del fs-r 2>/dev/null
        fail "$name" "cannot bring fs-r up"
        return
    }
    $IP link set fs-s netns "$NETNS" || {
        $IP link del fs-r 2>/dev/null
        fail "$name" "cannot move fs-s into $NETNS"
        return
    }
    "$IP" netns exec "$NETNS" "$IP" link set fs-s up
    FS_R_IFINDEX=$(cat /sys/class/net/fs-r/ifindex 2>/dev/null)
    FS_S_IFINDEX=$($IP netns exec "$NETNS" cat /sys/class/net/fs-s/ifindex 2>/dev/null)
    FS_B_IFINDEX=$($IP netns exec "$NETNS" cat /sys/class/net/fs-b/ifindex 2>/dev/null)
    if [ -z "$FS_R_IFINDEX" ] || [ -z "$FS_S_IFINDEX" ] || [ -z "$FS_B_IFINDEX" ]; then
        $IP link del fs-r 2>/dev/null
        fail "$name" "ifindex unavailable (fs-r=[$FS_R_IFINDEX] fs-s=[$FS_S_IFINDEX] fs-b=[$FS_B_IFINDEX])"
        return
    fi
    cat >/tmp/s37-table.json <<EOF
[
  {"target-as2": {"asn": 65000, "local": 1}, "ifindex": $FS_C_IFINDEX},
  {"target-as2": {"asn": 65000, "local": 2}, "ifindex": $FS_R_IFINDEX}
]
EOF
    if ! restart_agent --redirect-table /tmp/s37-table.json; then
        $IP link del fs-r 2>/dev/null
        fail "$name" "the agent did not start with --redirect-table: $(tail -2 "$AGENT_LOG")"
        return
    fi

    match_a='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":7361}]'
    match_b='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":7362}]'
    match_c='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":7363}]'
    id_a=$(ctl add --match "$match_a" --action '[{"kind":"redirect","redirect_id":1}]' 2>/tmp/s37-a.err | sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    id_b=$(ctl add --match "$match_b" --action '[{"kind":"redirect","redirect_id":2}]' 2>/tmp/s37-b.err | sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    id_c=$(ctl add --match "$match_c" --action '[{"kind":"redirect","redirect_id":3}]' 2>/tmp/s37-c.err | sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    ctl commit >/tmp/s37-commit.log 2>&1
    ctl dump >/tmp/s37-dump.txt 2>/dev/null
    # Split the dump at its sections: the three counts below are about the
    # published set, and the staged one has to be shown as staged, not published.
    sed -n '1,/^staged:$/p' /tmp/s37-dump.txt >/tmp/s37-published.txt
    sed -n '/^staged:$/,$p' /tmp/s37-dump.txt >/tmp/s37-staged.txt
    published=$(dump_count)
    on_c=$(grep -c "\"ifindex\": $FS_C_IFINDEX" /tmp/s37-published.txt || true)
    on_e=$(grep -c "\"ifindex\": $FS_R_IFINDEX" /tmp/s37-published.txt || true)
    unlisted=$(grep -c '"redirect_id": 3' /tmp/s37-published.txt || true)
    unlisted_staged=$(grep -c '"redirect_id": 3' /tmp/s37-staged.txt || true)
    warned=$(log_count 'skipping a staged rule' "$AGENT_LOG")
    commit_named=$(grep -c "rule $id_c stays staged" /tmp/s37-commit.log || true)

    recv_in_netns --port 7361 --timeout 4 --expect 20 >/tmp/s37-a.log 2>&1 &
    recv_a=$!
    recv_in_netns --port 7362 --timeout 4 --expect 20 >/tmp/s37-b.log 2>&1 &
    recv_b=$!
    recv_in_netns --port 7363 --timeout 4 --expect 20 >/tmp/s37-c-leg.log 2>&1 &
    recv_c=$!
    sleep 1
    send_flow --port 7361 --count 20 >/tmp/s37-send-a.log 2>&1
    send_flow --port 7362 --count 20 >/tmp/s37-send-b.log 2>&1
    send_flow --port 7363 --count 20 >/tmp/s37-send-c.log 2>&1
    if wait "$recv_a"; then da=ok; else da=bad; fi
    if wait "$recv_b"; then db=ok; else db=bad; fi
    if wait "$recv_c"; then dc=ok; else dc=bad; fi
    arrived_a=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=[^ ]* tos_set=[^ ]* in_ifindex=\([0-9]*\).*/\1/p' /tmp/s37-a.log)
    arrived_b=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=[^ ]* tos_set=[^ ]* in_ifindex=\([0-9]*\).*/\1/p' /tmp/s37-b.log)
    arrived_c=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=[^ ]* tos_set=[^ ]* in_ifindex=\([0-9]*\).*/\1/p' /tmp/s37-c-leg.log)

    ctl del "$id_c" >/dev/null 2>&1
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    $IP link del fs-r 2>/dev/null

    # The teardown reset (T080-38, F080-50): the redirect table is a
    # startup argument, so the reset is a restart without it - every later
    # scenario must not inherit this one's mapping. The reset proof: a
    # redirect rule whose target the (now absent) table cannot resolve
    # stays unpublished with the skip warning, exactly the unlisted-target
    # behavior this scenario pinned with the table in place.
    if ! restart_agent; then
        fail "$name" "the reset restart (without --redirect-table) failed: $(tail -2 "$AGENT_LOG")"
        return
    fi
    id_reset=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":7364}]' '[{"kind":"redirect","redirect_id":9}]' 2>/tmp/s37-reset.err) || id_reset=""
    ctl commit >/tmp/s37-reset-commit.log 2>&1
    # The published-section-only read: the grep must not count the staged row
    # the commit skipped (the dump's staged: section carries it too).
    published_reset=$(ctl dump 2>/dev/null | sed -n '1,/^staged:$/p' | grep -c '7364' || true)
    warned_reset=$(log_count 'skipping a staged rule' "$AGENT_LOG" 2>/dev/null)
    ctl del "${id_reset:-0}" >/dev/null 2>&1
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ -n "$id_a" ] || reason="$reason target-1-rejected:$(cat /tmp/s37-a.err)"
    [ -n "$id_b" ] || reason="$reason target-2-rejected:$(cat /tmp/s37-b.err)"
    [ -n "$id_c" ] || reason="$reason target-3-rejected:$(cat /tmp/s37-c.err)"
    [ "$published" = 2 ] || reason="$reason published=$published want=2"
    [ "$on_c" = 1 ] || reason="$reason fs-c-ifindex-lines=$on_c want=1"
    [ "$on_e" = 1 ] || reason="$reason fs-r-ifindex-lines=$on_e want=1"
    [ "$unlisted" = 0 ] || reason="$reason unlisted-target-published=$unlisted"
    [ "$unlisted_staged" = 1 ] || reason="$reason unlisted-target-not-visible-as-staged=$unlisted_staged want=1"
    # The reset receipt (F080-50): the restart without the table dropped the
    # mapping, so the rule that named it never published and the skip warning
    # is the proof. Both numbers belong to this verdict, not to a later
    # scenario reading the variables this function left behind.
    [ "$published_reset" -eq 0 ] 2>/dev/null ||
        reason="$reason the-reset-inherited-the-table (the redirect rule published: ${published_reset:-unreadable})"
    [ -n "$warned_reset" ] && [ "$warned_reset" -ge 1 ] 2>/dev/null ||
        reason="$reason the-reset-warning-not-logged=${warned_reset:-unreadable}"
    [ -n "$warned" ] && [ "$warned" -ge 1 ] 2>/dev/null || reason="$reason skip-warning-not-logged=${warned:-unreadable}"
    [ "${commit_named:-0}" -ge 1 ] 2>/dev/null ||
        reason="$reason commit-did-not-name-the-skipped-rule:[$(tail -1 /tmp/s37-commit.log 2>/dev/null)]"
    [ "$da" = ok ] || reason="$reason target-1-lost:$(last_recv /tmp/s37-a.log)"
    [ "$arrived_a" = "$FS_D_IFINDEX" ] || reason="$reason target-1-arrived-on=$arrived_a want=$FS_D_IFINDEX"
    [ "$db" = ok ] || reason="$reason target-2-lost:$(last_recv /tmp/s37-b.log)"
    [ "$arrived_b" = "$FS_S_IFINDEX" ] || reason="$reason target-2-arrived-on=$arrived_b want=$FS_S_IFINDEX"
    [ "$dc" = ok ] || reason="$reason unlisted-rule-blocked-traffic:$(last_recv /tmp/s37-c-leg.log)"
    [ "$arrived_c" = "$FS_B_IFINDEX" ] || reason="$reason unlisted-arrived-on=$arrived_c want=$FS_B_IFINDEX"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s38() {
    name="S38 metrics-endpoint"
    # Metrics regression (683aa48): flowspec-metrics polls the same stats API
    # flowspecctl reads and serves the counters as Prometheus text, so a
    # per-rule series must equal the flowspecctl row it was rendered from. The
    # series carry the always-emitted vrf label from Phase C (decision 8.4), so
    # metric_rule_default reads exactly the `default` instance's row. The
    # sample action passes traffic (RFC 8955 7.3), which keeps the receiver as
    # a delivery check on top of the counter comparison.
    "$METRICS" --listen 127.0.0.1:9106 --socket "$SOCK" --poll-secs 1 \
        --vrf-table /tmp/qa-vrf.json >/tmp/s38-metrics.log 2>&1 &
    metrics_pid=$!
    up=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        if wget -q -O /tmp/s38-metrics.txt http://127.0.0.1:9106/metrics 2>/dev/null &&
            grep -q '^flowspec_agent_up 1$' /tmp/s38-metrics.txt; then
            up=yes
            break
        fi
        kill -0 "$metrics_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    if [ "$up" != yes ]; then
        kill "$metrics_pid" 2>/dev/null
        wait "$metrics_pid" 2>/dev/null
        fail "$name" "the metrics endpoint never reported a successful poll: $(tail -1 /tmp/s38-metrics.log 2>/dev/null)"
        return
    fi

    id=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":7364}]' \
        '[{"kind":"traffic-action","sample":true}]') || {
        kill "$metrics_pid" 2>/dev/null
        fail "$name" "the agent rejected the sample rule"
        return
    }
    if [ -z "$id" ]; then
        kill "$metrics_pid" 2>/dev/null
        fail "$name" "the agent returned no rule id"
        return
    fi
    recv_in_netns --port 7364 --timeout 3 --expect 20 >/tmp/s38-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7364 --count 20 >/tmp/s38-send.log 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    ctl stats >/tmp/s38-stats.txt 2>/dev/null
    matched=$(awk -v id="$id" '$1 == id { print $2; exit }' /tmp/s38-stats.txt)
    sampled=$(awk -v id="$id" '$1 == id { print $4; exit }' /tmp/s38-stats.txt)

    # The poll interval is one second, so scrape again until the snapshot is
    # the one taken after the traffic (a scrape can only be newer, never
    # older, than the poll that rendered it).
    metric_matched=""
    metric_sampled=""
    tries=0
    while [ "$tries" -lt 5 ]; do
        wget -q -O /tmp/s38-metrics.txt http://127.0.0.1:9106/metrics 2>/dev/null
        metric_matched=$(metric_rule_default /tmp/s38-metrics.txt flowspec_rule_matched_packets "$id")
        metric_sampled=$(metric_rule_default /tmp/s38-metrics.txt flowspec_rule_sampled_packets "$id")
        if [ -n "$metric_matched" ] && [ "$metric_matched" = "$matched" ] && [ "$metric_sampled" = "$sampled" ]; then
            break
        fi
        tries=$((tries + 1))
        sleep 1
    done
    kill "$metrics_pid" 2>/dev/null
    wait "$metrics_pid" 2>/dev/null
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    blue_up=$(grep -c '^flowspec_vrf_up{vrf="blue"} 1$' /tmp/s38-metrics.txt 2>/dev/null || true)

    reason=""
    [ "$delivered" = ok ] || reason="$reason delivery-gap:$(last_recv /tmp/s38-recv.log)"
    case "$matched" in
    '' | 0) reason="$reason ctl-matched=$matched (no traffic reached the rule)" ;;
    esac
    [ "$sampled" = "$matched" ] || reason="$reason ctl-sampled=$sampled ctl-matched=$matched"
    [ "$metric_matched" = "$matched" ] || reason="$reason metric-matched=${metric_matched:-missing} ctl-matched=$matched"
    [ "$metric_sampled" = "$sampled" ] || reason="$reason metric-sampled=${metric_sampled:-missing} ctl-sampled=$sampled"
    [ "$blue_up" = 1 ] || reason="$reason exporter-did-not-poll-blue (flowspec_vrf_up{vrf=blue} 1 missing)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# The SAFI-134 scenarios (S39, S39b, S39c) drive one gobgpd that serves the
# RD-scoped family; it is a separate daemon from the SAFI-133 one S31 starts.
# Returns non-zero when the gRPC API never answered, and leaves `gobgpd_pid`
# for the caller to kill.
start_gobgpd_vpn() {
    cat >/tmp/s39-gobgpd.conf <<'EOF'
[global.config]
  as = 65001
  router-id = "192.168.100.1"
  port = 179

[[global.afi-safis]]
  [global.afi-safis.config]
    afi-safi-name = "l3vpn-ipv4-flowspec"
EOF
    "$GOBGPD" -f /tmp/s39-gobgpd.conf --api-hosts 127.0.0.1:50051 --pprof-disable \
        --metrics-path= >/tmp/s39-gobgpd.log 2>&1 &
    gobgpd_pid=$!
    tries=0
    while [ "$tries" -lt 15 ]; do
        if "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v4 list >/tmp/s39-boot-list.log 2>&1; then
            return 0
        fi
        kill -0 "$gobgpd_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    return 1
}

# The RD 65000:1 frame S39 installs: dst 192.168.100.2/32 + ip-protocol udp,
# shared by S39b and S39c so the enforced flow is the same one.
S39_VPN_NLRI=110000fde8000000010120c0a86402038111

scenario_s39() {
    name="S39 safi-134-enforcement"
    # SAFI 134 enforcement (design 4.7, RFC 8955 section 8): a VPN Flow Spec is
    # a route distinguisher followed by the section 4.2 components, framed by
    # the outer length. gobgpd carries the family (AFI 1, SAFI 134) on the same
    # calls as SAFI 133, so the scenario injects three paths and lets the
    # adapter install them: the two whose RD the QA VRF table maps to `blue`
    # must be enforced in that instance only, and the third, whose RD no VRF
    # claims, must be refused at the agent and reach neither instance. The QA
    # agent runs with the shared VRF table from its first start (design 7.2),
    # so this needs no restart.
    cat >/tmp/s39-gobgpd.conf <<'EOF'
[global.config]
  as = 65001
  router-id = "192.168.100.1"
  port = 179

[[global.afi-safis]]
  [global.afi-safis.config]
    afi-safi-name = "l3vpn-ipv4-flowspec"
EOF
    "$GOBGPD" -f /tmp/s39-gobgpd.conf --api-hosts 127.0.0.1:50051 --pprof-disable \
        --metrics-path= >/tmp/s39-gobgpd.log 2>&1 &
    gobgpd_pid=$!
    ready=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        if "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v4 list >/tmp/s39-boot-list.log 2>&1; then
            ready=yes
            break
        fi
        kill -0 "$gobgpd_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    if [ "$ready" != yes ]; then
        kill "$gobgpd_pid" 2>/dev/null
        wait "$gobgpd_pid" 2>/dev/null
        fail "$name" "the gobgpd SAFI-134 table never answered: $(tail -1 /tmp/s39-gobgpd.log 2>/dev/null)"
        return
    fi

    # The three paths, each a discard action, injected without --agent: the lab
    # tool keeps refusing to install VPN families, so the adapter is the only
    # enforcement entry point.
    #   codec    RD 65000:1, dst 192.0.2.0/24 + ip-protocol tcp: frames as 16
    #            octets and is the same NLRI the converter unit test pins
    #            (crates/flowspec-gobgp/src/convert/tests.rs), kept so wire
    #            coverage does not regress;
    #   enforce  RD 65000:1, dst 192.168.100.2/32 + ip-protocol udp: the QA
    #            flow's components, and the frame the assertion measures;
    #   unmapped RD 65000:3, the same components: no VRF in /tmp/qa-vrf.json
    #            claims it, so the agent must refuse it.
    codec_nlri=100000fde8000000010118c00002038106
    vpn_nlri=110000fde8000000010120c0a86402038111
    unmapped_nlri=110000fde8000000030120c0a86402038111
    warm_blue
    injected=0
    : >/tmp/s39-inject.log
    for frame in "$codec_nlri" "$vpn_nlri" "$unmapped_nlri"; do
        "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v4 add --nlri "$frame" \
            --action '[{"kind":"discard"}]' >>/tmp/s39-inject.log 2>&1 || injected=1
    done
    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v4 list >/tmp/s39-list.log 2>&1
    listed=$?

    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family vpn-v4 --poll-secs 1 \
        >/tmp/s39-adapter.log 2>&1 &
    adapter_pid=$!
    # Wait until a poll has installed both mapped frames in `blue` (bounded so a
    # dead adapter fails here instead of hanging): the dump re-emits the
    # RD-framed NLRI, so the two component strings identify them.
    mapped=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl --vrf blue dump >/tmp/s39-blue-dump.txt 2>/dev/null
        if grep -q 'c0a86402' /tmp/s39-blue-dump.txt && grep -q 'c00002038106' /tmp/s39-blue-dump.txt; then
            mapped=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done

    # Enforcement and scope in one measurement: the blue path enters through
    # fs-e (VRF blue) and must be dropped, while the default path enters
    # through fs-a (VRF default) to the same address and port and must be
    # delivered. The second half is what "not widened to default" means.
    recv_in_netns --bind "$B_IP" --port 7460 --timeout 3 --expect 0 >/tmp/s39-blue-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue --port 7460 --count 20 >/tmp/s39-blue-send.log 2>&1
    if wait "$recv_pid"; then blue_blocked=ok; else blue_blocked=bad; fi

    recv_in_netns --bind "$B_IP" --port 7460 --timeout 3 --expect 20 >/tmp/s39-default-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7460 --count 20 >/tmp/s39-default-send.log 2>&1
    if wait "$recv_pid"; then default_passed=ok; else default_passed=bad; fi

    # The unmapped RD: the agent owns the mapping, so it refuses the rule and
    # the adapter reports it through the existing unsatisfied path. Both dump
    # counts are taken before the refusal is waited for, so the comparison
    # covers the whole window in which the adapter could have installed it.
    ctl --vrf blue dump >/tmp/s39-blue-before.txt 2>/dev/null
    ctl --vrf default dump >/tmp/s39-default-before.txt 2>/dev/null
    blue_before=$(grep -c '"rule_id"' /tmp/s39-blue-before.txt || true)
    default_before=$(grep -c '"rule_id"' /tmp/s39-default-before.txt || true)
    refused=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        # the adapter names the RD and says what it did with the rule; the
        # wording is "route distinguisher <rd> maps to no VRF; ...", so the
        # stable half is the phrase, not the agent's "is not mapped to a VRF".
        if grep -q 'maps to no VRF' /tmp/s39-adapter.log 2>/dev/null; then
            refused=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    ctl --vrf blue dump >/tmp/s39-blue-after.txt 2>/dev/null
    ctl --vrf default dump >/tmp/s39-default-after.txt 2>/dev/null
    blue_after=$(grep -c '"rule_id"' /tmp/s39-blue-after.txt || true)
    default_after=$(grep -c '"rule_id"' /tmp/s39-default-after.txt || true)
    rd_logged=$(grep -c '65000:3' /tmp/s39-adapter.log 2>/dev/null || true)
    blue_unmapped=$(grep -c "$unmapped_nlri" /tmp/s39-blue-after.txt || true)
    default_unmapped=$(grep -c "$unmapped_nlri" /tmp/s39-default-after.txt || true)

    # The flat control path has no RD field either: the same frame offered as a
    # SAFI-133 NLRI must be rejected instead of being read as a different rule
    # (the first component octet after the length is the RD type 00, which no
    # SAFI-133 component type matches).
    ctl add-nlri --nlri "$vpn_nlri" --family ipv4 >/tmp/s39-ctl.log 2>&1
    ctl_status=$?

    kill "$adapter_pid" 2>/dev/null
    wait "$adapter_pid" 2>/dev/null
    kill "$gobgpd_pid" 2>/dev/null
    wait "$gobgpd_pid" 2>/dev/null
    ctl --vrf blue flush >/dev/null 2>&1
    ctl --vrf blue commit >/dev/null 2>&1
    ctl --vrf default flush >/dev/null 2>&1
    ctl --vrf default commit >/dev/null 2>&1

    reason=""
    [ "$injected" -eq 0 ] || reason="$reason vpn-inject-failed:$(tail -1 /tmp/s39-inject.log)"
    [ "$listed" -eq 0 ] || reason="$reason vpn-list-failed:$(tail -1 /tmp/s39-list.log)"
    [ "$mapped" = yes ] ||
        reason="$reason mapped-frame-not-installed:blue-dump-rows=$(grep -c '"rule_id"' /tmp/s39-blue-dump.txt 2>/dev/null || true)-adapter=[$(tail -1 /tmp/s39-adapter.log 2>/dev/null)]"
    [ "$blue_blocked" = ok ] || reason="$reason mapped-rule-not-enforced:$(last_recv /tmp/s39-blue-recv.log)"
    [ "$default_passed" = ok ] || reason="$reason mapped-rule-widened-to-default:$(last_recv /tmp/s39-default-recv.log)"
    if [ "$blue_after" != "$blue_before" ] || [ "$default_after" != "$default_before" ]; then
        reason="$reason unmapped-rd-installed:blue=$blue_before->$blue_after default=$default_before->$default_after"
    fi
    if [ "${blue_unmapped:-0}" != 0 ] || [ "${default_unmapped:-0}" != 0 ]; then
        reason="$reason unmapped-rd-installed:frame-in-dumps blue=$blue_unmapped default=$default_unmapped"
    fi
    if [ "$refused" != yes ] || [ "${rd_logged:-0}" -lt 1 ] 2>/dev/null; then
        reason="$reason unmapped-rd-not-reported:[$(grep '65000:3' /tmp/s39-adapter.log 2>/dev/null | tail -1)]"
    fi
    [ "$ctl_status" -ne 0 ] || reason="$reason flat-path-accepted-an-rd-framed-nlri"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s39b() {
    name="S39b safi-134-withdraw"
    # The lifecycle half of SAFI 134 (adapter F1/F2): withdrawing the advertised
    # path must remove the rule from the VRF that enforced it, the VRF's dump
    # must shrink by that rule, and the flow must be delivered again. Rule id 1
    # is also the id a `default` rule would hold, so the scenario pins that the
    # withdrawal names `blue` and leaves `default` alone.
    if ! start_gobgpd_vpn; then
        kill "$gobgpd_pid" 2>/dev/null
        wait "$gobgpd_pid" 2>/dev/null
        fail "$name" "the gobgpd SAFI-134 table never answered: $(tail -1 /tmp/s39-gobgpd.log 2>/dev/null)"
        return
    fi
    warm_blue
    injected=0
    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v4 add --nlri "$S39_VPN_NLRI" \
        --action '[{"kind":"discard"}]' >/tmp/s39b-inject.log 2>&1 || injected=1
    # the lab tool's own read path has to see the path the adapter will install
    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v4 list >/tmp/s39b-list.log 2>&1
    listed=$?
    listed_paths=$(grep -c "$S39_VPN_NLRI" /tmp/s39b-list.log || true)
    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family vpn-v4 --poll-secs 1 \
        >/tmp/s39b-adapter.log 2>&1 &
    adapter_pid=$!
    installed=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl --vrf blue dump >/tmp/s39b-blue.txt 2>/dev/null
        if grep -q "$S39_VPN_NLRI" /tmp/s39b-blue.txt; then
            installed=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    before=$(grep -c '"rule_id"' /tmp/s39b-blue.txt || true)
    ctl --vrf default dump >/tmp/s39b-default-before.txt 2>/dev/null
    default_before=$(grep -c '"rule_id"' /tmp/s39b-default-before.txt || true)

    # the enforced half: while the route is advertised the blue path is dropped
    recv_in_fsb2 --bind "$B_IP" --port 7461 --timeout 3 --expect 0 >/tmp/s39b-blocked.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue --port 7461 --count 20 >/tmp/s39b-blocked-send.log 2>&1
    if wait "$recv_pid"; then blocked=ok; else blocked=bad; fi

    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v4 del --nlri "$S39_VPN_NLRI" \
        --action '[{"kind":"discard"}]' >/tmp/s39b-del.log 2>&1
    withdrawn=$?
    shrunk=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl --vrf blue dump >/tmp/s39b-blue-after.txt 2>/dev/null
        if ! grep -q "$S39_VPN_NLRI" /tmp/s39b-blue-after.txt; then
            shrunk=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    after=$(grep -c '"rule_id"' /tmp/s39b-blue-after.txt || true)

    # and the traffic is delivered again, which is what the withdrawal is for
    recv_in_fsb2 --bind "$B_IP" --port 7462 --timeout 3 --expect 20 >/tmp/s39b-delivered.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue --port 7462 --count 20 >/tmp/s39b-delivered-send.log 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    ctl --vrf default dump >/tmp/s39b-default-after.txt 2>/dev/null
    default_after=$(grep -c '"rule_id"' /tmp/s39b-default-after.txt || true)
    scoped_log=$(grep -c 'withdrawn from the instance that enforced it' /tmp/s39b-adapter.log 2>/dev/null || true)

    kill "$adapter_pid" 2>/dev/null
    wait "$adapter_pid" 2>/dev/null
    kill "$gobgpd_pid" 2>/dev/null
    wait "$gobgpd_pid" 2>/dev/null
    ctl --vrf blue flush >/dev/null 2>&1
    ctl --vrf blue commit >/dev/null 2>&1
    ctl --vrf default flush >/dev/null 2>&1
    ctl --vrf default commit >/dev/null 2>&1

    reason=""
    [ "$injected" -eq 0 ] || reason="$reason inject-failed:$(tail -1 /tmp/s39b-inject.log)"
    [ "$listed" -eq 0 ] || reason="$reason vpn-list-failed:$(tail -1 /tmp/s39b-list.log)"
    [ "${listed_paths:-0}" -ge 1 ] 2>/dev/null ||
        reason="$reason vpn-list-missing-the-path:[$(cat /tmp/s39b-list.log 2>/dev/null)]"
    [ "$installed" = yes ] ||
        reason="$reason adapter-never-installed:blue-rows=$before-[$(tail -1 /tmp/s39b-adapter.log 2>/dev/null)]"
    [ "$blocked" = ok ] || reason="$reason mapped-rule-not-enforced:$(last_recv /tmp/s39b-blocked.log)"
    [ "$withdrawn" -eq 0 ] || reason="$reason inject-del-failed:$(tail -1 /tmp/s39b-del.log)"
    [ "$shrunk" = yes ] || reason="$reason blue-dump-did-not-shrink:$before->$after"
    [ "$after" -lt "$before" ] 2>/dev/null || reason="$reason blue-dump-count=$after-want-lt-$before"
    [ "$delivered" = ok ] || reason="$reason withdrawal-not-effective:$(last_recv /tmp/s39b-delivered.log)"
    [ "$default_before" = "$default_after" ] ||
        reason="$reason default-instance-changed:$default_before->$default_after"
    [ "${scoped_log:-0}" -ge 1 ] 2>/dev/null ||
        reason="$reason withdrawal-not-logged-with-its-instance"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s39c() {
    name="S39c safi-134-remap"
    # A remap is the operator moving a tenant (adapter F3): after the RD points
    # at `default`, exactly one instance enforces the rule and the flows follow
    # the enforcement — the blue path is delivered again and the default path
    # is dropped.
    if ! start_gobgpd_vpn; then
        kill "$gobgpd_pid" 2>/dev/null
        wait "$gobgpd_pid" 2>/dev/null
        fail "$name" "the gobgpd SAFI-134 table never answered: $(tail -1 /tmp/s39-gobgpd.log 2>/dev/null)"
        return
    fi
    warm_blue
    injected=0
    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v4 add --nlri "$S39_VPN_NLRI" \
        --action '[{"kind":"discard"}]' >/tmp/s39c-inject.log 2>&1 || injected=1
    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family vpn-v4 --poll-secs 1 \
        >/tmp/s39c-adapter.log 2>&1 &
    adapter_pid=$!
    installed=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl --vrf blue dump >/tmp/s39c-blue-before.txt 2>/dev/null
        if grep -q "$S39_VPN_NLRI" /tmp/s39c-blue-before.txt; then
            installed=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done

    # the operator moves RD 65000:1 from blue to default
    cat >/tmp/qa-vrf.json <<'EOF'
{
  "ifaces": [
    {"iface": "fs-a", "vrf": "default"},
    {"iface": "fs-e", "vrf": "blue"},
    {"iface": "fs-g", "vrf": "blue"}
  ],
  "rds": [
    {"rd-as2": {"asn": 65000, "assigned": 1}, "vrf": "default"}
  ]
}
EOF
    moved=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl --vrf default dump >/tmp/s39c-default-after.txt 2>/dev/null
        ctl --vrf blue dump >/tmp/s39c-blue-after.txt 2>/dev/null
        if grep -q "$S39_VPN_NLRI" /tmp/s39c-default-after.txt &&
            ! grep -q "$S39_VPN_NLRI" /tmp/s39c-blue-after.txt; then
            moved=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    blue_rows=$(grep -c "$S39_VPN_NLRI" /tmp/s39c-blue-after.txt 2>/dev/null || true)
    default_rows=$(grep -c "$S39_VPN_NLRI" /tmp/s39c-default-after.txt 2>/dev/null || true)

    # the blue path (fs-e) is delivered again; the default path (fs-a) is dropped
    recv_in_fsb2 --bind "$B_IP" --port 7463 --timeout 3 --expect 20 >/tmp/s39c-blue-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue --port 7463 --count 20 >/tmp/s39c-blue-send.log 2>&1
    if wait "$recv_pid"; then blue_delivered=ok; else blue_delivered=bad; fi

    recv_in_netns --bind "$B_IP" --port 7464 --timeout 3 --expect 0 >/tmp/s39c-default-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7464 --count 20 >/tmp/s39c-default-send.log 2>&1
    if wait "$recv_pid"; then default_blocked=ok; else default_blocked=bad; fi

    kill "$adapter_pid" 2>/dev/null
    wait "$adapter_pid" 2>/dev/null
    kill "$gobgpd_pid" 2>/dev/null
    wait "$gobgpd_pid" 2>/dev/null
    # put the shared table back for the rest of the batch, then empty both
    # instances of anything a failure left behind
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
    ctl --vrf default flush >/dev/null 2>&1
    ctl --vrf default commit >/dev/null 2>&1
    ctl --vrf blue flush >/dev/null 2>&1
    ctl --vrf blue commit >/dev/null 2>&1

    reason=""
    [ "$injected" -eq 0 ] || reason="$reason inject-failed:$(tail -1 /tmp/s39c-inject.log)"
    [ "$installed" = yes ] ||
        reason="$reason adapter-never-installed:$(tail -1 /tmp/s39c-adapter.log 2>/dev/null)"
    [ "$moved" = yes ] ||
        reason="$reason remap-not-reconciled:default=$default_rows-blue=$blue_rows-[$(grep -c 'withdrawing it from the instance' /tmp/s39c-adapter.log 2>/dev/null || true)]"
    [ "$blue_rows" = 0 ] || reason="$reason old-instance-still-enforces:$blue_rows"
    [ "$default_rows" = 1 ] || reason="$reason new-instance-rows=$default_rows-want=1"
    [ "$blue_delivered" = ok ] || reason="$reason blue-path-still-dropped:$(last_recv /tmp/s39c-blue-recv.log)"
    [ "$default_blocked" = ok ] || reason="$reason default-path-not-dropped:$(last_recv /tmp/s39c-default-recv.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# --- S40/S41/S43: the Phase 1 data-plane changes that shipped (parser
# coverage, counter migration, rate refinement). S42 is intentionally absent:
# the dp-dscp change was rejected at the verifier wall and reverted, so DSCP
# semantics are unchanged (S5b/S8/S21 cover the existing behaviour) ---

scenario_s40() {
    name="S40 parser-coverage"
    # Parser expansion (ac7874e): the version-dispatch resolves QinQ (two VLAN
    # tags), MPLS unicast (single label, bottom-of-stack set) and PPPoE session
    # (code 0, PPP proto 0x0021) to the same IP offset+version scalars. Before
    # the change those ethertypes returned None, so the packet bumped the
    # global no-match row and bypassed every rule; now each must resolve its
    # inner IPv4 header, so a dst-prefix discard rule on $B_IP counts every
    # forged frame as Dropped. The per-rule Dropped counter is the proof: a
    # parse that failed cannot produce a PacketView, so it can never match the
    # dst-prefix component.
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]'
    # The negative control: a rule on an address no forged frame carries. Its
    # Dropped counter must stay 0 through every burst below - if the forge's
    # frames bled into an unrelated rule's counters, the per-encapsulation
    # assertions above would pass on leakage instead of classification.
    id_neg=$(add_rule '[{"type":"dst-prefix","addr":"192.0.2.1","prefix_len":32}]' '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the negative-control rule"
        return
    }
    reason=""
    for spec in "qinq 7401" "mpls 7402" "pppoe 7403"; do
        # spec is a fixed "<encap> <port>" pair; splitting it into the two
        # positional parameters the next lines read is the intent.
        # shellcheck disable=SC2086
        set -- $spec
        encap=$1
        port=$2
        id=$(add_rule "$match" '[{"kind":"discard"}]') || {
            reason="$reason $encap-rule-rejected"
            continue
        }
        if [ -z "$id" ]; then
            reason="$reason $encap-rule-not-installed"
            continue
        fi
        # The verdict receiver covers the whole burst: a classified frame is
        # dropped at tc egress and never reaches it.
        recv_in_netns --bind "$B_IP" --port "$port" --timeout 4 --expect 0 >"/tmp/s40-$encap-verdict.log" 2>&1 &
        recv_pid=$!
        sleep 1
        if ! forge_send --port "$port" --count 20 --pps 100 --encap "$encap" >"/tmp/s40-$encap-send.log" 2>&1; then
            # A non-zero forge exit is not fatal on its own: the per-rule
            # counters below are authoritative (a frame a drop rule consumes
            # at tc egress surfaces as ENOBUFS on the sender yet still bumps
            # the rule), so the count decides whether the encapsulation was
            # classified.
            forge_rc=$?
        else
            forge_rc=0
        fi
        if wait "$recv_pid"; then verdict=ok; else verdict=bad; fi
        dropped=$(rule_stat "$id" 5)
        matched=$(rule_stat "$id" 2)
        neg_dropped=$(rule_stat "$id_neg" 5)
        ctl del "$id" >/dev/null 2>&1
        ctl commit >/dev/null 2>&1
        [ "$verdict" = ok ] || reason="$reason $encap-verdict=$verdict (the drop rule's frames must never deliver): $(last_recv "/tmp/s40-$encap-verdict.log")"
        [ "$dropped" = 20 ] || reason="$reason $encap-dropped=$dropped-want=20(forge_rc=$forge_rc log=$(tail -1 "/tmp/s40-$encap-send.log"))"
        [ "$matched" = 20 ] || reason="$reason $encap-matched=$matched-want=20(forge_rc=$forge_rc)"
        [ "$neg_dropped" = 0 ] || reason="$reason $encap-negative-control-leaked=$neg_dropped-want=0"
    done

    ctl del "$id_neg" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s41() {
    name="S41 counter-migration"
    # c5da532: STATS/TOKENS are slot-indexed, so inserting a higher-precedence
    # rule shifts the target rule to a new slot. The commit must copy the rule's
    # per-CPU STATS row and TOKENS bucket to the new slot before the ACTIVE
    # flip: Matched must include the pre-shift packets and the bucket must not
    # be re-granted to a fresh burst. The policed rule spans /24 so the /32 rule
    # sorts ahead of it (a longer prefix wins precedence, wire.rs cmp_prefix),
    # and the ip-protocol udp component keeps the peer's ICMP port-unreachable
    # replies out of its bucket. The phase-B receiver is started before phase A
    # so the shift is measured with a minimal quiet gap after the bucket drains
    # (a long idle refills any bucket to its burst and would mask a re-grant).
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    match_r='[{"type":"dst-prefix","addr":"192.168.100.0","prefix_len":24},{"type":"ip-protocol","op":"eq","value":17}]'
    match_h='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"ip-protocol","op":"eq","value":17}]'
    id_r=$(add_rule "$match_r" '[{"kind":"rate-limit-packets","pps":200.0}]') || {
        fail "$name" "the agent rejected the policed rule"
        return
    }
    if [ -z "$id_r" ]; then
        fail "$name" "no rule id for the policed rule"
        return
    fi
    # The before-shift dump is taken here, before any traffic and before the
    # receiver: the layout is static from the add onward, and keeping console
    # I/O out of the phase-A-to-phase-B gap matters because the policed
    # bucket's burst is one second of its rate - a serial-line dump inside the
    # gap refills the bucket and would fake a re-grant.
    ctl dump >/tmp/s41-before.txt 2>/dev/null
    slot_before=$(awk -v r="$id_r" 'BEGIN { n = 0 } /"rule_id":/ { id = $2; sub(/,.*/, "", id); if (id == r) print n; n += 1 }' /tmp/s41-before.txt)
    # A raced dump (read before the commit's flip was visible) lacks the rule;
    # two bounded retries re-read the same static layout.
    if [ -z "$slot_before" ]; then
        sleep 0.3
        ctl dump >/tmp/s41-before.txt 2>/dev/null
        slot_before=$(awk -v r="$id_r" 'BEGIN { n = 0 } /"rule_id":/ { id = $2; sub(/,.*/, "", id); if (id == r) print n; n += 1 }' /tmp/s41-before.txt)
    fi
    if [ -z "$slot_before" ]; then
        sleep 0.5
        ctl dump >/tmp/s41-before.txt 2>/dev/null
        slot_before=$(awk -v r="$id_r" 'BEGIN { n = 0 } /"rule_id":/ { id = $2; sub(/,.*/, "", id); if (id == r) print n; n += 1 }' /tmp/s41-before.txt)
    fi
    recv_in_netns --port 7402 --timeout 6 --expect 200 >/tmp/s41-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    # Phase A drains the 200-packet burst: 1,200 packets at 1,200 pps to an
    # unlistened port, so the bucket ends in steady state (~0 tokens).
    send_flow --cpu 1 --port 7401 --count 1200 --pps 1200 >/tmp/s41-a.log 2>&1
    matched_a=$(rule_stat "$id_r" 2)
    # Insert the higher-precedence rule and publish: the policed rule moves
    # from slot 0 to slot 1.
    id_h=$(add_rule "$match_h" '[{"kind":"traffic-action","sample":true,"terminal":true}]') || id_h=""
    matched_shift=$(rule_stat "$id_r" 2)
    # Phase B offers 200 packets right after the shift: a carried-over steady
    # bucket admits only the refill (about 200 pps times the 0.2 s offer plus
    # the milliseconds the add takes), while a re-granted bucket admits a
    # fresh 200-packet burst and delivers the whole offer. No console I/O in
    # this gap - the post-shift layout is dumped after phase B instead (the
    # layout persists).
    send_flow --cpu 1 --port 7402 --count 200 --pps 1000 >/tmp/s41-b.log 2>&1
    wait "$recv_pid"
    delivered=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s41-recv.log)
    matched_final=$(rule_stat "$id_r" 2)
    ctl dump >/tmp/s41-after.txt 2>/dev/null
    slot_after=$(awk -v r="$id_r" 'BEGIN { n = 0 } /"rule_id":/ { id = $2; sub(/,.*/, "", id); if (id == r) print n; n += 1 }' /tmp/s41-after.txt)
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ -n "$id_h" ] || reason="$reason the-higher-precedence-rule-was-rejected"
    [ "$slot_before" = 0 ] || reason="$reason slot-before=${slot_before:-missing}-want=0 id=$id_r dump=$(head -c 300 /tmp/s41-before.txt 2>/dev/null | tr '\n' ' ')"
    [ "$slot_after" = 1 ] || reason="$reason slot-after=${slot_after:-missing}-want=1"
    [ "$matched_a" = 1200 ] || reason="$reason matched-before-shift=$matched_a-want=1200"
    [ "$matched_shift" = "$matched_a" ] || reason="$reason matched-after-shift=$matched_shift-want=$matched_a (the slot move reset the counters?)"
    [ "$matched_final" = "$((matched_a + 200))" ] || reason="$reason matched-final=$matched_final-want=$((matched_a + 200))"
    if [ -z "$delivered" ] || [ "$delivered" -lt 1 ] || [ "$delivered" -gt 130 ]; then
        reason="$reason phase-b-delivered=$delivered-want-in[1,130] (a re-granted burst delivers ~200)"
    fi
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s43() {
    name="S43 rate-burst-floor"
    # Fractional refill (b38fcdf, d50f197) drops the minimum byte burst from
    # 64 KiB to one 1500-octet frame: a byte-rate bucket is clamped to
    # max(rate, MIN_BYTE_BURST), so a 2000 B/s rule admits only max(2000,1500) =
    # 2000 octets of burst (= 2 packets of the 1000-octet cost) and then refills
    # continuously at 2000 B/s. Over a ~1 s, 100-packet offer at 100 pps the
    # model therefore admits roughly the 2-packet burst plus ~2 packets of
    # refill (~4), where the old 64 KiB floor admitted ~65 upfront. The [1, 10]
    # window is derived from the documented model constants (MIN_BYTE_BURST =
    # one frame, the 2000 B/s rate, the 1000-octet cost) and stays far under the
    # ~65 the retired floor would have delivered.
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    id=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]' '[{"kind":"rate-limit","bytes_per_sec":2000.0}]') || {
        fail "$name" "the agent rejected the burst-floor rate rule"
        return
    }
    if [ -z "$id" ]; then
        fail "$name" "the agent returned no rule id"
        return
    fi
    recv_in_netns --port 7412 --timeout 4 >/tmp/s43-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --cpu 1 --port 7412 --count 100 --size 1000 --pps 100 >/tmp/s43-send.log 2>&1
    wait "$recv_pid"
    received=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s43-recv.log)
    dropped=$(rule_stat "$id" 5)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    if [ -n "$received" ] && [ "$received" -ge 1 ] && [ "$received" -le 10 ]; then
        pass "$name"
    else
        fail "$name" "received=$received dropped=$dropped want received in [1,10] (the 64 KiB floor would deliver ~65) $(last_recv /tmp/s43-recv.log)"
    fi
}

scenario_s44() {
    name="S44 contain-equivalence"
    # C8 of the containment design (.omo/study-050/candidate-e-design.md 2.6,
    # Phase B obligations in 6): the capped candidate walk and the
    # whole-or-nothing fallback into the shipped tier chain must produce the
    # same verdict and the same per-rule counters. The two branches are built
    # to agree (2.5), so a verdict cannot tell them apart: which branch a
    # packet took is read from the entry's own counters, exposed by the metrics
    # endpoint (flowspec_contain_capped_packets,
    # flowspec_contain_fallback_packets, flowspec_contain_candidate_total).
    #
    # Shape 1 (capped): one dst-prefix /32 + dst-port rule. Its bucket is the
    # packet's whole candidate list, so the capped counter advances once per
    # packet and the candidate total by exactly one per packet (the rule the
    # walk planned).
    # Shape 2 (overflow): the same rule plus 65 rules whose first component is
    # a dst-port pair. A rule without a destination-prefix first component is
    # never a trie key, so it lives in the family's always suffix (2.1), and 65
    # of them push that suffix past the 64-candidate cap: every IPv4 packet
    # evaluates nothing in the containment walk and takes the tier chain. The
    # same traffic must leave the same verdict (dropped, nothing delivered) and
    # move the rule's counters by the same amount.
    #
    # The capped COUNTER is a floor, not an equality: any IP packet the window
    # picks up that does not overflow (an MLD report or an NDP datagram, whose
    # families carry no rules in either shape) takes the capped branch with an
    # empty candidate set and adds one capped with zero candidates (batch r1
    # measured capped=31 candidates=30 on exactly such a stray). The exact
    # pins are the candidate total, the fallback counter, the per-rule
    # counters and the delivery; the capped counter is asserted from below.
    port=7480
    n=30
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    if ! start_metrics; then
        fail "$name" "the metrics endpoint never reported a successful poll: $(tail -1 /tmp/contain-metrics.log 2>/dev/null)"
        return
    fi
    id=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":'"$port"'}]' '[{"kind":"discard"}]') || id=""
    if [ -z "$id" ]; then
        stop_metrics
        fail "$name" "the agent rejected the containment target rule"
        return
    fi
    base=$(contain_counters) || base=""
    if [ -z "$base" ]; then
        stop_metrics
        fail "$name" "the metrics endpoint served no containment series: $(tail -1 /tmp/contain-metrics.txt 2>/dev/null)"
        return
    fi

    recv_in_netns --port "$port" --timeout 3 --expect 0 >/tmp/s44-capped-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count "$n" >/tmp/s44-capped-send.log 2>&1
    if wait "$recv_pid"; then capped_delivered=ok; else capped_delivered=bad; fi
    capped_triple=$(contain_advance "$n" "$(branch_total "$base")") || capped_triple=""
    capped_deltas=$(contain_deltas "$base" "$capped_triple") || true
    capped_matched=$(rule_stat "$id" 2)
    capped_dropped=$(rule_stat "$id" 5)

    # Shape 2: stage the 65 always-suffix rules and publish them in one commit
    # (65 committing adds would be 65 flips for one table shape).
    i=0
    staged=0
    while [ "$i" -lt 65 ]; do
        filler=$((31000 + i))
        fid=$(ctl add --match '[{"type":"dst-port","op":"eq","value":'"$filler"'}]' \
            --action '[{"kind":"discard"}]' 2>/dev/null |
            sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
        if [ -z "$fid" ]; then
            break
        fi
        staged=$((staged + 1))
        i=$((i + 1))
    done
    ctl commit >/dev/null 2>&1
    installed=$(dump_count)
    base=$(contain_counters) || base=""
    if [ -z "$base" ]; then
        stop_metrics
        fail "$name" "the metrics endpoint stopped serving the containment series before the overflow shape"
        return
    fi

    recv_in_netns --port "$port" --timeout 3 --expect 0 >/tmp/s44-overflow-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count "$n" >/tmp/s44-overflow-send.log 2>&1
    if wait "$recv_pid"; then overflow_delivered=ok; else overflow_delivered=bad; fi
    overflow_triple=$(contain_advance "$n" "$(branch_total "$base")") || overflow_triple=""
    overflow_deltas=$(contain_deltas "$base" "$overflow_triple") || true
    overflow_matched=$(rule_stat "$id" 2)
    overflow_dropped=$(rule_stat "$id" 5)

    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    stop_metrics
    hint "S44 deltas (capped fallbacks candidates): capped=$capped_deltas overflow=$overflow_deltas"

    reason=""
    [ "$staged" -eq 65 ] || reason="$reason staged-always-suffix=$staged"
    [ "$installed" = 66 ] || reason="$reason installed=$installed"
    [ "$capped_delivered" = ok ] || reason="$reason capped-shape-leaked:$(last_recv /tmp/s44-capped-recv.log)"
    cap1="$(counter_at "$capped_deltas" 1)"; [ "${cap1:-0}" -ge "$n" ] || reason="$reason capped-advance=${cap1:-none}-want->=$n"
    [ "$(counter_at "$capped_deltas" 2)" = 0 ] || reason="$reason capped-shape-fell-back=$(counter_at "$capped_deltas" 2)"
    [ "$(counter_at "$capped_deltas" 3)" = "$n" ] || reason="$reason capped-candidates=$(counter_at "$capped_deltas" 3)-want=$n(one planned rule per packet)"
    [ -n "$capped_matched" ] || reason="$reason no-stats-row-for-rule-$id"
    [ "$capped_matched" = "$n" ] || reason="$reason capped-matched=$capped_matched-want=$n"
    [ "$capped_dropped" = "$n" ] || reason="$reason capped-dropped=$capped_dropped-want=$n"
    [ "$overflow_delivered" = ok ] || reason="$reason overflow-shape-leaked:$(last_recv /tmp/s44-overflow-recv.log)"
    [ "$(counter_at "$overflow_deltas" 2)" = "$n" ] || reason="$reason overflow-fallbacks=$(counter_at "$overflow_deltas" 2)-want=$n"
    # the overflow shape's capped counter is not pinned: a stray takes it with
    # an empty candidate set (see the stray note above)
    [ "$(counter_at "$overflow_deltas" 3)" = 0 ] || reason="$reason overflow-candidates=$(counter_at "$overflow_deltas" 3)-want=0(the-capped-walk-evaluated-nothing)"
    [ "$overflow_matched" = "$(( ${capped_matched:-0} + n ))" ] || reason="$reason overflow-matched=$overflow_matched-want=$(( ${capped_matched:-0} + n ))"
    [ "$overflow_dropped" = "$(( ${capped_dropped:-0} + n ))" ] || reason="$reason overflow-dropped=$overflow_dropped-want=$(( ${capped_dropped:-0} + n ))"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s45() {
    name="S45 contain-stale-key"
    # C2 of the containment design (2.6): each generation's trie maps a prefix
    # to the bucket holding exactly that prefix's rules, and the keys the
    # previous content of a buffer carried are deleted before the flip. A key
    # that survives selects a bucket that now belongs to another prefix, so the
    # packet walks a foreign bucket and skips the rules that should have
    # matched it: the skip lemma inverted, an unsoundness.
    #
    # The commits alternate the double buffer, so the third generation is where
    # this is testable: A' writes the buffer A wrote, whose trie still holds A's
    # /32 key while A' has no /32 rule at all. Bucket ids are assigned in first
    # appearance over the published order (C1) and the /32 rule sorts first, so
    # A's /32 key carries bucket id 0; in A' id 0 is the 10.0.0.0/24 bucket. A
    # stale key therefore makes the $B_IP packet walk the 10/24 rule (which
    # cannot match it), so nothing matches and the 192.168.100.0/24 rule that
    # should sample the packet stays flat.
    #
    # A->B deletes the /32 rule itself: the traffic on its port then falls to
    # the surviving /24 rule, so the deleted rule's stats row leaves the table
    # (the control plane reports only active slots) while the survivor's
    # Sampled row advances and the verdict flips from drop to pass.
    #
    # Candidate counts pin the layout at each step: the /32 packet plans its own
    # bucket plus its /24 parent (2 candidates) in A, and only the /24 bucket (1)
    # once the /32 rule is gone.
    port=7481
    n=20
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    if ! start_metrics; then
        fail "$name" "the metrics endpoint never reported a successful poll: $(tail -1 /tmp/contain-metrics.log 2>/dev/null)"
        return
    fi

    # Generation A: a /32 rule that sorts first, a foreign /24 bucket whose
    # rule cannot match $B_IP (it keeps a second bucket id in play), and the
    # /24 that contains $B_IP.
    s1=$(ctl add --match '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":'"$port"'}]' \
        --action '[{"kind":"discard"}]' 2>/dev/null |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    s2=$(ctl add --match '[{"type":"dst-prefix","addr":"10.0.0.0","prefix_len":24},{"type":"dst-port","op":"eq","value":'"$port"'}]' \
        --action '[{"kind":"traffic-action","sample":true}]' 2>/dev/null |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    q=$(ctl add --match '[{"type":"dst-prefix","addr":"192.168.100.0","prefix_len":24},{"type":"dst-port","op":"eq","value":'"$port"'}]' \
        --action '[{"kind":"traffic-action","sample":true}]' 2>/dev/null |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    ctl commit >/dev/null 2>&1
    gen_a=$(dump_count)
    if [ -z "$s1" ] || [ -z "$s2" ] || [ -z "$q" ]; then
        stop_metrics
        fail "$name" "generation A was rejected (s1=${s1:-none} s2=${s2:-none} q=${q:-none})"
        return
    fi
    base=$(contain_counters) || base=""
    if [ -z "$base" ]; then
        stop_metrics
        fail "$name" "the metrics endpoint served no containment series"
        return
    fi

    recv_in_netns --port "$port" --timeout 3 --expect 0 >/tmp/s45-a-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count "$n" >/tmp/s45-a-send.log 2>&1
    if wait "$recv_pid"; then a_delivered=ok; else a_delivered=bad; fi
    a_triple=$(contain_advance "$n" "$(branch_total "$base")") || a_triple=""
    a_deltas=$(contain_deltas "$base" "$a_triple") || true
    a_dropped=$(rule_stat "$s1" 5)
    a_sampled=$(rule_stat "$q" 4)

    # Generation B: the /32 rule is gone, so the $B_IP packet lands in the /24
    # bucket and the surviving rule must decide it.
    ctl del "$s1" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    gen_b=$(dump_count)
    b_stale_row=$(rule_stat "$s1" 2)
    base=$(contain_counters) || base=""
    recv_in_netns --port "$port" --timeout 3 --expect "$n" >/tmp/s45-b-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count "$n" >/tmp/s45-b-send.log 2>&1
    if wait "$recv_pid"; then b_delivered=ok; else b_delivered=bad; fi
    b_triple=$(contain_advance "$n" "$(branch_total "$base")") || b_triple=""
    b_deltas=$(contain_deltas "$base" "$b_triple") || true
    b_sampled=$(rule_stat "$q" 4)

    # Generation A': a real content change that lands in A's buffer, so A's /32
    # key must be deleted before the flip. The added rule goes to a prefix that
    # cannot contain $B_IP, so it changes the bucket list without touching this
    # packet's candidate count.
    a3=$(ctl add --match '[{"type":"dst-prefix","addr":"203.0.113.0","prefix_len":24},{"type":"dst-port","op":"eq","value":'"$port"'}]' \
        --action '[{"kind":"traffic-action","sample":true}]' 2>/dev/null |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    ctl commit >/dev/null 2>&1
    gen_a2=$(dump_count)
    base=$(contain_counters) || base=""
    recv_in_netns --port "$port" --timeout 3 --expect "$n" >/tmp/s45-a2-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count "$n" >/tmp/s45-a2-send.log 2>&1
    if wait "$recv_pid"; then a2_delivered=ok; else a2_delivered=bad; fi
    a2_triple=$(contain_advance "$n" "$(branch_total "$base")") || a2_triple=""
    a2_deltas=$(contain_deltas "$base" "$a2_triple") || true
    a2_sampled=$(rule_stat "$q" 4)

    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    stop_metrics
    hint "S45 deltas (capped fallbacks candidates): A=$a_deltas B=$b_deltas A'=$a2_deltas; survivor sampled A=$a_sampled B=$b_sampled A'=$a2_sampled"

    reason=""
    [ "$gen_a" = 3 ] || reason="$reason gen-a-rules=$gen_a"
    [ "$a_delivered" = ok ] || reason="$reason gen-a-leaked:$(last_recv /tmp/s45-a-recv.log)"
    [ "$(counter_at "$a_deltas" 1)" = "$n" ] || reason="$reason gen-a-capped=$(counter_at "$a_deltas" 1)-want=$n"
    [ "$(counter_at "$a_deltas" 2)" = 0 ] || reason="$reason gen-a-fallbacks=$(counter_at "$a_deltas" 2)"
    [ "$(counter_at "$a_deltas" 3)" = "$((2 * n))" ] || reason="$reason gen-a-candidates=$(counter_at "$a_deltas" 3)-want=$((2 * n))(the-/32-bucket-and-its-/24-parent)"
    [ "$a_dropped" = "$n" ] || reason="$reason gen-a-dropped=$a_dropped-want=$n"
    [ "$a_sampled" = 0 ] || reason="$reason gen-a-sampled=$a_sampled-want=0(the-deeper-rule-stopped-the-walk)"
    [ "$gen_b" = 2 ] || reason="$reason gen-b-rules=$gen_b"
    [ -z "$b_stale_row" ] || reason="$reason gen-b-deleted-rule-row-still-listed=$b_stale_row"
    [ "$b_delivered" = ok ] || reason="$reason gen-b-lost:$(last_recv /tmp/s45-b-recv.log)"
    [ "$(counter_at "$b_deltas" 2)" = 0 ] || reason="$reason gen-b-fallbacks=$(counter_at "$b_deltas" 2)"
    [ "$(counter_at "$b_deltas" 3)" = "$n" ] || reason="$reason gen-b-candidates=$(counter_at "$b_deltas" 3)-want=$n(only-the-/24-bucket)"
    [ "$b_sampled" = "$n" ] || reason="$reason gen-b-survivor-sampled=$b_sampled-want=$n"
    [ "$gen_a2" = 3 ] || reason="$reason gen-a2-rules=$gen_a2"
    [ -n "$a3" ] || reason="$reason generation-A-republish-rule-was-rejected"
    [ "$a2_delivered" = ok ] || reason="$reason gen-a2-lost:$(last_recv /tmp/s45-a2-recv.log)"
    [ "$(counter_at "$a2_deltas" 2)" = 0 ] || reason="$reason gen-a2-fallbacks=$(counter_at "$a2_deltas" 2)"
    [ "$(counter_at "$a2_deltas" 3)" = "$n" ] || reason="$reason gen-a2-candidates=$(counter_at "$a2_deltas" 3)-want=$n"
    [ "$a2_sampled" = "$((2 * n))" ] || reason="$reason gen-a2-survivor-sampled=$a2_sampled-want=$((2 * n))(a-stale-/32-key-walks-the-foreign-bucket)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s46() {
    name="S46 contain-offset-rules"
    # C5 and C6 of the containment design (2.6).
    #
    # C5: the trie covers destination prefixes with offset 0 only; an IPv6
    # windowed prefix (offset > 0) matches bits at that offset, so containment
    # does not hold for it and it must stay in the family's always suffix. A
    # misplaced window would be keyed on the window bits placed at the top of
    # the address (0:0:0:2::/128 for the rule below), which does not contain
    # fd00:100::2, so the packet would walk no bucket and no suffix and the
    # rule's Matched row would stay flat while the traffic flows.
    #
    # The window below is bits 96..128 of fd00:100::2, i.e. its low 32 bits, so
    # it matches the destination regardless of its upper bits. The v4 filler
    # rule keeps the v4 family's always suffix at one rule as well, which makes
    # "one candidate per packet" the identity under test for either family: a
    # stray packet cannot turn the check into a false alarm, and the equality
    # fails exactly when the window is missing from the v6 candidate list.
    #
    # C6: the population path pins v4 prefixes to offset 0 by rejecting an
    # offset outright, because cmp_prefix orders by an offset that
    # prefix_matches ignores. The scenario pins that contract as implemented,
    # with the offset-0 form of the same match as the control.
    port=7483
    n=20
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    if ! start_metrics; then
        fail "$name" "the metrics endpoint never reported a successful poll: $(tail -1 /tmp/contain-metrics.log 2>/dev/null)"
        return
    fi
    rid=$(ctl add --family ipv6 \
        --match '[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128,"offset":96}]' \
        --action '[{"kind":"traffic-action","sample":true}]' --commit 2>/dev/null |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    ctl add --match '[{"type":"dst-port","op":"eq","value":'"$port"'}]' \
        --action '[{"kind":"traffic-action","sample":true}]' --commit >/dev/null 2>&1
    installed=$(dump_count)
    ctl dump >/tmp/s46-dump.txt 2>/dev/null
    window_lines=$(grep -c '"offset": 96' /tmp/s46-dump.txt 2>/dev/null || true)
    base=$(contain_counters) || base=""
    if [ -z "$rid" ] || [ -z "$base" ]; then
        stop_metrics
        fail "$name" "the windowed IPv6 rule was rejected (id=${rid:-none}) or the containment series was missing"
        return
    fi

    recv_in_netns --bind "$B_IP6" --port "$port" --timeout 3 --expect "$n" >/tmp/s46-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    raw6_send --port "$port" --count "$n" --pps 100 >/tmp/s46-send.log 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    triple=$(contain_advance "$n" "$(branch_total "$base")") || triple=""
    deltas=$(contain_deltas "$base" "$triple") || true
    matched=$(rule_stat "$rid" 2)
    sampled=$(rule_stat "$rid" 4)

    # C6 as the population path implements it: the offset is refused, the same
    # match at offset 0 is accepted, and nothing is installed by the refusal.
    ctl add --match '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32,"offset":8}]' \
        --action '[{"kind":"discard"}]' --commit >/tmp/s46-v4-offset.log 2>&1
    v4_status=$?
    v4_message=$(cat /tmp/s46-v4-offset.log 2>/dev/null)
    v4_installed=$(dump_count)
    v4_ok=$(ctl add --match '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]' \
        --action '[{"kind":"discard"}]' 2>/dev/null |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    ctl del "${v4_ok:-0}" >/dev/null 2>&1
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    stop_metrics
    hint "S46 deltas (capped fallbacks candidates): $deltas; matched=$matched sampled=$sampled"

    reason=""
    [ "$installed" = 2 ] || reason="$reason installed=$installed-want=2"
    [ "$window_lines" = 1 ] || reason="$reason windowed-offset-96-in-dump=$window_lines(the-window-did-not-survive-the-round-trip)"
    [ "$delivered" = ok ] || reason="$reason delivery-gap:$(last_recv /tmp/s46-recv.log)"
    [ "$matched" = "$n" ] || reason="$reason matched=$matched-want=$n"
    [ "$sampled" = "$n" ] || reason="$reason sampled=$sampled-want=$n"
    [ "$(counter_at "$deltas" 2)" = 0 ] || reason="$reason fallbacks=$(counter_at "$deltas" 2)-want=0"
    [ "$(counter_at "$deltas" 1)" -ge "$n" ] 2>/dev/null || reason="$reason capped=$(counter_at "$deltas" 1)-want-at-least=$n"
    [ "$(counter_at "$deltas" 3)" = "$(counter_at "$deltas" 1)" ] || reason="$reason candidates=$(counter_at "$deltas" 3)-vs-capped=$(counter_at "$deltas" 1)(the-window-is-not-in-every-v6-candidate-list)"
    [ "$v4_status" -ne 0 ] || reason="$reason a-v4-prefix-with-offset-8-was-accepted"
    case "$v4_message" in
    *"dst-prefix: IPv4 prefixes have no offset"*) ;;
    *) reason="$reason v4-offset-reason-missing:[$v4_message]" ;;
    esac
    [ "$v4_installed" = 2 ] || reason="$reason installed-after-v4-refusal=$v4_installed-want=2"
    [ -n "$v4_ok" ] || reason="$reason the-offset-0-control-rule-was-rejected"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s47() {
    name="S47 contain-suffix-overflow"
    # The always-suffix overflow (2.2 and 4; Phase B obligations in 6): when the
    # family's always suffix alone passes the 64-candidate cap, every packet of
    # that family overflows and the shipped tier chain walks it. Three things
    # are pinned: the fallback counter advances by the offered count and the
    # candidate total stays at zero (no rule was evaluated by the containment
    # walk for any of the offered packets), the commit logs the operator
    # warning, and the tier walk still enforces the table under load. The
    # capped counter itself is not pinned to zero: an IPv6 stray (MLD, NDP)
    # takes the capped branch with an empty candidate set because the v6
    # suffix is empty here (batch r1 measured capped=2 on exactly such strays).
    #
    # Every rule below is dst-port-only, so all of them are always-suffix rules
    # and the suffix alone is 66. The target sits above every filler in the
    # published order (dst-port 32099 against 32000..32064), so the fallback
    # walk has to pass 65 non-matching rules before it reaches the one that
    # drops the traffic: a walk that stopped early, or one over a truncated
    # table, would deliver the packets instead.
    port=32099
    n=2000
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    if ! start_metrics; then
        fail "$name" "the metrics endpoint never reported a successful poll: $(tail -1 /tmp/contain-metrics.log 2>/dev/null)"
        return
    fi
    warn_before=$(log_count 'the containment always suffix alone exceeds the candidate cap' "$AGENT_LOG")

    i=0
    staged=0
    while [ "$i" -lt 65 ]; do
        filler=$((32000 + i))
        fid=$(ctl add --match '[{"type":"dst-port","op":"eq","value":'"$filler"'}]' \
            --action '[{"kind":"discard"}]' 2>/dev/null |
            sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
        if [ -z "$fid" ]; then
            break
        fi
        staged=$((staged + 1))
        i=$((i + 1))
    done
    id=$(ctl add --match '[{"type":"dst-port","op":"eq","value":'"$port"'}]' \
        --action '[{"kind":"discard"}]' 2>/dev/null |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    ctl commit >/dev/null 2>&1
    warn_after=$(log_count 'the containment always suffix alone exceeds the candidate cap' "$AGENT_LOG")
    installed=$(dump_count)
    base=$(contain_counters) || base=""
    if [ -z "$id" ] || [ -z "$base" ]; then
        stop_metrics
        fail "$name" "the suffix-overflow target rule was rejected (id=${id:-none}) or the containment series was missing"
        return
    fi

    recv_in_netns --port "$port" --timeout 4 --expect 0 >/tmp/s47-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count "$n" --pps 4000 >/tmp/s47-send.log 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    triple=$(contain_advance "$n" "$(branch_total "$base")") || triple=""
    deltas=$(contain_deltas "$base" "$triple") || true
    dropped=$(rule_stat "$id" 5)

    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    stop_metrics
    hint "S47 deltas (capped fallbacks candidates): $deltas; dropped=$dropped warned=$((warn_after - warn_before))"

    reason=""
    [ "$staged" -eq 65 ] || reason="$reason staged-suffix-rules=$staged"
    [ "$installed" = 66 ] || reason="$reason installed=$installed-want=66"
    [ "$((warn_after - warn_before))" = 1 ] || reason="$reason operator-warning-count=$((warn_after - warn_before))-want=1"
    [ "$delivered" = ok ] || reason="$reason overflow-leaked:$(last_recv /tmp/s47-recv.log)"
    [ "$(counter_at "$deltas" 2)" = "$n" ] || reason="$reason fallbacks=$(counter_at "$deltas" 2)-want=$n"
    # the capped counter is a floor, not an equality (see the stray note above)
    [ "$(counter_at "$deltas" 3)" = 0 ] || reason="$reason candidates=$(counter_at "$deltas" 3)-want=0"
    [ "$dropped" = "$n" ] || reason="$reason dropped=$dropped-want=$n(the-tier-walk-did-not-reach-the-target-under-load)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# --- S48-S51: the Phase C obligations (design 7.4). The batch's VRF table puts
# fs-a in the `default` instance and shares fs-e/fs-g in `blue` (7.2), so these
# are the only scenarios that address an instance other than `default`, and
# each one flushes the instance it touched before it returns ---

scenario_s48() {
    name="S48 vrf-independent-tables"
    # Design 6.2 and 7.4: the same inner destination is policed differently per
    # VRF. $B_IP is reached both through fs-a (VRF `default`) and through fs-e
    # (VRF `blue`), so a rule installed in one instance must not decide the
    # other one's packets. The dump header (`vrf: <name>`, design 3.4) is
    # asserted with the isolation, because the counts below are per instance
    # only if the client asked the instance it printed.
    #
    # The port is 7482 and not the design's 7480: S44 already owns 7480.
    port=7482
    match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]'
    action='[{"kind":"discard"}]'
    # Warm both blue paths before any rule exists, so no measured datagram is
    # spent on ARP resolution.
    warm_blue
    id_default=$(add_rule_vrf default /tmp/s48-default.err "$match" "$action") || {
        fail "$name" "the agent rejected the discard rule in default: $(cat /tmp/s48-default.err)"
        return
    }
    if [ -z "$id_default" ]; then
        fail "$name" "the agent returned no rule id for the default instance: $(cat /tmp/s48-default.err)"
        return
    fi

    # Default path (fs-a): the rule drops. Blue path (fs-e): that instance
    # holds no rule, so every datagram arrives.
    recv_in_netns --bind "$B_IP" --port "$port" --timeout 3 --expect 0 >/tmp/s48-red.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count 20 >/tmp/s48-red-send.log 2>&1
    if wait "$recv_pid"; then red_blocked=ok; else red_blocked=bad; fi

    recv_in_fsb2 --bind "$B_IP" --port "$port" --timeout 3 --expect 20 >/tmp/s48-blue.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue --port "$port" --count 20 >/tmp/s48-blue-send.log 2>&1
    if wait "$recv_pid"; then blue_passed=ok; else blue_passed=bad; fi

    ctl --vrf blue dump >/tmp/s48-blue-dump.txt 2>&1
    ctl --vrf default dump >/tmp/s48-default-dump.txt 2>&1
    blue_rules=$(grep -c '"rule_id"' /tmp/s48-blue-dump.txt || true)
    default_rules=$(grep -c '"rule_id"' /tmp/s48-default-dump.txt || true)
    blue_head=$(sed -n '1s/^vrf: \(.*\)$/\1/p' /tmp/s48-blue-dump.txt)
    default_head=$(sed -n '1s/^vrf: \(.*\)$/\1/p' /tmp/s48-default-dump.txt)

    # Move the identical rule to blue and assert the reverse: the interface a
    # packet arrives on, not a rule's presence, decides which instance owns it.
    ctl --vrf default del "$id_default" >/tmp/s48-del.log 2>&1
    ctl --vrf default commit >/dev/null 2>&1
    id_blue=$(add_rule_vrf blue /tmp/s48-blue.err "$match" "$action") || {
        fail "$name" "the agent rejected the same discard rule in blue: $(cat /tmp/s48-blue.err)"
        return
    }
    if [ -z "$id_blue" ]; then
        fail "$name" "the agent returned no rule id for the blue instance: $(cat /tmp/s48-blue.err)"
        return
    fi

    recv_in_netns --bind "$B_IP" --port "$port" --timeout 3 --expect 20 >/tmp/s48-red-rev.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count 20 >/tmp/s48-red-rev-send.log 2>&1
    if wait "$recv_pid"; then red_rev_passed=ok; else red_rev_passed=bad; fi

    recv_in_fsb2 --bind "$B_IP" --port "$port" --timeout 3 --expect 0 >/tmp/s48-blue-rev.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue --port "$port" --count 20 >/tmp/s48-blue-rev-send.log 2>&1
    if wait "$recv_pid"; then blue_rev_blocked=ok; else blue_rev_blocked=bad; fi

    ctl --vrf blue dump >/tmp/s48-blue-rev-dump.txt 2>&1
    ctl --vrf default dump >/tmp/s48-default-rev-dump.txt 2>&1
    blue_rules_rev=$(grep -c '"rule_id"' /tmp/s48-blue-rev-dump.txt || true)
    default_rules_rev=$(grep -c '"rule_id"' /tmp/s48-default-rev-dump.txt || true)

    ctl --vrf blue flush >/dev/null 2>&1
    ctl --vrf blue commit >/dev/null 2>&1
    ctl --vrf default flush >/dev/null 2>&1
    ctl --vrf default commit >/dev/null 2>&1

    reason=""
    [ "$red_blocked" = ok ] || reason="$reason default-path-leaked:$(last_recv /tmp/s48-red.log)"
    [ "$blue_passed" = ok ] || reason="$reason blue-path-lost:$(last_recv /tmp/s48-blue.log)"
    [ "$blue_rules" = 0 ] || reason="$reason blue-dump-rules=$blue_rules-want=0 (the default rule reached blue)"
    [ "$default_rules" = 1 ] || reason="$reason default-dump-rules=$default_rules-want=1"
    [ "$blue_head" = blue ] || reason="$reason blue-dump-header=[$(head -1 /tmp/s48-blue-dump.txt 2>/dev/null)]"
    [ "$default_head" = default ] || reason="$reason default-dump-header=[$(head -1 /tmp/s48-default-dump.txt 2>/dev/null)]"
    [ "$red_rev_passed" = ok ] || reason="$reason default-path-lost-after-the-move:$(last_recv /tmp/s48-red-rev.log)"
    [ "$blue_rev_blocked" = ok ] || reason="$reason blue-path-leaked-after-the-move:$(last_recv /tmp/s48-blue-rev.log)"
    [ "$blue_rules_rev" = 1 ] || reason="$reason blue-dump-rules-after-the-move=$blue_rules_rev-want=1"
    [ "$default_rules_rev" = 0 ] || reason="$reason default-dump-rules-after-the-move=$default_rules_rev-want=0"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# `ctl --vrf <name> stats` ends with "contain: capped=<n> fallbacks=<n>
# candidates=<n>" (design 3.4); this is that trailer as a
# "<capped> <fallbacks> <candidates>" triple, or nothing when it is absent.
contain_trailer() {
    sed -n 's/^contain: capped=\([0-9][0-9]*\) fallbacks=\([0-9][0-9]*\) candidates=\([0-9][0-9]*\)$/\1 \2 \3/p' "$1" | tail -1
}

scenario_s49() {
    name="S49 vrf-multi-nic-shared-policy"
    # Design 7.4 and 1.1: interfaces in one VRF share one policy. fs-e and fs-g
    # both belong to `blue`, so the single rule below is served by two attach
    # points and its one slot counts both interfaces' packets: matched==40 with
    # 20 datagrams per interface is the shared-policy evidence. The default
    # path over the same /24 is untouched, which is the widening check, and the
    # per-VRF stats trailer (design 3.4) must report this instance's own
    # containment counters: one candidate per matched packet, no fallback, and
    # a capped figure that is only a floor (an IPv6 stray takes that branch
    # with an empty candidate set).
    warm_blue
    match='[{"type":"dst-prefix","addr":"192.168.100.0","prefix_len":24}]'
    action='[{"kind":"discard"}]'
    id=$(add_rule_vrf blue /tmp/s49-blue.err "$match" "$action") || {
        fail "$name" "the agent rejected the discard rule in blue: $(cat /tmp/s49-blue.err)"
        return
    }
    if [ -z "$id" ]; then
        fail "$name" "the agent returned no rule id for the blue instance: $(cat /tmp/s49-blue.err)"
        return
    fi
    ctl --vrf blue stats >/tmp/s49-stats-before.txt 2>&1
    contain_before=$(contain_trailer /tmp/s49-stats-before.txt)

    recv_in_netns --bind "$B_IP" --port 7491 --timeout 3 --expect 20 >/tmp/s49-default-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7491 --count 20 >/tmp/s49-default-send.log 2>&1
    if wait "$recv_pid"; then default_passed=ok; else default_passed=bad; fi

    recv_in_netns --bind "$B_IP" --port 7492 --timeout 3 --expect 0 >/tmp/s49-blue1-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue --port 7492 --count 20 >/tmp/s49-blue1-send.log 2>&1
    if wait "$recv_pid"; then blue1_blocked=ok; else blue1_blocked=bad; fi

    recv_in_netns --bind "$B3_IP" --port 7493 --timeout 3 --expect 0 >/tmp/s49-blue2-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue2 --port 7493 --count 20 >/tmp/s49-blue2-send.log 2>&1
    if wait "$recv_pid"; then blue2_blocked=ok; else blue2_blocked=bad; fi

    ctl --vrf blue stats >/tmp/s49-stats.txt 2>&1
    ctl --vrf default dump >/tmp/s49-default-dump.txt 2>&1
    contain_after=$(contain_trailer /tmp/s49-stats.txt)
    blue_head=$(sed -n '1s/^vrf: \(.*\)$/\1/p' /tmp/s49-stats.txt)
    blue_rows=$(awk '$1 ~ /^[0-9][0-9]*$/' /tmp/s49-stats.txt | wc -l)
    matched=$(awk -v id="$id" '$1 == id { print $2; exit }' /tmp/s49-stats.txt)
    default_rules=$(grep -c '"rule_id"' /tmp/s49-default-dump.txt || true)

    ctl --vrf blue flush >/dev/null 2>&1
    ctl --vrf blue commit >/dev/null 2>&1

    reason=""
    [ "$default_passed" = ok ] || reason="$reason default-path-lost:$(last_recv /tmp/s49-default-recv.log)"
    [ "$blue1_blocked" = ok ] || reason="$reason blue-iface-1-leaked:$(last_recv /tmp/s49-blue1-recv.log)"
    [ "$blue2_blocked" = ok ] || reason="$reason blue-iface-2-leaked:$(last_recv /tmp/s49-blue2-recv.log)"
    [ "$blue_rows" = 1 ] || reason="$reason blue-stats-rows=$blue_rows-want=1 (one published rule serves both blue interfaces)"
    [ "$matched" = 40 ] || reason="$reason blue-matched=${matched:-missing}-want=40 (20 datagrams per blue interface, one shared policy)"
    [ "$default_rules" = 0 ] || reason="$reason default-dump-rules=$default_rules-want=0"
    [ "$blue_head" = blue ] || reason="$reason blue-stats-header=[$(head -1 /tmp/s49-stats.txt 2>/dev/null)]"
    if [ -z "$contain_before" ] || [ -z "$contain_after" ]; then
        reason="$reason contain-trailer-missing:[$(tail -1 /tmp/s49-stats.txt 2>/dev/null)]"
    else
        cand_delta=$(($(counter_at "$contain_after" 3) - $(counter_at "$contain_before" 3)))
        fallback_delta=$(($(counter_at "$contain_after" 2) - $(counter_at "$contain_before" 2)))
        capped_delta=$(($(counter_at "$contain_after" 1) - $(counter_at "$contain_before" 1)))
        [ "$cand_delta" = 40 ] || reason="$reason contain-candidates=$cand_delta-want=40 (one candidate per matched packet)"
        [ "$fallback_delta" = 0 ] || reason="$reason contain-fallbacks=$fallback_delta-want=0"
        [ "$capped_delta" -ge 40 ] 2>/dev/null || reason="$reason contain-capped=$capped_delta-want-at-least-40 (the capped counter is a floor)"
    fi
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# S50's interfaces live in a private namespace, so the shared agent's namespace
# and the shared pins are untouched, and the cleanup has two things to remove:
# that namespace (which takes its fv* interfaces with it) and the private
# socket and table files. A failed early step therefore never leaves a live
# interface behind, and removing the namespace also drops any attachment a
# hung run managed to make.
S50_NETNS=s50
S50_SOCK=/tmp/s50.sock
S50_TABLE=/tmp/s50-vrf.json
S50_STATUS=/tmp/s50-status.log
s50_cleanup() {
    "$IP" netns del "$S50_NETNS" 2>/dev/null
    rm -f "$S50_SOCK" "$S50_TABLE"
}

scenario_s50() {
    name="S50 vrf-cap-attach-failure"
    # Design 5.1-5.3 and 7.5: nine distinct VRFs exceed the ceiling of 8, and
    # the check runs before the first load, so a refused start must attach
    # nothing. That all-or-nothing property is what the kernel shows: no fv*
    # interface carries an XDP program. The scenario is self-contained (it
    # creates its interfaces, runs a private agent and cleans up on every
    # path), and it costs no verifier time because the refusal precedes the
    # loads.
    s50_netns=$S50_NETNS
    s50_sock=$S50_SOCK
    s50_table=$S50_TABLE
    "$IP" netns add "$s50_netns" 2>/tmp/s50-netns.log || {
        fail "$name" "cannot create the private namespace: $(cat /tmp/s50-netns.log)"
        return
    }
    # Five veth pairs = ten interfaces fv0..fv9, all in the private namespace;
    # fv0..fv8 are the nine attach ifaces and fv9 is only the last peer.
    i=0
    while [ "$i" -lt 5 ]; do
        lo=$((2 * i))
        hi=$((2 * i + 1))
        if ! "$IP" netns exec "$s50_netns" "$IP" link add "fv$lo" type veth peer name "fv$hi"; then
            s50_cleanup
            fail "$name" "cannot create the fv$lo/fv$hi pair"
            return
        fi
        if ! "$IP" netns exec "$s50_netns" "$IP" link set "fv$lo" up ||
            ! "$IP" netns exec "$s50_netns" "$IP" link set "fv$hi" up; then
            s50_cleanup
            fail "$name" "cannot bring the fv$lo/fv$hi pair up"
            return
        fi
        i=$((i + 1))
    done
    cat >"$s50_table" <<'EOF'
{
  "ifaces": [
    {"iface": "fv0", "vrf": "fv0"},
    {"iface": "fv1", "vrf": "fv1"},
    {"iface": "fv2", "vrf": "fv2"},
    {"iface": "fv3", "vrf": "fv3"},
    {"iface": "fv4", "vrf": "fv4"},
    {"iface": "fv5", "vrf": "fv5"},
    {"iface": "fv6", "vrf": "fv6"},
    {"iface": "fv7", "vrf": "fv7"},
    {"iface": "fv8", "vrf": "fv8"}
  ],
  "rds": []
}
EOF
    if [ ! -s "$s50_table" ]; then
        s50_cleanup
        fail "$name" "cannot write the nine-VRF table"
        return
    fi

    # The exit status is written by the wrapping subshell into a file, and that
    # file is the authority: `wait` is only here to reap, because a shell that
    # reports the status of an already-collected job on a second call would
    # turn a legitimate exit 0 into a failure code and hide the very bug this
    # scenario exists to catch.
    : >"$S50_STATUS"
    (
        "$IP" netns exec "$s50_netns" "$AGENT" \
            --iface fv0 --iface fv1 --iface fv2 --iface fv3 --iface fv4 \
            --iface fv5 --iface fv6 --iface fv7 --iface fv8 \
            --vrf-table "$s50_table" --xdp-mode native --socket "$s50_sock" \
            >/tmp/s50-agent.log 2>&1
        printf '%s\n' "$?" >"$S50_STATUS"
    ) &
    s50_pid=$!
    exited=no
    tries=0
    while [ "$tries" -lt 20 ]; do
        if [ -s "$S50_STATUS" ]; then
            exited=yes
            break
        fi
        tries=$((tries + 1))
        sleep 1
    done
    wait "$s50_pid" 2>/dev/null
    status=$(sed -n '1p' "$S50_STATUS" 2>/dev/null)
    ceiling=$(grep -c 'exceeds the ceiling of 8 VRFs per agent' /tmp/s50-agent.log 2>/dev/null || true)
    socket_seen=no
    [ -e "$s50_sock" ] && socket_seen=yes
    # The all-or-nothing evidence, read while the interfaces still exist: an
    # attachment survives the attaching process, so a refused start that
    # reached the attach phase would leave "prog/xdp" on some fv* link. The
    # count of interfaces the check could actually see is asserted too, so a
    # link query that failed for all ten cannot read as "no attachment".
    xdp_ifaces=""
    fv_seen=0
    i=0
    while [ "$i" -lt 10 ]; do
        show=$("$IP" netns exec "$s50_netns" "$IP" -d link show dev "fv$i" 2>/dev/null)
        if [ -n "$show" ]; then
            fv_seen=$((fv_seen + 1))
            if printf '%s\n' "$show" | grep -q 'prog/xdp'; then
                xdp_ifaces="$xdp_ifaces fv$i"
            fi
        fi
        i=$((i + 1))
    done
    s50_cleanup
    if $IP netns list 2>/dev/null | grep -q "^$s50_netns"; then leftover_netns=yes; else leftover_netns=no; fi

    reason=""
    [ "$exited" = yes ] || reason="$reason agent-still-running-after-20s-pid=$s50_pid"
    case "$status" in
    '' | 0) reason="$reason exit-status=${status:-missing}-want-non-zero" ;;
    esac
    [ "${ceiling:-0}" -ge 1 ] 2>/dev/null || reason="$reason ceiling-refusal-not-logged:[$(tail -1 /tmp/s50-agent.log 2>/dev/null)]"
    [ "$socket_seen" = no ] || reason="$reason control-socket-created-by-a-refused-start"
    [ "$fv_seen" = 10 ] || reason="$reason fv-interfaces-visible=$fv_seen-want=10 (the all-or-nothing check saw nothing)"
    [ -z "$xdp_ifaces" ] || reason="$reason xdp-attached-on:$xdp_ifaces (a refused start must attach nothing)"
    [ "$leftover_netns" = no ] || reason="$reason cleanup-left-the-$s50_netns-namespace"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s51() {
    name="S51 per-cpu-two-cpu-aggregate"
    # Design 7.4 and the per-CPU bucket model: TOKENS is a PerCpuArray keyed by
    # (rule slot, CPU) (crates/flowspec-common/src/rate.rs), so N CPUs see N
    # buckets and the aggregate admission is N times the configured rate. The
    # rule is a packet rate of 100 pps, which bursts at max(per_sec,
    # MIN_PACKET_BURST) = 100 packets and refills continuously at 100 pps
    # (crates/flowspec-ebpf/src/engine.rs:364). Over the 300-packet, 1.5 s offer
    # at 200 pps one bucket admits its 100-packet burst plus the refill during
    # the ~1 s it takes to drain it (~250, band [200,300]), and two buckets
    # admit about twice as much (band [450,560]). The invariant asserted is the
    # ratio, not the constant: the point is that the second CPU got its own
    # bucket. The senders are pinned with --cpu the way S41 is, because the
    # ingress hook runs on the CPU that transmits into the veth.
    port=7500
    n=300
    pps=200
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    # Warm the path before the rule exists, so the phase-A burst is not spent
    # on ARP resolution.
    send_flow --port 7495 --count 5 --pps 50 >/dev/null 2>&1
    match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"ip-protocol","op":"eq","value":17}]'
    action='[{"kind":"rate-limit-packets","pps":100.0}]'
    id=$(add_rule_vrf default /tmp/s51-default.err "$match" "$action") || {
        fail "$name" "the agent rejected the policer rule: $(cat /tmp/s51-default.err)"
        return
    }
    if [ -z "$id" ]; then
        fail "$name" "the agent returned no rule id: $(cat /tmp/s51-default.err)"
        return
    fi

    # Phase A: one sending CPU, so one bucket decides the whole offer.
    recv_in_netns --bind "$B_IP" --port "$port" --timeout 2 >/tmp/s51-a-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --cpu 0 --port "$port" --count "$n" --pps "$pps" >/tmp/s51-a-send.log 2>&1
    wait "$recv_pid"
    received_a=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s51-a-recv.log)

    # Let the drained bucket refill to its burst (100 pps against a 100-packet
    # burst), so phase B measures the second bucket and not a carried-over
    # deficit. The phase-A receiver's own 2 s idle window already covers it.
    sleep 1

    # Phase B: the same offer from two pinned CPUs at once, so two buckets.
    recv_in_netns --bind "$B_IP" --port "$port" --timeout 2 >/tmp/s51-b-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --cpu 0 --port "$port" --count "$n" --pps "$pps" >/tmp/s51-b0-send.log 2>&1 &
    send0=$!
    send_flow --cpu 1 --port "$port" --count "$n" --pps "$pps" >/tmp/s51-b1-send.log 2>&1 &
    send1=$!
    wait "$send0"
    wait "$send1"
    wait "$recv_pid"
    received_b=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s51-b-recv.log)

    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    if [ -z "$received_a" ] || [ "$received_a" -lt 200 ] || [ "$received_a" -gt 300 ]; then
        reason="$reason phase-a-received=${received_a:-missing}-want-in[200,300]-$(last_recv /tmp/s51-a-recv.log)-send=[$(tail -1 /tmp/s51-a-send.log 2>/dev/null)]"
    fi
    if [ -z "$received_b" ] || [ "$received_b" -lt 450 ] || [ "$received_b" -gt 560 ]; then
        reason="$reason phase-b-received=${received_b:-missing}-want-in[450,560]-$(last_recv /tmp/s51-b-recv.log)-sends=[$(tail -1 /tmp/s51-b0-send.log 2>/dev/null)][$(tail -1 /tmp/s51-b1-send.log 2>/dev/null)]"
    fi
    if [ -n "$received_a" ] && [ -n "$received_b" ]; then
        [ "$((received_b * 10))" -ge "$((received_a * 16))" ] ||
            reason="$reason aggregate-ratio=$received_b/$received_a-want-at-least-1.6 (the second CPU did not get its own bucket)"
    fi
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s52() {
    name="S52 same-walk-dscp-match"
    # 78c117e (the 0.6.0 same-walk DSCP visibility): a dscp-match component
    # evaluated after a marking action in the same walk compares against the
    # marked value - what the packet will carry - instead of the parse-time
    # TOS. The reach depends on the traffic-action terminal bit (RFC 8955
    # §7.3, Figure 5): T set evaluates the subsequent Flow Specifications, T
    # unset stops at this rule - so the mark rule pairs its mark with
    # {"kind":"traffic-action","terminal":true}, which is the mechanism the
    # RFC's interfering-marks paragraph names for more than one Flow Spec
    # matching one flow. All three rules share the one containing bucket, so
    # the order is the §5.1 component comparison: the mark rule's lower-typed
    # ip-protocol component (type 3 against the dscp rules' type 11) puts it
    # first. The discriminator is the eq-0 rule: under the retired
    # parse-time semantics it matched the unmarked packet (Dropped =
    # offered), under the marked semantics its Dropped counter stays flat.
    # The receiver's tos_first pins the end-of-walk write (DSCP 46 -> 0xb8)
    # the match agrees with.
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":7510},{"type":"ip-protocol","op":"eq","value":17}]'
    id_mark=$(add_rule "$match" '[{"kind":"mark","dscp":46},{"kind":"traffic-action","terminal":true}]') || id_mark=""
    id_hit=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":7510},{"type":"dscp","op":"eq","value":46}]' '[{"kind":"traffic-action","sample":true}]') || id_hit=""
    id_ctl=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":7510},{"type":"dscp","op":"eq","value":0}]' '[{"kind":"discard"}]') || id_ctl=""
    if [ -z "$id_mark" ] || [ -z "$id_hit" ] || [ -z "$id_ctl" ]; then
        fail "$name" "the agent rejected a rule (mark=${id_mark:-none} hit=${id_hit:-none} ctl=${id_ctl:-none})"
        return
    fi
    recv_in_netns --port 7510 --timeout 4 --expect 20 >/tmp/s52-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7510 --count 20 --pps 100 >/tmp/s52-send.log 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    marked=$(rule_stat "$id_mark" 6)
    mark_matched=$(rule_stat "$id_mark" 2)
    hit=$(rule_stat "$id_hit" 4)
    hit_matched=$(rule_stat "$id_hit" 2)
    ctl_dropped=$(rule_stat "$id_ctl" 5)
    ctl_matched=$(rule_stat "$id_ctl" 2)
    tos=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=\(0x[0-9a-f][0-9a-f]\) .*/\1/p' /tmp/s52-recv.log)
    ctl dump >/tmp/s52-dump.txt 2>/dev/null
    hint "S52 counters: mark(matched=$mark_matched marked=$marked) hit(matched=$hit_matched sampled=$hit) ctl(matched=$ctl_matched dropped=$ctl_dropped) tos=$tos"
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$delivered" = ok ] || reason="$reason leaked:$(last_recv /tmp/s52-recv.log)"
    [ "$marked" = 20 ] || reason="$reason marked=$marked-want=20"
    [ "$hit" = 20 ] || reason="$reason same-walk-hit=$hit-want=20 (the dscp rule did not see the mark collected earlier in the walk; mark.matched=$mark_matched hit.matched=$hit_matched ctl.matched=$ctl_matched ctl.dropped=$ctl_dropped dump=$(tr '\n' ' ' </tmp/s52-dump.txt | head -c 400))"
    [ "$ctl_dropped" = 0 ] || reason="$reason eq0-dropped=$ctl_dropped-want=0 (the eq-0 rule matched the parse-time TOS: the retired semantics)"
    [ "$tos" = "0xb8" ] || reason="$reason tos_first=$tos-want=0xb8"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s53() {
    name="S53 co-match mark-then-rate"
    # 0.7.0 dp F3 / test F4: one packet is marked and then policed. The store
    # refuses a second rule on the same match as conflicting_action (RFC 8955
    # §5.1 has no precedence to order two rules with the same components), so the
    # composition lives in ONE rule whose action list the walk applies in order:
    # the mark records the pending DSCP, the rate action drops the policed
    # packet where it finds no token, and the terminal action keeps the walk
    # going (RFC 8955 §7.3: T set evaluates the subsequent Flow Specifications).
    # A dropped packet never reaches the wire, so it charges no Marked: matched
    # == offered, dropped > 0, marked == offered - dropped, and the packets that
    # did reach the receiver carry DSCP 46.
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":7521},{"type":"ip-protocol","op":"eq","value":17}]'
    id_mark=$(add_rule "$match" '[{"kind":"mark","dscp":46},{"kind":"traffic-action","terminal":true}]') || id_mark=""
    id_rate=$(add_rule "$match" '[{"kind":"rate-limit","bytes_per_sec":2000.0},{"kind":"traffic-action","terminal":true}]' 2>/tmp/s53-conflict.err) || id_rate=""
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    id=$(add_rule "$match" '[{"kind":"mark","dscp":46},{"kind":"rate-limit","bytes_per_sec":2000.0},{"kind":"traffic-action","terminal":true}]') || id=""
    if [ -z "$id_mark" ] || [ -n "$id_rate" ] || [ -z "$id" ]; then
        ctl flush >/dev/null 2>&1
        ctl commit >/dev/null 2>&1
        fail "$name" "mark=${id_mark:-none} rate=${id_rate:-none} composed=${id:-none} (the mark rule and the composed rule must stage, the co-match rate rule must not)"
        return
    fi
    offered=300
    recv_in_netns --port 7521 --timeout 6 >/tmp/s53-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7521 --count "$offered" --pps 200 >/tmp/s53-send.log 2>&1
    wait "$recv_pid"
    received=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s53-recv.log)
    tos=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=\(0x[0-9a-f][0-9a-f]\) .*/\1/p' /tmp/s53-recv.log)
    matched=$(rule_stat "$id" 2)
    dropped=$(rule_stat "$id" 5)
    marked=$(rule_stat "$id" 6)
    conflict=$(cat /tmp/s53-conflict.err 2>/dev/null)
    hint "S53 counters: matched=${matched:-0} dropped=${dropped:-0} marked=${marked:-0} received=${received:-none} tos=$tos refusal=[$conflict]"
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    matched=${matched:-0}
    dropped=${dropped:-0}
    marked=${marked:-0}

    reason=""
    # the same match with another action list has no precedence in RFC 8955
    # §5.1, so the second add stages nothing and answers under its own code
    [ -n "$id_rate" ] && reason="$reason co-match-rate-accepted=$id_rate"
    case "$conflict" in
    *conflicting_action*) ;;
    '') reason="$reason co-match-rate-refused-without-a-reason" ;;
    *) reason="$reason co-match-rate-refused-with-the-wrong-code:[$conflict]" ;;
    esac
    [ "$dropped" -gt 0 ] || reason="$reason dropped=$dropped (the policer collected nothing; the composition was not policed)"
    case "$received" in
    '' | 0) reason="$reason delivered-nothing:$(last_recv /tmp/s53-recv.log)" ;;
    esac
    [ "$matched" = "$offered" ] || reason="$reason matched=$matched-want=$offered"
    [ "$marked" = "$((offered - dropped))" ] || reason="$reason marked=$marked-want=$((offered - dropped)) (Marked charged dropped packets; dropped=$dropped received=$received)"
    [ "$tos" = "0xb8" ] || reason="$reason tos_first=$tos-want=0xb8"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s54() {
    name="S54 co-match rate-then-mark"
    # The same policy as S53 with the action list the other way round: the rate
    # action comes first, so the policer collects the packet before the mark is
    # recorded, and the terminal action closes the list with the walk continued
    # (RFC 8955 §7.3). A second rule on this match is refused as
    # conflicting_action (RFC 8955 §5.1 has no precedence for it), so the
    # accounting sits on ONE rule: matched == offered, dropped > 0, and a
    # policed-out packet returns out of the action list at the rate action,
    # before the mark behind it records, so marked == offered - dropped. The two
    # action orders report the same numbers: the mark is charged once for every
    # packet that reaches the wire and never for one the policer discards (F3).
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":7522},{"type":"ip-protocol","op":"eq","value":17}]'
    id_rate=$(add_rule "$match" '[{"kind":"rate-limit","bytes_per_sec":2000.0},{"kind":"traffic-action","terminal":true}]') || id_rate=""
    id_mark=$(add_rule "$match" '[{"kind":"mark","dscp":46},{"kind":"traffic-action","terminal":true}]' 2>/tmp/s54-conflict.err) || id_mark=""
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    id=$(add_rule "$match" '[{"kind":"rate-limit","bytes_per_sec":2000.0},{"kind":"mark","dscp":46},{"kind":"traffic-action","terminal":true}]') || id=""
    if [ -z "$id_rate" ] || [ -n "$id_mark" ] || [ -z "$id" ]; then
        ctl flush >/dev/null 2>&1
        ctl commit >/dev/null 2>&1
        fail "$name" "rate=${id_rate:-none} mark=${id_mark:-none} composed=${id:-none} (the rate rule and the composed rule must stage, the co-match mark rule must not)"
        return
    fi
    offered=300
    recv_in_netns --port 7522 --timeout 6 >/tmp/s54-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7522 --count "$offered" --pps 200 >/tmp/s54-send.log 2>&1
    wait "$recv_pid"
    received=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s54-recv.log)
    tos=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=\(0x[0-9a-f][0-9a-f]\) .*/\1/p' /tmp/s54-recv.log)
    matched=$(rule_stat "$id" 2)
    dropped=$(rule_stat "$id" 5)
    marked=$(rule_stat "$id" 6)
    conflict=$(cat /tmp/s54-conflict.err 2>/dev/null)
    hint "S54 counters: matched=${matched:-0} dropped=${dropped:-0} marked=${marked:-0} received=${received:-none} tos=$tos refusal=[$conflict]"
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    matched=${matched:-0}
    dropped=${dropped:-0}
    marked=${marked:-0}

    reason=""
    [ -n "$id_mark" ] && reason="$reason co-match-mark-accepted=$id_mark"
    case "$conflict" in
    *conflicting_action*) ;;
    '') reason="$reason co-match-mark-refused-without-a-reason" ;;
    *) reason="$reason co-match-mark-refused-with-the-wrong-code:[$conflict]" ;;
    esac
    [ "$dropped" -gt 0 ] || reason="$reason dropped=$dropped (the policer collected nothing; the composition was not policed)"
    case "$received" in
    '' | 0) reason="$reason delivered-nothing:$(last_recv /tmp/s54-recv.log)" ;;
    esac
    [ "$matched" = "$offered" ] || reason="$reason matched=$matched-want=$offered"
    [ "$marked" = "$((offered - dropped))" ] || reason="$reason marked=$marked-want=$((offered - dropped)) (a dropped packet records no mark; dropped=$dropped received=$received)"
    [ "$tos" = "0xb8" ] || reason="$reason tos_first=$tos-want=0xb8"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s55() {
    name="S55 co-match sample-redirect"
    # test F4: one rule carrying both a sample and a redirect must collect both
    # on the same packet - Sampled counts it and it leaves through fs-d instead
    # of its connected route.
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":7523},{"type":"ip-protocol","op":"eq","value":17}]'
    id=$(add_rule "$match" '[{"kind":"traffic-action","sample":true},{"kind":"redirect","redirect_id":1,"ifindex":'"$FS_C_IFINDEX"'}]') || id=""
    if [ -z "$id" ]; then
        fail "$name" "the agent rejected the sample+redirect rule"
        return
    fi
    recv_in_netns --bind "$B_IP" --port 7523 --timeout 4 --expect 20 >/tmp/s55-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7523 --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    sampled=$(rule_stat "$id" 4)
    matched=$(rule_stat "$id" 2)
    arrived_on=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=[^ ]* tos_set=[^ ]* in_ifindex=\([0-9]*\).*/\1/p' /tmp/s55-recv.log)
    hint "S55 counters: matched=${matched:-0} sampled=${sampled:-0} arrived_on=$arrived_on want=$FS_D_IFINDEX"
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$delivered" = ok ] || reason="$reason redirected-lost:$(last_recv /tmp/s55-recv.log)"
    [ "$sampled" = 20 ] || reason="$reason sampled=$sampled-want=20 (the sample action did not collect on the redirected packet)"
    [ "$matched" = 20 ] || reason="$reason matched=$matched-want=20"
    [ "$arrived_on" = "$FS_D_IFINDEX" ] || reason="$reason arrived-on=$arrived_on want=$FS_D_IFINDEX"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s56() {
    name="S56 co-match double-mark"
    # Two marking actions on one packet: RFC 8955 §7.3 leaves interfering marks
    # to the implementation and the data plane defers the packet write to the
    # end of the walk, so the last mark in the list wins - the packet carries
    # DSCP 10 - and Marked advances once per packet, not once per mark action.
    # A second rule on this match is refused as conflicting_action (RFC 8955
    # §5.1 has no precedence between two rules with the same components), so
    # both marks sit in one rule's action list and the second add below pins the
    # refusal.
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":7524},{"type":"ip-protocol","op":"eq","value":17}]'
    id_first=$(add_rule "$match" '[{"kind":"mark","dscp":46},{"kind":"traffic-action","terminal":true}]') || id_first=""
    id_last=$(add_rule "$match" '[{"kind":"mark","dscp":10}]' 2>/tmp/s56-conflict.err) || id_last=""
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    id=$(add_rule "$match" '[{"kind":"mark","dscp":46},{"kind":"mark","dscp":10}]') || id=""
    if [ -z "$id_first" ] || [ -n "$id_last" ] || [ -z "$id" ]; then
        ctl flush >/dev/null 2>&1
        ctl commit >/dev/null 2>&1
        fail "$name" "first=${id_first:-none} last=${id_last:-none} composed=${id:-none} (the first mark rule and the composed rule must stage, the same-match second mark must not)"
        return
    fi
    offered=20
    recv_in_netns --port 7524 --timeout 4 --expect "$offered" >/tmp/s56-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7524 --count "$offered" >/dev/null 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    tos=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=\(0x[0-9a-f][0-9a-f]\) .*/\1/p' /tmp/s56-recv.log)
    matched=$(rule_stat "$id" 2)
    marked=$(rule_stat "$id" 6)
    conflict=$(cat /tmp/s56-conflict.err 2>/dev/null)
    hint "S56 counters: matched=${matched:-0} marked=${marked:-0} tos=$tos refusal=[$conflict]"
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    matched=${matched:-0}
    marked=${marked:-0}

    reason=""
    [ -n "$id_last" ] && reason="$reason same-match-second-mark-accepted=$id_last"
    case "$conflict" in
    *conflicting_action*) ;;
    '') reason="$reason same-match-second-mark-refused-without-a-reason" ;;
    *) reason="$reason same-match-second-mark-refused-with-the-wrong-code:[$conflict]" ;;
    esac
    [ "$delivered" = ok ] || reason="$reason delivered-nothing:$(last_recv /tmp/s56-recv.log)"
    [ "$matched" = "$offered" ] || reason="$reason matched=$matched-want=$offered"
    [ "$tos" = "0x28" ] || reason="$reason tos_first=$tos-want=0x28 (the last mark in evaluation order must win)"
    [ "$marked" = "$offered" ] || reason="$reason marked=$marked-want=$offered (Marked counts the one write that lands, not one per mark action)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# --- S57-S64: the 0.7.0 QA-hardening wave (test F1/F3/F5/F10) ---

scenario_s57() {
    name="S57 ingress-discard"
    # test F1: the receive direction's verdict mapping (map_xdp_i32) is its own
    # code path, and every egress scenario is blind to it - a Verdict::Drop read
    # as XDP_PASS leaves 52 of them green while inbound traffic flows. A
    # src-prefix rule on $B_IP must starve the local receiver and charge the
    # rule, and the same flow must arrive again once the rule is gone.
    port=7420
    id=$(add_rule '[{"type":"src-prefix","addr":"'"$B_IP"'","prefix_len":32}]' '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the ingress discard rule"
        return
    }
    if [ -z "$id" ]; then
        fail "$name" "the agent returned no rule id"
        return
    fi
    recv_local --bind "$A_IP" --port "$port" --timeout 3 --expect 0 >/tmp/s57-drop.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_inbound --port "$port" --count 20 --pps 100 >/tmp/s57-send.log 2>&1
    if wait "$recv_pid"; then leaked=ok; else leaked=bad; fi
    dropped=$(rule_stat "$id" 5)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    recv_local --bind "$A_IP" --port "$port" --timeout 3 --expect 20 >/tmp/s57-pass.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_inbound --port "$port" --count 20 --pps 100 >/dev/null 2>&1
    if wait "$recv_pid"; then passed=ok; else passed=bad; fi

    reason=""
    [ "$leaked" = ok ] || reason="$reason inbound-discard-leaked:$(last_recv /tmp/s57-drop.log)"
    [ "$dropped" = 20 ] || reason="$reason dropped=$dropped-want=20 (a verdict mapped to pass never reaches the rule)"
    [ "$passed" = ok ] || reason="$reason control-path-lost:$(last_recv /tmp/s57-pass.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# S58's redirect target is a veth pair in the root namespace, and three kernel
# facts decide how the packet can be observed. A NATIVE XDP redirect hands the
# frame to the target's peer through that peer's XDP receive ring
# (veth_xdp_xmit returns -ENXIO while the peer has no XDP program of its own,
# and xdp_do_redirect then drops the frame without a trace), so only a GENERIC
# (SKB) XDP redirect can deliver here: xdp_do_generic_redirect sets skb->dev to
# the target and calls generic_xdp_tx, a normal transmit that veth forwards to
# the peer's stack through __dev_forward_skb. That forward re-derives the packet
# type with eth_type_trans on the peer, and ip_rcv drops PACKET_OTHERHOST
# whatever the interface's promiscuity says, so the peer must own the MAC the
# action carried: the scenario gives the peer fs-a's address, which is the
# header the XDP action sends on. The frame then arrives at the peer of the
# target, and neither end needs an IP address of its own.
S58_SRC=fs-t
S58_DST=fs-u
s58_cleanup() {
    "$IP" link del "$S58_SRC" 2>/dev/null
}

scenario_s58() {
    name="S58 ingress-redirect"
    # test F1's other half: the XDP ingress redirect is a data path no scenario
    # ran. The packet enters fs-a, leaves the redirect target, and is delivered
    # with the target peer's ifindex; the control leg arrives on fs-a itself.
    port=7421
    delivered=missing
    arrived_on=""
    natural=missing
    natural_on=""
    s58_cleanup
    if ! "$IP" link add "$S58_SRC" type veth peer name "$S58_DST"; then
        fail "$name" "cannot create the $S58_SRC/$S58_DST pair"
        return
    fi
    a_mac=$(cat /sys/class/net/fs-a/address 2>/dev/null)
    if [ -z "$a_mac" ]; then
        s58_cleanup
        fail "$name" "cannot read fs-a's address"
        return
    fi
    if ! "$IP" link set "$S58_DST" address "$a_mac"; then
        s58_cleanup
        fail "$name" "cannot give $S58_DST the destination MAC the XDP action carries ($a_mac)"
        return
    fi
    if ! "$IP" link set "$S58_SRC" up || ! "$IP" link set "$S58_DST" up; then
        s58_cleanup
        fail "$name" "cannot bring the $S58_SRC/$S58_DST pair up"
        return
    fi
    t_ifindex=$(cat /sys/class/net/$S58_SRC/ifindex 2>/dev/null)
    u_ifindex=$(cat /sys/class/net/$S58_DST/ifindex 2>/dev/null)
    a_ifindex=$(cat /sys/class/net/fs-a/ifindex 2>/dev/null)
    if [ -z "$t_ifindex" ] || [ -z "$u_ifindex" ] || [ -z "$a_ifindex" ]; then
        s58_cleanup
        fail "$name" "ifindex unavailable ($S58_SRC=[$t_ifindex] $S58_DST=[$u_ifindex] fs-a=[$a_ifindex])"
        return
    fi
    if ! restart_agent --xdp-mode generic; then
        s58_cleanup
        fail "$name" "the agent did not restart in generic XDP mode: $(tail -2 "$AGENT_LOG")"
        return
    fi

    reason=""
    id=$(add_rule '[{"type":"src-prefix","addr":"'"$B_IP"'","prefix_len":32}]' \
        "[{\"kind\":\"redirect\",\"redirect_id\":7,\"ifindex\":$t_ifindex}]") || id=""
    if [ -z "$id" ]; then
        reason="$reason redirect-rule-rejected"
    else
        recv_local --bind "$A_IP" --port "$port" --timeout 3 --expect 20 >/tmp/s58-redirected.log 2>&1 &
        recv_pid=$!
        sleep 1
        send_flow_inbound --port "$port" --count 20 --pps 100 >/tmp/s58-send.log 2>&1
        if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
        arrived_on=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=[^ ]* tos_set=[^ ]* in_ifindex=\([0-9]*\).*/\1/p' /tmp/s58-redirected.log)
        ctl del "$id" >/dev/null 2>&1
        ctl commit >/dev/null 2>&1

        recv_local --bind "$A_IP" --port "$port" --timeout 3 --expect 20 >/tmp/s58-natural.log 2>&1 &
        recv_pid=$!
        sleep 1
        send_flow_inbound --port "$port" --count 20 --pps 100 >/dev/null 2>&1
        if wait "$recv_pid"; then natural=ok; else natural=bad; fi
        natural_on=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=[^ ]* tos_set=[^ ]* in_ifindex=\([0-9]*\).*/\1/p' /tmp/s58-natural.log)
    fi

    mode_restored=no
    if restart_agent; then mode_restored=yes; fi
    hint "S58 counters: $(grep -E "^ *($S58_SRC|$S58_DST):" /proc/net/dev 2>/dev/null | tr -s ' ' | tr '\n' ' ')"
    s58_cleanup

    [ "$mode_restored" = yes ] || reason="$reason native-mode-restore-failed:$(tail -2 "$AGENT_LOG")"
    [ "$delivered" = ok ] || reason="$reason redirected-lost:$(last_recv /tmp/s58-redirected.log)"
    [ "$arrived_on" = "$u_ifindex" ] || reason="$reason arrived-on=$arrived_on want=$u_ifindex ($S58_DST, the peer of the redirect target): the XDP redirect target never carried it"
    [ "$natural" = ok ] || reason="$reason control-path-lost:$(last_recv /tmp/s58-natural.log)"
    [ "$natural_on" = "$a_ifindex" ] || reason="$reason control-arrived-on=$natural_on want=$a_ifindex (fs-a)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# Stage $1 discard rules sharing one destination prefix, one per port from
# 33000: they all land in the same containment bucket, so a packet inside the
# prefix plans one candidate per rule. The first rule's id goes to cap_target.
stage_shared_prefix_rules() {
    cap_want=$1
    cap_staged=0
    cap_target=""
    i=0
    while [ "$i" -lt "$cap_want" ]; do
        p=$((33000 + i))
        rid=$(ctl add --match '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":'"$p"'}]' \
            --action '[{"kind":"discard"}]' 2>/dev/null |
            sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
        if [ -z "$rid" ]; then
            return 1
        fi
        if [ "$i" -eq 0 ]; then
            cap_target=$rid
        fi
        cap_staged=$((cap_staged + 1))
        i=$((i + 1))
    done
    return 0
}

scenario_s59() {
    name="S59 contain-candidate-cap-64"
    # test F3: the cap is a ">" in plan_chain, so exactly 64 candidates must
    # stay on the capped walk. A ">=" would hand these packets to the tier
    # chain with the same verdict through a different path, so only the routing
    # counters can tell them apart.
    port=33000
    n=10
    if ! start_metrics; then
        fail "$name" "the metrics endpoint never reported a successful poll: $(tail -1 /tmp/contain-metrics.log 2>/dev/null)"
        return
    fi
    if ! stage_shared_prefix_rules 64; then
        stop_metrics
        fail "$name" "the agent rejected rule $cap_staged of the 64-rule bucket"
        return
    fi
    ctl commit >/dev/null 2>&1
    installed=$(dump_count)
    base=$(contain_counters) || base=""
    if [ -z "$cap_target" ] || [ -z "$base" ]; then
        stop_metrics
        fail "$name" "the bucket target rule or the containment series was missing (target=${cap_target:-none})"
        return
    fi

    recv_in_netns --port "$port" --timeout 3 --expect 0 >/tmp/s59-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count "$n" --pps 100 >/tmp/s59-send.log 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    triple=$(contain_advance "$n" "$(branch_total "$base")") || triple=""
    deltas=$(contain_deltas "$base" "$triple") || true
    dropped=$(rule_stat "$cap_target" 5)
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    stop_metrics
    hint "S59 deltas (capped fallbacks candidates): $deltas; dropped=$dropped"

    reason=""
    [ "$cap_staged" -eq 64 ] || reason="$reason staged=$cap_staged-want=64"
    [ "$installed" = 64 ] || reason="$reason installed=$installed-want=64"
    [ "$delivered" = ok ] || reason="$reason capped-64-leaked:$(last_recv /tmp/s59-recv.log)"
    [ "$(counter_at "$deltas" 1)" -ge "$n" ] 2>/dev/null || reason="$reason capped=$(counter_at "$deltas" 1)-want-at-least=$n"
    [ "$(counter_at "$deltas" 2)" = 0 ] || reason="$reason fallbacks=$(counter_at "$deltas" 2)-want=0 (the cap is inclusive)"
    [ "$(counter_at "$deltas" 3)" = "$((64 * n))" ] || reason="$reason candidates=$(counter_at "$deltas" 3)-want=$((64 * n))(the whole bucket is planned)"
    [ "$dropped" = "$n" ] || reason="$reason dropped=$dropped-want=$n"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s60() {
    name="S60 contain-candidate-cap-65"
    # The 65th rule in one bucket is one past the cap: every packet of that
    # prefix evaluates nothing in the containment walk and takes the shipped
    # tier chain. The verdict is unchanged (the fallback is whole-or-nothing,
    # not a skip) and the routing counters are what name the branch.
    port=33000
    n=10
    if ! start_metrics; then
        fail "$name" "the metrics endpoint never reported a successful poll: $(tail -1 /tmp/contain-metrics.log 2>/dev/null)"
        return
    fi
    if ! stage_shared_prefix_rules 65; then
        stop_metrics
        fail "$name" "the agent rejected rule $cap_staged of the 65-rule bucket"
        return
    fi
    ctl commit >/dev/null 2>&1
    installed=$(dump_count)
    base=$(contain_counters) || base=""
    if [ -z "$cap_target" ] || [ -z "$base" ]; then
        stop_metrics
        fail "$name" "the bucket target rule or the containment series was missing (target=${cap_target:-none})"
        return
    fi

    recv_in_netns --port "$port" --timeout 3 --expect 0 >/tmp/s60-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count "$n" --pps 100 >/tmp/s60-send.log 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    triple=$(contain_advance "$n" "$(branch_total "$base")") || triple=""
    deltas=$(contain_deltas "$base" "$triple") || true
    dropped=$(rule_stat "$cap_target" 5)
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    stop_metrics
    hint "S60 deltas (capped fallbacks candidates): $deltas; dropped=$dropped"

    reason=""
    [ "$cap_staged" -eq 65 ] || reason="$reason staged=$cap_staged-want=65"
    [ "$installed" = 65 ] || reason="$reason installed=$installed-want=65"
    [ "$delivered" = ok ] || reason="$reason overflow-leaked:$(last_recv /tmp/s60-recv.log)"
    [ "$(counter_at "$deltas" 2)" = "$n" ] || reason="$reason fallbacks=$(counter_at "$deltas" 2)-want=$n (the 65th rule must overflow)"
    [ "$(counter_at "$deltas" 3)" = 0 ] || reason="$reason candidates=$(counter_at "$deltas" 3)-want=0 (nothing was evaluated by the capped walk)"
    [ "$dropped" = "$n" ] || reason="$reason dropped=$dropped-want=$n (the tier chain must still reach the rule)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# S61's chain: one network prefix per level, each containing 192.168.100.2, so
# every level owns one bucket and the chain length is the entry count.
S61_CHAIN='128.0.0.0:1:34000 192.0.0.0:4:34001 192.0.0.0:8:34002 192.160.0.0:12:34003 192.168.0.0:16:34004 192.168.96.0:20:34005 192.168.100.0:24:34006 192.168.100.0:28:34007'

scenario_s61() {
    name="S61 contain-depth-cap"
    # test F3's depth half: the data plane plans at most MAX_CONTAIN_DEPTH (8)
    # containing buckets and a deeper packet falls back whole-or-nothing. Eight
    # nested prefixes must stay on the capped walk with one candidate per
    # level; the ninth level must flip the same packet to the tier chain and
    # the commit must warn the operator, because the only other trace is a
    # fallback counter nobody is watching.
    port=34007
    n=10
    if ! start_metrics; then
        fail "$name" "the metrics endpoint never reported a successful poll: $(tail -1 /tmp/contain-metrics.log 2>/dev/null)"
        return
    fi
    warn_before=$(log_count 'the containment nesting is deeper than the depth cap' "$AGENT_LOG")
    staged=0
    deepest=""
    for spec in $S61_CHAIN; do
        addr=${spec%%:*}
        rest=${spec#*:}
        len=${rest%%:*}
        lport=${rest#*:}
        rid=$(ctl add --match '[{"type":"dst-prefix","addr":"'"$addr"'","prefix_len":'"$len"'},{"type":"dst-port","op":"eq","value":'"$lport"'}]' \
            --action '[{"kind":"discard"}]' 2>/dev/null |
            sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
        if [ -z "$rid" ]; then
            stop_metrics
            fail "$name" "the agent rejected the level $staged rule ($addr/$len)"
            return
        fi
        staged=$((staged + 1))
        deepest=$rid
    done
    ctl commit >/dev/null 2>&1
    installed=$(dump_count)
    warn_eight=$(log_count 'the containment nesting is deeper than the depth cap' "$AGENT_LOG")
    base=$(contain_counters) || base=""
    if [ -z "$base" ]; then
        stop_metrics
        fail "$name" "the metrics endpoint served no containment series"
        return
    fi

    recv_in_netns --port "$port" --timeout 3 --expect 0 >/tmp/s61-eight.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count "$n" --pps 100 >/tmp/s61-eight-send.log 2>&1
    if wait "$recv_pid"; then eight_delivered=ok; else eight_delivered=bad; fi
    triple=$(contain_advance "$n" "$(branch_total "$base")") || triple=""
    eight_deltas=$(contain_deltas "$base" "$triple") || true
    eight_dropped=$(rule_stat "$deepest" 5)

    # the ninth level: the same measured port under the /32, one prefix deeper
    ninth=$(ctl add --match '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":'"$port"'}]' \
        --action '[{"kind":"discard"}]' 2>/dev/null |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    ctl commit >/dev/null 2>&1
    installed_nine=$(dump_count)
    warn_after=$(log_count 'the containment nesting is deeper than the depth cap' "$AGENT_LOG")
    base=$(contain_counters) || base=""
    if [ -z "$base" ]; then
        stop_metrics
        fail "$name" "the metrics endpoint stopped serving the containment series before the ninth level"
        return
    fi
    recv_in_netns --port "$port" --timeout 3 --expect 0 >/tmp/s61-nine.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count "$n" --pps 100 >/tmp/s61-nine-send.log 2>&1
    if wait "$recv_pid"; then nine_delivered=ok; else nine_delivered=bad; fi
    triple=$(contain_advance "$n" "$(branch_total "$base")") || triple=""
    nine_deltas=$(contain_deltas "$base" "$triple") || true
    nine_dropped=$(rule_stat "$ninth" 5)

    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    stop_metrics
    hint "S61 deltas (capped fallbacks candidates): eight=$eight_deltas nine=$nine_deltas; warnings=$((warn_after - warn_before))"

    reason=""
    [ -n "$ninth" ] || reason="$reason ninth-level-rule-rejected"
    [ "$staged" -eq 8 ] || reason="$reason staged=$staged-want=8"
    [ "$installed" = 8 ] || reason="$reason installed-eight=$installed-want=8"
    [ "$warn_eight" = "$warn_before" ] || reason="$reason eight-levels-warned=$((warn_eight - warn_before))-want=0"
    [ "$eight_delivered" = ok ] || reason="$reason eight-level-leaked:$(last_recv /tmp/s61-eight.log)"
    [ "$(counter_at "$eight_deltas" 2)" = 0 ] || reason="$reason eight-level-fallbacks=$(counter_at "$eight_deltas" 2)-want=0 (the eighth prefix is the cap)"
    [ "$(counter_at "$eight_deltas" 3)" = "$((8 * n))" ] || reason="$reason eight-level-candidates=$(counter_at "$eight_deltas" 3)-want=$((8 * n))(one per level)"
    [ "$eight_dropped" = "$n" ] || reason="$reason eight-level-dropped=$eight_dropped-want=$n"
    [ "$installed_nine" = 9 ] || reason="$reason installed-nine=$installed_nine-want=9"
    [ "$((warn_after - warn_before))" = 1 ] || reason="$reason depth-warning-count=$((warn_after - warn_before))-want=1"
    [ "$nine_delivered" = ok ] || reason="$reason nine-level-leaked:$(last_recv /tmp/s61-nine.log)"
    [ "$(counter_at "$nine_deltas" 2)" = "$n" ] || reason="$reason nine-level-fallbacks=$(counter_at "$nine_deltas" 2)-want=$n (the ninth prefix must overflow)"
    [ "$(counter_at "$nine_deltas" 3)" = 0 ] || reason="$reason nine-level-candidates=$(counter_at "$nine_deltas" 3)-want=0"
    [ "$nine_dropped" = "$n" ] || reason="$reason nine-level-dropped=$nine_dropped-want=$n (the tier chain must still reach the /32 rule)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s62() {
    name="S62 vrf-metrics-and-scoped-del"
    # test F5: the exporter must poll the named instance the table lists, and
    # an admin verb must not reach the other instance. Both halves are silent
    # failures: a table-less exporter serves only `default`, and a del routed
    # into the wrong instance removes whatever rule holds that id there.
    port=7530
    match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":'"$port"'}]'
    action='[{"kind":"discard"}]'
    warm_blue
    id_default=$(add_rule_vrf default /tmp/s62-default.err "$match" "$action") || {
        fail "$name" "the agent rejected the discard rule in default: $(cat /tmp/s62-default.err)"
        return
    }
    id_blue=$(add_rule_vrf blue /tmp/s62-blue.err "$match" "$action") || {
        fail "$name" "the agent rejected the discard rule in blue: $(cat /tmp/s62-blue.err)"
        return
    }
    if [ -z "$id_default" ] || [ -z "$id_blue" ]; then
        fail "$name" "a rule id was missing (default=${id_default:-none} blue=${id_blue:-none})"
        return
    fi

    recv_in_netns --bind "$B_IP" --port "$port" --timeout 3 --expect 0 >/tmp/s62-default-drop.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then default_blocked=ok; else default_blocked=bad; fi
    recv_in_fsb2 --bind "$B_IP" --port "$port" --timeout 3 --expect 0 >/tmp/s62-blue-drop.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue --port "$port" --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then blue_blocked=ok; else blue_blocked=bad; fi

    if ! start_metrics; then
        fail "$name" "the metrics endpoint never reported a successful poll: $(tail -1 /tmp/contain-metrics.log 2>/dev/null)"
        return
    fi
    blue_seq=""
    default_seq=""
    blue_up=""
    tries=0
    while [ "$tries" -lt 10 ]; do
        wget -q -O /tmp/s62-metrics.txt http://127.0.0.1:9106/metrics 2>/dev/null
        blue_seq=$(metric_rule_vrf /tmp/s62-metrics.txt flowspec_rule_dropped_packets blue "$id_blue")
        default_seq=$(metric_rule_vrf /tmp/s62-metrics.txt flowspec_rule_dropped_packets default "$id_default")
        blue_up=$(grep -c '^flowspec_vrf_up{vrf="blue"} 1$' /tmp/s62-metrics.txt 2>/dev/null || true)
        if [ -n "$blue_seq" ] && [ -n "$default_seq" ]; then
            break
        fi
        tries=$((tries + 1))
        sleep 1
    done
    ctl --vrf blue stats >/tmp/s62-blue-stats.txt 2>/dev/null
    ctl stats >/tmp/s62-default-stats.txt 2>/dev/null
    blue_ctl=$(awk -v id="$id_blue" '$1 == id { print $5; exit }' /tmp/s62-blue-stats.txt)
    default_ctl=$(awk -v id="$id_default" '$1 == id { print $5; exit }' /tmp/s62-default-stats.txt)
    blue_carries_default=""
    if [ "$id_blue" != "$id_default" ]; then
        blue_carries_default=$(metric_rule_vrf /tmp/s62-metrics.txt flowspec_rule_dropped_packets blue "$id_default")
    fi

    # a del addressed to the wrong instance must be refused and leave blue as it was
    ctl --vrf default del "$id_blue" >/tmp/s62-wrong-del.log 2>&1
    wrong_del=$?
    recv_in_fsb2 --bind "$B_IP" --port "$port" --timeout 3 --expect 0 >/tmp/s62-blue-after-del.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue --port "$port" --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then blue_after_del=ok; else blue_after_del=bad; fi
    # a named flush empties only its instance
    ctl --vrf blue flush >/dev/null 2>&1
    ctl --vrf blue commit >/dev/null 2>&1
    blue_rows=$(ctl --vrf blue dump 2>/dev/null | grep -c '"rule_id"' || true)
    default_rows=$(ctl --vrf default dump 2>/dev/null | grep -c '"rule_id"' || true)
    recv_in_fsb2 --bind "$B_IP" --port "$port" --timeout 3 --expect 20 >/tmp/s62-blue-flushed.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue --port "$port" --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then blue_delivered=ok; else blue_delivered=bad; fi
    recv_in_netns --bind "$B_IP" --port "$port" --timeout 3 --expect 0 >/tmp/s62-default-after.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then default_still_blocked=ok; else default_still_blocked=bad; fi
    stop_metrics
    ctl --vrf default flush >/dev/null 2>&1
    ctl --vrf default commit >/dev/null 2>&1

    reason=""
    [ "$default_blocked" = ok ] || reason="$reason default-path-leaked:$(last_recv /tmp/s62-default-drop.log)"
    [ "$blue_blocked" = ok ] || reason="$reason blue-path-leaked:$(last_recv /tmp/s62-blue-drop.log)"
    [ "$blue_up" = 1 ] || reason="$reason exporter-did-not-poll-blue (flowspec_vrf_up{vrf=blue} 1 missing)"
    [ -n "$blue_seq" ] || reason="$reason no-blue-rule-series-for-id-$id_blue (the exporter did not read the named instance)"
    [ "$blue_seq" = "$blue_ctl" ] || reason="$reason blue-metric=$blue_seq blue-ctl=${blue_ctl:-missing}"
    [ "$default_seq" = "$default_ctl" ] || reason="$reason default-metric=$default_seq default-ctl=${default_ctl:-missing}"
    [ -z "$blue_carries_default" ] || reason="$reason blue-carries-default-rule-id-$id_default=$blue_carries_default"
    [ "$wrong_del" -ne 0 ] || reason="$reason a-del-of-blue-id-$id_blue-addressed-to-default-was-accepted"
    [ "$blue_after_del" = ok ] || reason="$reason refused-del-still-removed-blue:$(last_recv /tmp/s62-blue-after-del.log)"
    [ "$blue_rows" = 0 ] || reason="$reason blue-dump-after-its-flush=$blue_rows-want=0"
    [ "$default_rows" = 1 ] || reason="$reason default-dump-after-blue-flush=$default_rows-want=1 (a named flush reached the other instance)"
    [ "$blue_delivered" = ok ] || reason="$reason blue-path-still-dropped-after-flush:$(last_recv /tmp/s62-blue-flushed.log)"
    [ "$default_still_blocked" = ok ] || reason="$reason default-stopped-enforcing-after-blue-flush:$(last_recv /tmp/s62-default-after.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s63() {
    name="S63 stage-kill-discards-staged"
    # test F10: a SIGKILL between staging and publishing must leave the staged
    # set gone (it lives in the process) and the published set enforcing (it
    # lives in the pinned maps, which the 0.7.0 reconcile re-reads). Nothing in
    # the suite killed the agent before this; the only fault injection was a
    # FakeFib error in a unit test.
    port=7540
    id=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":'"$port"'}]' '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the published discard rule"
        return
    }
    if [ -z "$id" ]; then
        fail "$name" "the agent returned no rule id"
        return
    fi
    recv_in_netns --bind "$B_IP" --port "$port" --timeout 3 --expect 0 >/tmp/s63-pre.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then pre=ok; else pre=bad; fi

    # Stage a thousand rules and kill the agent mid-fill: staging is process
    # memory, so none of them may survive the restart.
    (
        i=0
        while [ "$i" -lt 1000 ]; do
            ctl add --match '[{"type":"dst-port","op":"eq","value":'"$((36000 + i))"'}]' \
                --action '[{"kind":"discard"}]' >/dev/null 2>&1 || exit 0
            i=$((i + 1))
        done
    ) &
    fill_pid=$!
    # The non-vacuous guard (T080-36, F080-47): the kill must land on a
    # NON-EMPTY staged set, or the "nothing survived" assertions below pass
    # on an empty stage and prove nothing. Poll the staged rows until the
    # fill has visibly landed (20 rules), then kill.
    staged_before=0
    tries=0
    while [ "$tries" -lt 100 ]; do
        staged_before=$(ctl dump 2>/dev/null | sed -n '/^staged:$/,$p' | grep -c '"rule_id"' || true)
        [ "${staged_before:-0}" -ge 20 ] 2>/dev/null && break
        kill -0 "$fill_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 0.2
    done
    kill -9 "$AGENT_PID" 2>/dev/null
    wait "$AGENT_PID" 2>/dev/null
    kill "$fill_pid" 2>/dev/null
    wait "$fill_pid" 2>/dev/null
    rm -f "$SOCK"
    if ! start_agent; then
        fail "$name" "the agent did not come back after SIGKILL: $(tail -2 "$AGENT_LOG")"
        return
    fi
    pins=$(log_count 'restart: reusing the pinned FS-FIB maps' "$AGENT_LOG")
    rebuilt=$(log_count 'rebuilt the containment walk from the pinned rule buffers' "$AGENT_LOG")
    rules=$(dump_count)
    staged_rows=$(ctl dump 2>/dev/null | sed -n '/^staged:$/,$p' | grep -c '"rule_id"' || true)

    recv_in_netns --bind "$B_IP" --port "$port" --timeout 3 --expect 0 >/tmp/s63-post.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count 20 >/tmp/s63-post-send.log 2>&1
    if wait "$recv_pid"; then post=ok; else post=bad; fi
    second=$(ctl add --match '[{"type":"dst-port","op":"eq","value":36099}]' \
        --action '[{"kind":"discard"}]' --commit 2>/dev/null |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    rules_after=$(dump_count)
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$pre" = ok ] || reason="$reason pre-kill-discard-leaked:$(last_recv /tmp/s63-pre.log)"
    [ -n "$pins" ] && [ "$pins" -ge 1 ] 2>/dev/null || reason="$reason pin-reuse-not-logged=${pins:-unreadable}"
    [ -n "$rebuilt" ] && [ "$rebuilt" -ge 1 ] 2>/dev/null || reason="$reason walk-not-rebuilt=${rebuilt:-unreadable}"
    [ "$rules" = 1 ] || reason="$reason published-after-restart=$rules-want=1 (the staged fill must not survive)"
    [ "$staged_rows" = 0 ] || reason="$reason staged-after-restart=$staged_rows-want=0"
    [ "${staged_before:-0}" -ge 20 ] 2>/dev/null ||
        reason="$reason the-staged-fill-was-vacuous=${staged_before:-0}-want-gte-20 (the kill landed before the fill staged anything)"
    [ "$post" = ok ] || reason="$reason post-restart-discard-leaked:$(last_recv /tmp/s63-post.log)"
    [ -n "$second" ] || reason="$reason a-commit-after-the-kill-was-rejected"
    [ "$rules_after" = 2 ] || reason="$reason dump-after-the-recovery-add=$rules_after-want=2"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s64() {
    name="S64 publish-kill-atomic"
    # test F10's other half: the commit writes the retired buffer and flips
    # ACTIVE last, so a SIGKILL inside it must leave exactly one generation
    # serving - the old set or the complete new one, never a partial publish and
    # never a store that disagrees with the maps. The kill is aimed at the
    # "writing the retired rule buffer" log line; whether it lands before or
    # after the flip is the scheduler's call, and both documented outcomes are
    # asserted.
    port=7550
    id=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":'"$port"'}]' '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the published discard rule"
        return
    }
    if [ -z "$id" ]; then
        fail "$name" "the agent returned no rule id"
        return
    fi
    recv_in_netns --bind "$B_IP" --port "$port" --timeout 3 --expect 0 >/tmp/s64-pre.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then pre=ok; else pre=bad; fi

    # Stage a set large enough that the retired-buffer write has a measurable
    # window, plus one rule whose enforcement tells the two generations apart.
    i=0
    while [ "$i" -lt 4000 ]; do
        ctl add --match '[{"type":"dst-port","op":"eq","value":'"$((37000 + i))"'}]' \
            --action '[{"kind":"traffic-action","sample":true}]' >/dev/null 2>&1 || break
        i=$((i + 1))
    done
    staged=$i
    second=$(ctl add --match '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":7551}]' \
        --action '[{"kind":"discard"}]' 2>/dev/null |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')

    before=$(log_count 'commit: writing the retired rule buffer' "$AGENT_LOG")
    ctl commit >/tmp/s64-commit.log 2>&1 &
    commit_pid=$!
    caught=no
    tries=0
    while [ "$tries" -lt 300 ]; do
        if [ "$(log_count 'commit: writing the retired rule buffer' "$AGENT_LOG")" -gt "$before" ]; then
            caught=yes
            break
        fi
        tries=$((tries + 1))
        sleep 0.1
    done
    kill -9 "$AGENT_PID" 2>/dev/null
    wait "$AGENT_PID" 2>/dev/null
    wait "$commit_pid" 2>/dev/null
    commit_rc=$?
    rm -f "$SOCK"
    if ! start_agent; then
        fail "$name" "the agent did not come back after SIGKILL: $(tail -2 "$AGENT_LOG")"
        return
    fi
    rebuilt=$(log_count 'rebuilt the containment walk from the pinned rule buffers' "$AGENT_LOG")
    rules=$(dump_count)
    staged_rows=$(ctl dump 2>/dev/null | sed -n '/^staged:$/,$p' | grep -c '"rule_id"' || true)

    recv_in_netns --bind "$B_IP" --port "$port" --timeout 3 --expect 0 >/tmp/s64-post.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then post=ok; else post=bad; fi
    recv_in_netns --bind "$B_IP" --port 7551 --timeout 3 --expect 20 >/tmp/s64-second.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7551 --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then second_delivered=ok; else second_delivered=bad; fi

    recovery=$(ctl add --match '[{"type":"dst-port","op":"eq","value":42777}]' \
        --action '[{"kind":"discard"}]' --commit 2>/dev/null |
        sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
    recovery_rules=$(dump_count)
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    hint "S64: caught=$caught commit_rc=$commit_rc staged=$staged published-after-restart=$rules second=$second_delivered log=[$(tail -1 /tmp/s64-commit.log 2>/dev/null)]"

    reason=""
    # The two measurements this scenario exists for: the staged fill has to
    # land (a kill inside a trivial commit measures nothing), and the kill has
    # to hit the retired-buffer write it aims at within the measured window.
    [ "$staged" -ge 1 ] 2>/dev/null ||
        reason="$reason staged-fill-never-landed=$staged (the kill needs a large retired buffer to have a window)"
    [ "$caught" = yes ] || reason="$reason the-kill-missed-the-retired-buffer-write (caught=$caught)"
    [ "$pre" = ok ] || reason="$reason pre-kill-discard-leaked:$(last_recv /tmp/s64-pre.log)"
    [ -n "$rebuilt" ] && [ "$rebuilt" -ge 1 ] 2>/dev/null || reason="$reason walk-not-rebuilt=${rebuilt:-unreadable}"
    [ -n "$second" ] || reason="$reason the-second-generation-rule-was-rejected"
    [ "$staged_rows" = 0 ] || reason="$reason staged-after-restart=$staged_rows-want=0"
    [ "$post" = ok ] || reason="$reason the-published-set-stopped-enforcing:$(last_recv /tmp/s64-post.log)"
    if [ "$rules" = 1 ]; then
        [ "$second_delivered" = ok ] ||
            reason="$reason a-one-rule-generation-holds-a-rule-it-does-not-publish (dump=$rules second=$second_delivered)"
    elif [ "$rules" = "$((staged + 2))" ]; then
        [ "$second_delivered" = bad ] ||
            reason="$reason the-complete-new-generation-was-published-but-its-rule-did-not-enforce"
    else
        reason="$reason partial-publication: dump=$rules want=1-or-$((staged + 2))"
    fi
    [ -n "$recovery" ] || reason="$reason a-commit-after-the-kill-was-rejected"
    [ "$recovery_rules" = "$((rules + 1))" ] || reason="$reason dump-after-the-recovery-commit=$recovery_rules-want=$((rules + 1))"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s65() {
    name="S65 ambiguous-rule"
    # test F5's guard half: rule ids are instance-local, so an unscoped del that
    # names an id two instances answer to must refuse instead of picking one.
    # The guard only shows up on a fresh id space, which is why this scenario
    # starts over the pins: removing them makes both stores begin at 1 again.
    match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":7560}]'
    action='[{"kind":"discard"}]'
    warm_blue
    kill "$AGENT_PID" 2>/dev/null
    wait "$AGENT_PID" 2>/dev/null
    rm -rf /sys/fs/bpf/flowspec
    if ! start_agent; then
        fail "$name" "the agent did not restart over a cleared pin directory: $(tail -2 "$AGENT_LOG")"
        return
    fi
    id_default=$(add_rule_vrf default /tmp/s65-default.err "$match" "$action") || {
        fail "$name" "the agent rejected the discard rule in default: $(cat /tmp/s65-default.err)"
        return
    }
    id_blue=$(add_rule_vrf blue /tmp/s65-blue.err "$match" "$action") || {
        fail "$name" "the agent rejected the discard rule in blue: $(cat /tmp/s65-blue.err)"
        return
    }
    if [ -z "$id_default" ] || [ -z "$id_blue" ]; then
        fail "$name" "a rule id was missing (default=${id_default:-none} blue=${id_blue:-none})"
        return
    fi
    ctl del "$id_default" >/tmp/s65-del.log 2>&1
    unscoped=$?
    default_rows=$(ctl --vrf default dump 2>/dev/null | grep -c '"rule_id"' || true)
    blue_rows=$(ctl --vrf blue dump 2>/dev/null | grep -c '"rule_id"' || true)
    ctl --vrf blue del "$id_blue" >/dev/null 2>&1
    ctl --vrf blue commit >/dev/null 2>&1
    recv_in_netns --bind "$B_IP" --port 7560 --timeout 3 --expect 0 >/tmp/s65-default.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 7560 --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then default_blocked=ok; else default_blocked=bad; fi
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    ctl --vrf blue flush >/dev/null 2>&1
    ctl --vrf blue commit >/dev/null 2>&1

    reason=""
    [ "$id_default" = "$id_blue" ] ||
        reason="$reason fresh-instances-assigned-$id_default-and-$id_blue-want-equal-ids"
    [ "$unscoped" -ne 0 ] || reason="$reason an-unscoped-del-of-a-two-instance-id-was-accepted"
    case "$(cat /tmp/s65-del.log 2>/dev/null)" in
    *"error: ambiguous_rule"*) ;;
    *) reason="$reason unscoped-del-not-refused-as-ambiguous_rule:[$(cat /tmp/s65-del.log 2>/dev/null)]" ;;
    esac
    [ "$default_rows" = 1 ] || reason="$reason default-dump=$default_rows-want=1 (the refused del removed the rule)"
    [ "$blue_rows" = 1 ] || reason="$reason blue-dump=$blue_rows-want=1 (the refused del removed the other instance's rule)"
    [ "$default_blocked" = ok ] || reason="$reason default-path-leaked-after-the-scoped-del:$(last_recv /tmp/s65-default.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# --- S66: the containment fast path's rate (F080-17, study-080 performance.md
# F1). S34 fills one /32, so its packets plan 16,384 candidates, overflow the
# 64-candidate cap and the rate it publishes is the tier chain's floor; S59
# proves the inclusive cap with ten packets at 100 pps. This scenario fills the
# shape the design is for and measures the walked rate at 1, 16 and 64
# candidates ---

# 4,096 /32 rules over 64 distinct /24 buckets: one /32 bucket of 64
# distinct-port rules per 10.(64+k).0.0/24, so the trie and the bucket table
# carry many buckets, none near the cap. The probe destination has to be the
# topology's $B_IP (the sender takes no other destination), so the three
# measured shapes are three rule counts on that one /32: 1, 16 and 64
# candidates, the last being the cap itself.
S66_FILL_NETS=64
S66_FILL_PER_NET=64
S66_FILL_RULES=$((S66_FILL_NETS * S66_FILL_PER_NET))
S66_PROBE_PORT=34064
S66_OFFER=200000
S66_OFFER_PPS=100000

# The QA initramfs has busybox `date`, whose strftime has no %N, so the
# centisecond clock in /proc/uptime is the only sub-second timer here; the
# kernel always prints it as "<seconds>.<centiseconds>".
s66_uptime_ms() {
    u=$(cut -d' ' -f1 /proc/uptime)
    case "$u" in
    *.*) ;;
    *) u=$u.00 ;;
    esac
    printf '%s\n' "$(( ${u%%.*} * 1000 + ${u#*.} * 10 ))"
}

# Stage discard rules on dst-ports <first>..<last> under $B_IP/32, with the
# sample rule at the bucket's highest port ($S66_PROBE_PORT): the sort is the
# dst-port value (S34 leans on the same order to put its sample rule in the
# table's last slot), so the sample rule evaluates last and every walked
# packet reads the whole bucket before it matches. Leaves the sample rule's id
# in s66_sample and a rejection note in s66_reject.
s66_probe_bucket() {
    first=$1
    last=$2
    port=$first
    while [ "$port" -le "$last" ]; do
        if [ "$port" -eq "$S66_PROBE_PORT" ]; then
            action='[{"kind":"traffic-action","sample":true}]'
        else
            action='[{"kind":"discard"}]'
        fi
        match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":'"$port"'}]'
        rid=$(ctl add --match "$match" --action "$action" 2>/tmp/s66-probe.err |
            sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
        if [ -z "$rid" ]; then
            s66_reject="dst-port $port: $(cat /tmp/s66-probe.err)"
            return 1
        fi
        if [ "$port" -eq "$S66_PROBE_PORT" ]; then
            s66_sample=$rid
        fi
        port=$((port + 1))
    done
    return 0
}

scenario_s66() {
    name="S66 containment-fast-path-rate"
    if ! start_metrics; then
        fail "$name" "the metrics endpoint never reported a successful poll: $(tail -1 /tmp/contain-metrics.log 2>/dev/null)"
        return
    fi
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    staged=0
    net=0
    while [ "$net" -lt "$S66_FILL_NETS" ]; do
        addr=$((64 + net))
        base_port=$((2000 + net * S66_FILL_PER_NET))
        per=0
        while [ "$per" -lt "$S66_FILL_PER_NET" ]; do
            port=$((base_port + per))
            match='[{"type":"dst-prefix","addr":"10.'"$addr"'.0.1","prefix_len":32},{"type":"dst-port","op":"eq","value":'"$port"'}]'
            id=$(ctl add --match "$match" --action '[{"kind":"discard"}]' 2>/tmp/s66-add.err |
                sed -n 's/^rule \([0-9][0-9]*\) added in [a-z][a-z0-9_.-]*$/\1/p')
            if [ -z "$id" ]; then
                stop_metrics
                fail "$name" "the agent rejected fill rule $staged (10.$addr.0.1 dst-port $port): $(cat /tmp/s66-add.err)"
                ctl flush >/dev/null 2>&1
                ctl commit >/dev/null 2>&1
                return
            fi
            staged=$((staged + 1))
            per=$((per + 1))
        done
        net=$((net + 1))
    done
    ctl commit >/dev/null 2>&1
    installed=$(dump_count)

    reason=""
    [ "$staged" = "$S66_FILL_RULES" ] || reason="$reason fill-staged=$staged-want=$S66_FILL_RULES"
    [ "$installed" = "$S66_FILL_RULES" ] || reason="$reason fill-installed=$installed-want=$S66_FILL_RULES"

    # The probe rules are grown in ascending order on the one bucket the plan
    # reads for $B_IP, so each point adds only what the next candidate count
    # needs and the sample rule's id and counter survive across the points:
    # 1 candidate is the sample rule alone, 16 adds 34049..34063, 64 adds the
    # rest of 34001..34048 (the cap S59 proves inclusive).
    probe_base=$((S66_PROBE_PORT - 63))
    s66_sample=""
    for cand in 1 16 64; do
        case "$cand" in
        1)
            first_port=$S66_PROBE_PORT
            last_port=$S66_PROBE_PORT
            ;;
        16)
            first_port=$((S66_PROBE_PORT - 15))
            last_port=$((S66_PROBE_PORT - 1))
            ;;
        64)
            first_port=$probe_base
            last_port=$((S66_PROBE_PORT - 16))
            ;;
        esac
        if ! s66_probe_bucket "$first_port" "$last_port"; then
            reason="$reason probe-rule-rejected-at-$cand:$s66_reject"
            break
        fi
        ctl commit >/dev/null 2>&1
        installed=$(dump_count)
        [ "$installed" = "$((S66_FILL_RULES + cand))" ] ||
            reason="$reason installed-at-$cand=$installed-want=$((S66_FILL_RULES + cand))"

        # Warm the flow: the first packet of a burst pays the neighbour and
        # socket setup the walk never sees, and the base counters must not
        # carry it.
        send_flow --port "$S66_PROBE_PORT" --count 10 --pps 100 >/dev/null 2>&1
        # The exporter polls once a second, so a scrape taken right after the
        # warm burst can still be the previous poll: read until two scrapes
        # agree, which is the counter state the measured window starts from.
        base=""
        prev=""
        tries=0
        while [ "$tries" -lt 6 ]; do
            base=$(contain_counters) || base=""
            if [ -n "$base" ] && [ "$base" = "$prev" ]; then
                break
            fi
            prev=$base
            sleep 1
            tries=$((tries + 1))
        done
        if [ -z "$base" ]; then
            reason="$reason containment-series-missing-at-$cand"
            break
        fi
        sample_base=$(rule_stat "$s66_sample" 4)

        recv_in_netns --bind "$B_IP" --port "$S66_PROBE_PORT" --timeout 3 \
            --expect $((S66_OFFER + 1)) >/tmp/s66-recv-"$cand".log 2>&1 &
        recv_pid=$!
        sleep 1
        # The offer is paced so the window's input rate is known: the walk, not
        # a free-running burst, is what the qdisc sheds, so what it absorbs is
        # the number the counters show. The shape is S34's -- a receiver whose
        # expectation exceeds the offer (qa-scenarios.sh:1823), a paced send
        # (:1835), the counter read (:1840), pps (:1844) and the walk and
        # delivery floors (:1848-1849) -- except that the divisor is the
        # measured send duration instead of S34's nominal 5 s: the sender prints
        # no elapsed time, the gap study F4 records.
        t0=$(s66_uptime_ms)
        send_flow --port "$S66_PROBE_PORT" --count "$S66_OFFER" --pps "$S66_OFFER_PPS" \
            >/tmp/s66-send-"$cand".log 2>&1
        t1=$(s66_uptime_ms)
        # The expectation exceeds the offer, so the receiver runs its full
        # silence window and reports the delivered count at exit (S34).
        wait "$recv_pid" 2>/dev/null || true
        elapsed_ms=$((t1 - t0))
        delivered=$(last_recv /tmp/s66-recv-"$cand".log | sed -n 's/^RECV count=\([0-9][0-9]*\).*$/\1/p')
        # The exporter polls once a second, so one scrape can still carry the
        # previous poll's cache while the wire has already gone quiet: the
        # walked and candidate columns would then tear by the packets the last
        # poll missed. Read until two consecutive scrapes agree - the same
        # settle the base read uses - so the delta covers exactly the window's
        # fully-exported state. A genuine walk/candidate disagreement survives
        # the settle and still fails the assertions below.
        after=""
        prev=""
        tries=0
        while [ "$tries" -lt 6 ]; do
            after=$(contain_counters) || after=""
            if [ -n "$after" ] && [ "$after" = "$prev" ]; then
                break
            fi
            prev=$after
            sleep 1
            tries=$((tries + 1))
        done
        deltas=$(contain_deltas "$base" "$after") || true
        walked=$(counter_at "$deltas" 1)
        fallbacks=$(counter_at "$deltas" 2)
        candidate_total=$(counter_at "$deltas" 3)
        sample_after=$(rule_stat "$s66_sample" 4)
        sampled=""
        case "$sample_base$sample_after" in
        *[!0-9]* | '') ;;
        *) sampled=$((sample_after - sample_base)) ;;
        esac

        case "$walked$fallbacks$candidate_total" in
        *[!0-9]* | '')
            reason="$reason counters-at-$cand-missing:[$deltas]"
            ;;
        *)
            [ "$elapsed_ms" -gt 0 ] || elapsed_ms=1
            pps=$((walked * 1000 / elapsed_ms))
            hint "S66 counters: candidates=$cand pps=$pps"
            hint "S66 window: walked=$walked fallbacks=$fallbacks candidate_total=$candidate_total delivered=$delivered sampled=${sampled:-none} offer=$S66_OFFER@$S66_OFFER_PPS elapsed=${elapsed_ms}ms"
            [ "$walked" -ge 1000 ] 2>/dev/null ||
                reason="$reason walked-at-$cand=$walked below the 1,000-packet floor for the measured window"
            [ "$fallbacks" = 0 ] ||
                reason="$reason fallbacks-at-$cand=$fallbacks-want=0 (the bucket is the fast path, not the tier chain)"
            [ "$candidate_total" = "$((cand * walked))" ] ||
                reason="$reason candidate-total-at-$cand=$candidate_total-want=$((cand * walked)) (the plan carried $cand candidates per packet)"
            [ "$sampled" = "$walked" ] ||
                reason="$reason sampled-at-$cand=${sampled:-none}-want=$walked (the last-port sample rule sees every walked packet)"
            ;;
        esac
        [ "$delivered" -ge 1000 ] 2>/dev/null ||
            reason="$reason delivered-at-$cand=${delivered:-none} below the receiver sanity floor:$(last_recv /tmp/s66-recv-"$cand".log)"
    done
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    stop_metrics

    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# --- S67: the restart era of a VPN rule (F080-29/F080-30). The pinned maps
# carry neither rule ids nor route distinguishers, so the rehydrated rule
# enforces without its RD until the adapter re-states the policy and the store
# binds the RD into the held rule; a withdraw-by-RD and a replace-by-RD then
# have to land for real, and a removal that does not land must never be logged
# as a success ---

scenario_s67() {
    name="S67 vpn-restart-rd-lifecycle"
    if ! start_gobgpd_vpn; then
        kill "$gobgpd_pid" 2>/dev/null
        wait "$gobgpd_pid" 2>/dev/null
        fail "$name" "the gobgpd SAFI-134 table never answered: $(tail -1 /tmp/s39-gobgpd.log 2>/dev/null)"
        return
    fi
    warm_blue
    injected=0
    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v4 add --nlri "$S39_VPN_NLRI" \
        --action '[{"kind":"discard"}]' >/tmp/s67-inject.log 2>&1 || injected=1
    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family vpn-v4 --poll-secs 1 \
        >/tmp/s67-adapter.log 2>&1 &
    adapter_pid=$!
    installed=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl --vrf blue dump >/tmp/s67-blue-1.txt 2>/dev/null
        if grep -q "$S39_VPN_NLRI" /tmp/s67-blue-1.txt; then
            installed=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done

    # enforcement before the restart: the blue path is dropped
    recv_in_fsb2 --bind "$B_IP" --port 7570 --timeout 3 --expect 0 >/tmp/s67-blocked.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue --port 7570 --count 20 >/tmp/s67-blocked-send.log 2>&1
    if wait "$recv_pid"; then blocked=ok; else blocked=bad; fi

    # The restart over the pins: the rehydrated rule keeps policing with no RD.
    # The adapter process is restarted with the agent, so its first poll
    # re-states the policy from the snapshot, and the re-add — a duplicate of
    # the held rule — binds the RD back into it instead of being refused.
    kill "$adapter_pid" 2>/dev/null
    wait "$adapter_pid" 2>/dev/null
    if ! restart_agent; then
        kill "$gobgpd_pid" 2>/dev/null
        wait "$gobgpd_pid" 2>/dev/null
        fail "$name" "the agent did not come back after the restart: $(tail -2 "$AGENT_LOG")"
        return
    fi
    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family vpn-v4 --poll-secs 1 \
        >>/tmp/s67-adapter.log 2>&1 &
    adapter_pid=$!
    rebound=no
    tries=0
    while [ "$tries" -lt 20 ]; do
        ctl --vrf blue dump >/tmp/s67-blue-2.txt 2>/dev/null
        if grep -q "$S39_VPN_NLRI" /tmp/s67-blue-2.txt &&
            grep -q '"rds"' /tmp/s67-blue-2.txt &&
            grep -q '"as2:65000:1"' /tmp/s67-blue-2.txt; then
            rebound=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done

    # withdraw by RD: the row leaves the dump and the flow is delivered again.
    # The del is only meaningful once the fresh adapter has re-bound the
    # identity as its own: the dump already shows the rule the agent
    # rehydrated, so rebound=yes can fire a poll before the adapter's first
    # pass, and a del that lands in that window is answered by an adapter that
    # holds no record for the identity (it logs nothing and withdraws nothing).
    # The own-binding line is that record; wait for it, and fail loudly if the
    # adapter instead bound the identity for comparison only - that would mean
    # the durable ownership proof did not survive the restart, which is the
    # defect this scenario exists to catch (F080-29/F080-30).
    rebound_own=0
    tries=0
    while [ "$tries" -lt 10 ]; do
        rebound_own=$(log_count "the dump already publishes the snapshot's policy; the identity is bound as this adapter's own from the ownership state" /tmp/s67-adapter.log 2>/dev/null)
        [ "${rebound_own:-0}" -ge 1 ] 2>/dev/null && break
        grep -q 'binding the identity to that rule for comparison only' /tmp/s67-adapter.log 2>/dev/null && break
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    # The re-bind receipt, on the serial in every run: which binding the fresh
    # adapter chose, and what the ownership state file held when it decided.
    # A file that lost the identity between the restarts is the defect shape;
    # a file that holds it while the adapter still bound comparison-only
    # points at the load, not the write.
    comparison_only=$(grep -c 'binding the identity to that rule for comparison only' /tmp/s67-adapter.log 2>/dev/null || true)
    file_identities=$(grep -o '"nlri_hex":"[^"]*"' /run/flowspec/installed-*.json 2>/dev/null | tr '\n' ' ')
    file_has_identity=no
    case "$file_identities" in *"$S39_VPN_NLRI"*) file_has_identity=yes ;; esac
    installed_lines=$(grep -c 'flowspec rule installed' /tmp/s67-adapter.log 2>/dev/null || true)
    reject_lines=$(grep -ci 'rejected the rule' /tmp/s67-adapter.log 2>/dev/null || true)
    rebound_rows=$(grep -c '"rule_id"' /tmp/s67-blue-2.txt 2>/dev/null || true)
    gone_dump=$(grep -o '"rule_id": [0-9]*\|"rds": \[[^]]*\]' /tmp/s67-blue-3.txt 2>/dev/null | tr '\n' ' ')
    adapter_tail=$(tail -12 /tmp/s67-adapter.log 2>/dev/null | sed 's/[^[:print:]]\[[0-9;]*m//g' | tr '\n' '|')
    hint "S67 re-bind: own=${rebound_own:-0} comparison=${comparison_only:-0} file-has-identity=$file_has_identity installed=$installed_lines rejected=$reject_lines rebound-rows=$rebound_rows gone-dump=[$gone_dump] tail=[$adapter_tail]"
    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v4 del --nlri "$S39_VPN_NLRI" \
        --action '[{"kind":"discard"}]' >/tmp/s67-del.log 2>&1
    withdrawn=$?
    gone=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        # A dump that READ successfully and no longer names the rule is the
        # withdrawn state - including the empty dump a single-rule instance
        # leaves once its only rule is gone. A dump that FAILED to read (the
        # exit code says so) proves nothing and keeps the loop waiting: the
        # file's emptiness alone cannot tell a withdrawal from a failed read.
        if ctl --vrf blue dump >/tmp/s67-blue-3.txt 2>/dev/null &&
            ! grep -q "$S39_VPN_NLRI" /tmp/s67-blue-3.txt; then
            gone=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    recv_in_fsb2 --bind "$B_IP" --port 7571 --timeout 3 --expect 20 >/tmp/s67-delivered.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue --port 7571 --count 20 >/tmp/s67-delivered-send.log 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi

    # replace by RD: the same NLRI comes back with a mark action, so the old
    # rule is withdrawn by RD and exactly one rule — the mark — stays enforcing
    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v4 add --nlri "$S39_VPN_NLRI" \
        --action '[{"kind":"discard"}]' >/tmp/s67-readd.log 2>&1
    reinstalled=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl --vrf blue dump >/tmp/s67-blue-4.txt 2>/dev/null
        if grep -q "$S39_VPN_NLRI" /tmp/s67-blue-4.txt; then
            reinstalled=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v4 add --nlri "$S39_VPN_NLRI" \
        --action '[{"kind":"mark","dscp":46}]' >/tmp/s67-replace.log 2>&1
    replaced=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl --vrf blue dump >/tmp/s67-blue-5.txt 2>/dev/null
        if [ "$(grep -c '"rule_id"' /tmp/s67-blue-5.txt 2>/dev/null || true)" = 1 ] &&
            grep -q '"kind": "mark"' /tmp/s67-blue-5.txt; then
            replaced=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    replaced_rows=$(grep -c '"rule_id"' /tmp/s67-blue-5.txt 2>/dev/null || true)
    replaced_marked=$(grep -c '"kind": "mark"' /tmp/s67-blue-5.txt 2>/dev/null || true)
    recv_in_fsb2 --bind "$B_IP" --port 7572 --timeout 3 --expect 20 >/tmp/s67-marked.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue --port 7572 --count 20 >/tmp/s67-marked-send.log 2>&1
    if wait "$recv_pid"; then marked_delivered=ok; else marked_delivered=bad; fi

    # a removal that does not land must never be logged as a success: with the
    # agent unreachable the withdrawal fails on every poll, the warn names it,
    # and no further success line appears
    kill "$AGENT_PID" 2>/dev/null
    wait "$AGENT_PID" 2>/dev/null
    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v4 del --nlri "$S39_VPN_NLRI" \
        --action '[{"kind":"mark","dscp":46}]' >/tmp/s67-del-2.log 2>&1
    tries=0
    while [ "$tries" -lt 5 ]; do
        sleep 1
        tries=$((tries + 1))
    done
    failed_warns=$(log_count 'withdrawing a flowspec rule failed' /tmp/s67-adapter.log)
    success_lines=$(log_count 'withdrawn from the instance that enforced it' /tmp/s67-adapter.log)
    replaced_lines=$(log_count 'vpn flowspec rule replaced' /tmp/s67-adapter.log)
    restart_agent

    kill "$adapter_pid" 2>/dev/null
    wait "$adapter_pid" 2>/dev/null
    kill "$gobgpd_pid" 2>/dev/null
    wait "$gobgpd_pid" 2>/dev/null

    reason=""
    [ "$injected" -eq 0 ] || reason="$reason inject-failed:$(tail -1 /tmp/s67-inject.log)"
    [ "$installed" = yes ] ||
        reason="$reason adapter-never-installed:[$(tail -1 /tmp/s67-adapter.log 2>/dev/null)]"
    [ "$blocked" = ok ] || reason="$reason pre-restart-discard-leaked:$(last_recv /tmp/s67-blocked.log)"
    [ "$rebound" = yes ] ||
        reason="$reason the-rehydrated-rule-never-regained-its-rd:[$(grep -A2 '"rds"' /tmp/s67-blue-2.txt 2>/dev/null | tail -3 | tr '\n' ' ')]"
    [ "$withdrawn" -eq 0 ] || reason="$reason inject-del-failed:$(tail -1 /tmp/s67-del.log)"
    [ "$gone" = yes ] || reason="$reason the-withdrawn-rule-still-shows-in-the-dump"
    [ "$delivered" = ok ] || reason="$reason withdrawal-not-effective:$(last_recv /tmp/s67-delivered.log)"
    [ "$reinstalled" = yes ] || reason="$reason the-replacement-never-installed:$(tail -1 /tmp/s67-readd.log)"
    [ "$replaced" = yes ] ||
        reason="$reason the-replacement-did-not-collapse-to-one-marked-rule:rows=$replaced_rows-marked=$replaced_marked"
    [ "$marked_delivered" = ok ] || reason="$reason the-mark-rule-dropped-traffic:$(last_recv /tmp/s67-marked.log)"
    [ "$replaced_lines" -ge 1 ] 2>/dev/null ||
        reason="$reason the-replacement-was-never-logged-as-landed"
    [ "${failed_warns:-0}" -ge 1 ] 2>/dev/null ||
        reason="$reason the-failed-removal-was-never-logged-as-a-failure"
    [ "${success_lines:-0}" = 1 ] 2>/dev/null ||
        reason="$reason a-success-line-appeared-for-a-removal-that-did-not-land:$success_lines"
    [ "${rebound_own:-0}" -ge 1 ] 2>/dev/null ||
        reason="$reason the-restart-never-re-bound-the-identity-as-own:$rebound_own (the adapter must bind it from the durable proof before the del means anything; comparison-only binds=$comparison_only, the ownership file held the identity: $file_has_identity)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# --- S70: hook liveness (T080-08, finding F080-32). A deleted-and-recreated
# veth detaches the XDP program and the TCX links while the agent keeps
# serving its maps, so flowspec_agent_up stays 1 over hooks that police
# nothing. The hook watchdog re-resolves the ifindex on a timer, drops
# flowspec_hooks_attached{vrf,iface} to 0, and exits non-zero so the
# supervisor's restart re-runs the all-or-nothing attach on the new ifindex;
# this batch has no systemd, so the scenario plays the supervisor with
# start_agent. Run it last: the recreated fs-a has a new ifindex for the rest
# of the batch. ---

# The value of the hooks gauge for one vrf/iface pair, in either label order.
s70_hooks_gauge() { # <scrape-file> <vrf> <iface>
    awk -v vrf="$2" -v iface="$3" '
        index($1, "flowspec_hooks_attached{") == 1 &&
            index($1, "vrf=\"" vrf "\"") && index($1, "iface=\"" iface "\"") { print $2; exit }
    ' "$1"
}

scenario_s70() {
    name="S70 hook-watch-veth-recreate"
    if ! restart_agent --hook-watch-secs 1; then
        fail "$name" "the agent with the hook watchdog never came up: $(tail -2 "$AGENT_LOG")"
        return
    fi
    if ! start_metrics; then
        fail "$name" "the metrics exporter never came up: $(tail -2 /tmp/contain-metrics.log)"
        return
    fi
    match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]'
    rule=$(add_rule "$match" '[{"kind":"discard"}]') || {
        fail "$name" "the agent rejected the discard rule: $(ctl dump 2>&1 | tail -1)"
        return
    }
    recv_in_netns --port 9993 --timeout 3 --expect 0 >/tmp/s70-blocked.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 9993 --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then blocked=ok; else blocked=bad; fi
    blocked_drops=$(rule_stat "$rule" 5)

    wget -q -O /tmp/s70-scrape1 http://127.0.0.1:9106/metrics 2>/dev/null
    hooks_before=$(s70_hooks_gauge /tmp/s70-scrape1 default fs-a)

    # Delete and recreate the watched pair: the fresh fs-a carries a new
    # ifindex, which detaches the old XDP program and TCX links.
    recreated=ok
    $IP link del fs-a 2>/dev/null
    $IP link add fs-a type veth peer name fs-b 2>/dev/null || recreated=bad
    $IP addr add "$A_IP/24" dev fs-a 2>/dev/null || recreated=bad
    $IP link set fs-a up 2>/dev/null || recreated=bad
    $IP link set fs-b netns "$NETNS" 2>/dev/null || recreated=bad
    $IP netns exec "$NETNS" "$IP" addr add "$B_IP/24" dev fs-b 2>/dev/null || recreated=bad
    $IP netns exec "$NETNS" "$IP" link set fs-b up 2>/dev/null || recreated=bad
    # The pair the batch started with also carried the RFC 8956 scenario
    # addresses; a recreation that restores only the /24s leaves every later
    # IPv6 sender and receiver unable to bind.
    $IP -6 addr add "$A_IP6/64" dev fs-a 2>/dev/null || recreated=bad
    $IP netns exec "$NETNS" "$IP" -6 addr add "$B_IP6/64" dev fs-b 2>/dev/null || recreated=bad

    # The watchdog notices within one interval — whether it ticks on the gone
    # interface or on the reindexed one — publishes the detached verdict, and
    # the process exits non-zero.
    exited=no
    rc=""
    tries=0
    while [ "$tries" -lt 15 ]; do
        if ! kill -0 "$AGENT_PID" 2>/dev/null; then
            wait "$AGENT_PID"
            rc=$?
            exited=yes
            break
        fi
        tries=$((tries + 1))
        sleep 1
    done

    # The exporter serves 0 for the detached interface while the process is
    # gone: the verdict file outlives the agent that wrote it.
    dropped=no
    tries=0
    while [ "$tries" -lt 10 ]; do
        wget -q -O /tmp/s70-scrape0 http://127.0.0.1:9106/metrics 2>/dev/null
        if [ "$(s70_hooks_gauge /tmp/s70-scrape0 default fs-a)" = "0" ]; then
            dropped=yes
            break
        fi
        tries=$((tries + 1))
        sleep 1
    done

    # The supervisor's job, played here: re-run the attach path on the new
    # ifindex. The pinned rule set is rehydrated by the restart, so the same
    # discard rule comes back without a re-add.
    if ! start_agent --hook-watch-secs 1; then
        fail "$name" "the restarted agent never came up: $(tail -2 "$AGENT_LOG")"
        return
    fi
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl stats >/dev/null 2>&1 && break
        tries=$((tries + 1))
        sleep 1
    done

    reinstated=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        wget -q -O /tmp/s70-scrape2 http://127.0.0.1:9106/metrics 2>/dev/null
        if [ "$(s70_hooks_gauge /tmp/s70-scrape2 default fs-a)" = "1" ]; then
            reinstated=yes
            break
        fi
        tries=$((tries + 1))
        sleep 1
    done
    still_published=no
    tries=0
    while [ "$tries" -lt 10 ]; do
        if ctl dump 2>/dev/null | grep -q "\"$B_IP\""; then
            still_published=yes
            break
        fi
        tries=$((tries + 1))
        sleep 1
    done

    # Policing resumed on the fresh hooks: the same rule drops again, and the
    # drops counter proves the drop came from the rule, not from a flow that
    # never left the sender.
    warm_arp >/dev/null 2>&1
    drops_before=$(rule_stat "$rule" 5)
    recv_in_netns --port 9993 --timeout 3 --expect 0 >/tmp/s70-resumed.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 9993 --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then resumed=ok; else resumed=bad; fi
    drops_after=$(rule_stat "$rule" 5)

    # The fresh pair also lost its neighbour cache: spend the IPv6 NS/NA
    # exchange here so the RFC 8956 fragment scenarios after this one do not
    # race discovery inside their timed receive windows.
    "$QA" send --dst "$B_IP6" --bind "$A_IP6" --port 9998 --count 5 --pps 50 >/dev/null 2>&1

    reason=""
    [ "$recreated" = ok ] || reason="$reason the-veth-pair-did-not-come-back"
    [ "$blocked" = ok ] ||
        reason="$reason the-discard-rule-did-not-block-before-the-recreate:$(last_recv /tmp/s70-blocked.log)"
    [ "${blocked_drops:-0}" -ge 1 ] 2>/dev/null ||
        reason="$reason the-drops-counter-never-moved-before-the-recreate:$blocked_drops"
    [ "$hooks_before" = "1" ] ||
        reason="$reason the-gauge-did-not-read-1-while-attached:$hooks_before"
    [ "$exited" = yes ] || reason="$reason the-agent-never-exited-after-the-recreate"
    if [ "$exited" = yes ]; then
        [ "${rc:-1}" -ne 0 ] 2>/dev/null ||
            reason="$reason the-agent-exited-with-rc-$rc-want-non-zero"
    fi
    [ "$dropped" = yes ] || reason="$reason the-gauge-never-dropped-to-0"
    [ "$reinstated" = yes ] || reason="$reason the-gauge-never-returned-to-1"
    [ "$still_published" = yes ] ||
        reason="$reason the-restarted-agent-lost-the-published-rule"
    [ "$resumed" = ok ] ||
        reason="$reason policing-did-not-resume-after-the-restart:$(last_recv /tmp/s70-resumed.log)"
    [ "${drops_after:-0}" -gt "${drops_before:-0}" ] 2>/dev/null ||
        reason="$reason the-drops-counter-never-moved-after-the-restart:$drops_before-$drops_after"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s68() {
    name="S68 adapter-restart-safi133-sweep"
    # test F080-08: a SAFI-133 route withdrawn from BGP while the adapter was
    # down stays enforced until the restarted adapter's first poll sweeps it.
    # The sweep may only touch rules the adapter can prove it installed, which
    # is what the ownership state the previous process persisted across the
    # restart carries: without it the fresh process cannot attribute the rule
    # and the discard would keep policing.
    write_gobgpd_conf
    "$GOBGPD" -f /tmp/gobgpd.conf --api-hosts 127.0.0.1:50051 --pprof-disable \
        --metrics-path= >/tmp/s68-gobgpd.log 2>&1 &
    gobgpd_pid=$!
    ready=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        if "$INJECT" --gobgp 127.0.0.1:50051 --family v4 list >/tmp/s68-list.log 2>&1; then
            ready=yes
            break
        fi
        kill -0 "$gobgpd_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    if [ "$ready" != yes ]; then
        fail "$name" "the gobgpd API never answered: $(tail -1 /tmp/s68-gobgpd.log)"
        return
    fi
    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family v4 --poll-secs 1 >/tmp/s68-adapter.log 2>&1 &
    adapter_pid=$!
    "$INJECT" --gobgp 127.0.0.1:50051 --family v4 add \
        --nlri 060120c0a86402 --action '[{"kind":"discard"}]' >/tmp/s68-inject.log 2>&1
    injected=$?
    shown=no
    tries=0
    while [ "$tries" -lt 8 ]; do
        if ctl dump 2>/dev/null | grep -q "\"$B_IP\""; then
            shown=yes
            break
        fi
        tries=$((tries + 1))
        sleep 1
    done
    recv_in_netns --port 9999 --timeout 3 --expect 0 >/tmp/s68-pre.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 9999 --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then pre=ok; else pre=bad; fi

    # the adapter restarts, and the route is withdrawn from BGP while it is
    # down, so only a first poll that sweeps can stop the policing
    kill "$adapter_pid" 2>/dev/null
    wait "$adapter_pid" 2>/dev/null
    "$INJECT" --gobgp 127.0.0.1:50051 --family v4 del \
        --nlri 060120c0a86402 --action '[{"kind":"discard"}]' >/tmp/s68-del.log 2>&1
    withdrawn=$?

    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family v4 --poll-secs 1 >/tmp/s68-adapter2.log 2>&1 &
    adapter_pid=$!
    swept=no
    tries=0
    while [ "$tries" -lt 10 ]; do
        if ! ctl dump 2>/dev/null | grep -q "\"$B_IP\""; then
            swept=yes
            break
        fi
        tries=$((tries + 1))
        sleep 1
    done
    recv_in_netns --port 9999 --timeout 3 --expect 20 >/tmp/s68-post.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 9999 --count 20 >/dev/null 2>&1
    if wait "$recv_pid"; then post=ok; else post=bad; fi

    kill "$adapter_pid" "$gobgpd_pid" 2>/dev/null
    wait "$adapter_pid" 2>/dev/null
    wait "$gobgpd_pid" 2>/dev/null
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$injected" -eq 0 ] || reason="$reason inject-failed:$(tail -1 /tmp/s68-inject.log)"
    [ "$withdrawn" -eq 0 ] || reason="$reason withdraw-failed:$(tail -1 /tmp/s68-del.log)"
    [ "$shown" = yes ] || reason="$reason adapter-never-installed:$(tail -1 /tmp/s68-adapter.log)"
    [ "$pre" = ok ] || reason="$reason discard-not-applied-before-restart:$(last_recv /tmp/s68-pre.log)"
    [ "$swept" = yes ] || reason="$reason sweep-never-withdrew:$(tail -2 /tmp/s68-adapter2.log)"
    [ "$post" = ok ] || reason="$reason stale-rule-still-policing:$(last_recv /tmp/s68-post.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s69() {
    name="S69 upgrade parks incompatible pins"
    # F080-31 (T080-07): a build whose map layout differs from the pinned set
    # cannot reopen the pins — 0.7.0 refused the load, and with Restart=always
    # the unit ended failed with zero enforcement until a human removed
    # /sys/fs/bpf/flowspec by hand. The agent now stamps the layout it writes
    # beside the maps at first boot, and the startup pre-flight parks a pin
    # set whose stamp is missing or mismatched under a versioned name, then
    # starts fresh. The parked set is gone by design; the adapter republishes
    # at its next poll.
    #
    # Part 1 boots the agent to create a real pin set with its stamp. Part 2
    # deletes the stamp — exactly what a 0.6.0 pin set looks like to the
    # pre-flight, which decides on the stamp and never opens the old maps —
    # and restarts: the pins must be parked, the warning must be in the log,
    # and the fresh agent must serve an empty table then accept an add.
    kill "$AGENT_PID" 2>/dev/null
    wait "$AGENT_PID" 2>/dev/null
    rm -rf /sys/fs/bpf/flowspec /sys/fs/bpf/flowspec-pre-*
    if ! start_agent; then
        fail "$name" "the agent never wrote its first-boot pins: $(tail -2 "$AGENT_LOG")"
        return
    fi
    kill "$AGENT_PID" 2>/dev/null
    wait "$AGENT_PID" 2>/dev/null
    stamped=no
    [ -e /sys/fs/bpf/flowspec/LAYOUT ] && stamped=yes
    rm -f /sys/fs/bpf/flowspec/LAYOUT
    if ! start_agent; then
        fail "$name" "the agent did not start over the stamp-less pin set: $(tail -2 "$AGENT_LOG")"
        return
    fi

    # The parked directory keeps the predecessor's pins for the operator's
    # forensics, and the fresh boot stamps its own layout again.
    parked=no
    for d in /sys/fs/bpf/flowspec-pre-* /sys/fs/bpf/flowspec/*-pre-*; do
        if [ -d "$d" ] && [ -e "$d/RULES0" ]; then
            parked=yes
            break
        fi
    done
    warned=$(log_count 'parked a pin set written by an incompatible build' "$AGENT_LOG")
    restamped=no
    [ -e /sys/fs/bpf/flowspec/LAYOUT ] && restamped=yes
    empty=$(dump_count)
    add_err=/tmp/s69-add.err
    id=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]' \
        '[{"kind":"discard"}]' 2>"$add_err")
    added=no
    [ -n "$id" ] && added=yes
    after=$(dump_count)

    # Cleanup before the verdict: drop the add so the batch ends on a
    # stamped, empty pin set; the parked copy stays, exactly as the agent
    # leaves it for the operator.
    [ -n "$id" ] && ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$stamped" = yes ] || reason="$reason no-stamp-at-first-boot"
    # The pin root holds BPF pin names (plain identifiers) and the listing
    # only fills a diagnostic string, so ls is safe here.
    # shellcheck disable=SC2012
    [ "$parked" = yes ] || reason="$reason pins-not-parked:$(ls /sys/fs/bpf 2>/dev/null | tr '\n' ' ')"
    [ "$warned" -ge 1 ] || reason="$reason park-warning-missing:$(tail -1 "$AGENT_LOG")"
    [ "$restamped" = yes ] || reason="$reason fresh-boot-not-restamped"
    [ "$empty" = 0 ] || reason="$reason table-not-empty-after-park:$empty"
    [ "$added" = yes ] || reason="$reason add-refused:$(tail -1 "$add_err")"
    [ "$after" -ge 1 ] || reason="$reason dump-does-not-serve-the-add:$after"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s71() {
    name="S71 pin-root single owner"
    # F080-35 (T080-09): the pin paths derive from the VRF name alone, so an
    # operator who followed the old --socket-only advice started a second
    # agent that reused the first one's maps and reconciled its live rule
    # set from two divergent in-memory stores; the kernel catches only the
    # same-interface attach (-EBUSY), never the shared pins. The agent now
    # flocks its pin root before the first map load and refuses to start
    # while another process holds it. The refusal names the holder's pid,
    # which is the only identity the kernel exposes for an flock (the pid
    # column of /proc/locks). The lock sits on the pin root directory itself
    # because bpffs has no create/mknod for plain files and refuses dot
    # names, so a .lock file cannot exist there; the lock dies with the
    # process, leaving nothing to clean up after a crash.
    #
    # Part 1: a second agent with its own socket but the default pin root is
    # refused before it loads anything, and the refusal names agent 1's pid.
    # Part 2: the same invocation with --pin-dir of its own starts, and both
    # agents run side by side; agent 1 keeps its socket and its policy.
    "$AGENT" --iface fs-c --xdp-mode generic --socket /tmp/s71-second.sock \
        >/tmp/s71-refused.log 2>&1 &
    second_pid=$!
    wait "$second_pid"
    refused_rc=$?
    refused=$(grep -c 'owns the pin root' /tmp/s71-refused.log)
    holder=$(sed -n 's/.*held by pid \([0-9][0-9]*\).*/\1/p' /tmp/s71-refused.log | tail -1)

    "$AGENT" --iface fs-c --xdp-mode generic --socket /tmp/s71-second.sock \
        --pin-dir /sys/fs/bpf/flowspec-s71 >/tmp/s71-second.log 2>&1 &
    second_pid=$!
    started=no
    tries=0
    while [ "$tries" -lt 90 ]; do
        if [ -S /tmp/s71-second.sock ]; then
            started=yes
            break
        fi
        if ! kill -0 "$second_pid" 2>/dev/null; then
            break
        fi
        tries=$((tries + 1))
        sleep 1
    done
    # The second agent's control plane answers, and the first agent lost
    # nothing: its socket still serves and its process still lives.
    if [ "$started" = yes ]; then
        "$CTL" --socket /tmp/s71-second.sock dump >/tmp/s71-second-dump.log 2>&1
        second_serves=$?
    else
        second_serves=1
    fi
    ctl dump >/tmp/s71-first-dump.log 2>&1
    first_serves=$?
    if kill -0 "$AGENT_PID" 2>/dev/null; then first_alive=yes; else first_alive=no; fi

    # Cleanup before the verdict: the batch's next scenarios need agent 1's
    # pin root untouched and no second agent's pins left on bpffs.
    kill "$second_pid" 2>/dev/null
    wait "$second_pid" 2>/dev/null
    rm -f /tmp/s71-second.sock
    rm -rf /sys/fs/bpf/flowspec-s71

    reason=""
    [ "$refused_rc" -ne 0 ] || reason="$reason second-agent-was-not-refused"
    [ "$refused" -ge 1 ] || reason="$reason refusal-not-named:$(tail -1 /tmp/s71-refused.log)"
    [ "$holder" = "$AGENT_PID" ] || reason="$reason holder-pid=${holder:-none} (want $AGENT_PID)"
    [ "$started" = yes ] || reason="$reason second-agent-never-started:$(tail -1 /tmp/s71-second.log)"
    [ "$second_serves" = 0 ] || reason="$reason second-agent-not-serving:$(tail -1 /tmp/s71-second-dump.log)"
    [ "$first_serves" = 0 ] || reason="$reason first-agent-not-serving:$(tail -1 /tmp/s71-first-dump.log)"
    [ "$first_alive" = yes ] || reason="$reason first-agent-died"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# The FF and LF fragment bits (RFC 8955 §4.2.2.12 Figure 4) had no executable
# evidence: the unit mask test covers DF only and S19 drives IsF alone, while a
# fragmenting sender produces exactly FF on a first fragment and LF on a last
# one. A pair send alone cannot tell them apart - FF, IsF and LF each drop one
# of the two fragments and the datagram reassembles in neither case - so each
# scenario pairs the reassembly verdict with the per-rule matched counter and a
# lone tail fragment:
#   - an IPv4/IPv6 pair send is one FF fragment and one (IsF|LF) fragment, so a
#     bit selecting only one of them matches exactly half of the fragments;
#   - an IPv6 --mode tail send is a lone LF fragment, which an FF rule must not
#     match and an LF rule must.
# The mask bits are the plan's (flowspec-common/src/wire.rs): DF=1 IsF=2 FF=4
# LF=8.
scenario_s72() {
    name="S72 fragment-FF-first-only"
    port=7550
    n=10
    id4=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"fragment","op":"match","mask":4}]' '[{"kind":"discard"}]') || id4=""
    id6=$(add_rule6 '[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128},{"type":"fragment","op":"match","mask":4}]' '[{"kind":"discard"}]') || id6=""
    if [ -z "$id4" ] || [ -z "$id6" ]; then
        fail "$name" "the agent rejected an FF rule (v4=${id4:-none} v6=${id6:-none})"
        return
    fi

    # IPv4 pair: the first fragment is dropped, so the datagram never
    # reassembles and nothing is delivered; exactly the n first fragments of
    # the 2n fragments match.
    recv_in_netns --port "$port" --timeout 3 --expect 0 >/tmp/s72-v4-pair.log 2>&1 &
    recv_pid=$!
    sleep 1
    frag_send --port "$port" --count "$n" --pps 100 >/tmp/s72-v4-send.log 2>&1
    if wait "$recv_pid"; then v4_delivered=ok; else v4_delivered=bad; fi
    v4_matched=$(rule_stat "$id4" 2)

    # The same shape on IPv6 gives the v6 FF rule a positive case before the
    # tail leg reads its counter.
    recv_in_netns --bind "$B_IP6" --port "$port" --timeout 3 --expect 0 >/tmp/s72-v6-pair.log 2>&1 &
    recv_pid=$!
    sleep 1
    frag6_send --port "$port" --count "$n" --pps 100 >/tmp/s72-v6-send.log 2>&1
    if wait "$recv_pid"; then v6_delivered=ok; else v6_delivered=bad; fi
    v6_pair=$(rule_stat "$id6" 2)

    # A lone non-first fragment is (IsF|LF) and never FF, so the counter must
    # not move: this is the half that separates FF from LF.
    frag6_send --mode tail --port "$port" --count "$n" --pps 100 >/tmp/s72-v6-tail.log 2>&1
    sleep 1
    v6_tail=$(rule_stat "$id6" 2)

    ctl del "$id4" >/dev/null 2>&1
    ctl del "$id6" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    hint "S72 counters: v4-first=$v4_matched v6-pair=$v6_pair v6-after-tail=$v6_tail"

    reason=""
    [ "$v4_delivered" = ok ] || reason="$reason v4-first-leaked:$(last_recv /tmp/s72-v4-pair.log)"
    [ "$v4_matched" = "$n" ] || reason="$reason v4-ff-matched=$v4_matched-want=$n (one first fragment per pair, not both fragments)"
    [ "$v6_delivered" = ok ] || reason="$reason v6-first-leaked:$(last_recv /tmp/s72-v6-pair.log)"
    [ "$v6_pair" = "$n" ] || reason="$reason v6-ff-matched=$v6_pair-want=$n"
    [ "$v6_tail" = "$v6_pair" ] || reason="$reason v6-tail-changed=$v6_pair->$v6_tail (FF must not select a last fragment)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s73() {
    name="S73 fragment-LF-last-only"
    port=7551
    n=10
    id4=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"fragment","op":"match","mask":8}]' '[{"kind":"discard"}]') || id4=""
    id6=$(add_rule6 '[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128},{"type":"fragment","op":"match","mask":8}]' '[{"kind":"discard"}]') || id6=""
    if [ -z "$id4" ] || [ -z "$id6" ]; then
        fail "$name" "the agent rejected an LF rule (v4=${id4:-none} v6=${id6:-none})"
        return
    fi

    # IPv4 pair: the last fragment is dropped, so the datagram never
    # reassembles and exactly the n last fragments match.
    recv_in_netns --port "$port" --timeout 3 --expect 0 >/tmp/s73-v4-pair.log 2>&1 &
    recv_pid=$!
    sleep 1
    frag_send --port "$port" --count "$n" --pps 100 >/tmp/s73-v4-send.log 2>&1
    if wait "$recv_pid"; then v4_delivered=ok; else v4_delivered=bad; fi
    v4_matched=$(rule_stat "$id4" 2)

    recv_in_netns --bind "$B_IP6" --port "$port" --timeout 3 --expect 0 >/tmp/s73-v6-pair.log 2>&1 &
    recv_pid=$!
    sleep 1
    frag6_send --port "$port" --count "$n" --pps 100 >/tmp/s73-v6-send.log 2>&1
    if wait "$recv_pid"; then v6_delivered=ok; else v6_delivered=bad; fi
    v6_pair=$(rule_stat "$id6" 2)

    # The lone tail fragment is a last fragment: LF selects it, so the counter
    # gains one per send on top of the pair leg. S72 asserts the mirror image
    # (an FF rule stays flat here), and the two together pin the bit from both
    # sides.
    frag6_send --mode tail --port "$port" --count "$n" --pps 100 >/tmp/s73-v6-tail.log 2>&1
    sleep 1
    v6_tail=$(rule_stat "$id6" 2)

    ctl del "$id4" >/dev/null 2>&1
    ctl del "$id6" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    hint "S73 counters: v4-last=$v4_matched v6-pair=$v6_pair v6-after-tail=$v6_tail (want $((2 * n)))"

    reason=""
    [ "$v4_delivered" = ok ] || reason="$reason v4-last-leaked:$(last_recv /tmp/s73-v4-pair.log)"
    [ "$v4_matched" = "$n" ] || reason="$reason v4-lf-matched=$v4_matched-want=$n (one last fragment per pair, not both fragments)"
    [ "$v6_delivered" = ok ] || reason="$reason v6-last-leaked:$(last_recv /tmp/s73-v6-pair.log)"
    [ "$v6_pair" = "$n" ] || reason="$reason v6-lf-matched=$v6_pair-want=$n"
    [ "$v6_tail" = "$((2 * n))" ] || reason="$reason v6-after-tail=$v6_tail-want=$((2 * n)) (LF must select a lone last fragment)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s74() {
    name="S74 later-mark-dscp-baseline"
    port=7560
    n=20
    # F080-05 and the unit pin eval.rs::no_mark_baseline_reads_the_parse_time_tos:
    # a dscp-match compares the parse-time TOS until a mark has landed EARLIER
    # in the same walk, so a mark collected by a later-evaluated rule is not
    # retroactive. S52 covers the forward direction (mark rule first, dscp rule
    # later, sees the marked value); this scenario orders the dscp rule before
    # the mark rule and asserts the opposite: the packet leaves with the marked
    # TOS while the dscp rule never matched it.
    #
    # The order is the walk's, and both branches share it: the /32 rule owns the
    # deepest bucket, so the containment walk visits it before the /24 mark
    # rule, exactly as the tier chain compares the longer prefix first (RFC 8955
    # §5.1). The two rules also differ in prefix, so the store keeps them apart
    # without a component tie-break.
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    id_dscp=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"dst-port","op":"eq","value":'"$port"'},{"type":"dscp","op":"eq","value":46}]' '[{"kind":"discard"}]') || id_dscp=""
    id_mark=$(add_rule '[{"type":"dst-prefix","addr":"192.168.100.0","prefix_len":24},{"type":"dst-port","op":"eq","value":'"$port"'}]' '[{"kind":"mark","dscp":46}]') || id_mark=""
    if [ -z "$id_dscp" ] || [ -z "$id_mark" ]; then
        ctl flush >/dev/null 2>&1
        ctl commit >/dev/null 2>&1
        fail "$name" "the agent rejected a rule (dscp=${id_dscp:-none} mark=${id_mark:-none})"
        return
    fi

    # Leg 1: the packet arrives unmarked. The dscp rule is evaluated first and
    # reads DSCP 0, so it does not match; the mark rule lands and the receiver
    # sees 0xb8. That is only possible if the dscp rule never saw the mark.
    recv_in_netns --port "$port" --timeout 3 --expect "$n" >/tmp/s74-unmarked.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count "$n" --pps 100 >/tmp/s74-unmarked-send.log 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
    tos=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=\(0x[0-9a-f][0-9a-f]\) .*/\1/p' /tmp/s74-unmarked.log)
    dscp_matched=$(rule_stat "$id_dscp" 2)
    dscp_dropped=$(rule_stat "$id_dscp" 5)
    mark_matched=$(rule_stat "$id_mark" 2)
    marked=$(rule_stat "$id_mark" 6)

    # Leg 2, the positive control: the same dscp rule drops a packet that
    # already carries DSCP 46 when it is parsed, so leg 1's flat counter is the
    # evaluation order and not a dead component. The drop stops the walk before
    # the mark rule, whose matched counter must not move.
    recv_in_netns --port "$port" --timeout 3 --expect 0 >/tmp/s74-marked.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port "$port" --count "$n" --tos 0xb8 --pps 100 >/dev/null 2>&1
    if wait "$recv_pid"; then marked_delivered=ok; else marked_delivered=bad; fi
    dscp_matched_ctl=$(rule_stat "$id_dscp" 2)
    dscp_dropped_ctl=$(rule_stat "$id_dscp" 5)
    mark_after=$(rule_stat "$id_mark" 2)

    ctl del "$id_dscp" >/dev/null 2>&1
    ctl del "$id_mark" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    hint "S74 counters: dscp(matched=$dscp_matched->$dscp_matched_ctl dropped=$dscp_dropped->$dscp_dropped_ctl) mark(matched=$mark_matched->$mark_after marked=$marked) tos=$tos"

    reason=""
    [ "$delivered" = ok ] || reason="$reason unmarked-leaked:$(last_recv /tmp/s74-unmarked.log)"
    [ "$tos" = "0xb8" ] || reason="$reason tos_first=$tos-want=0xb8 (the later mark rule did not land)"
    [ "$dscp_matched" = 0 ] || reason="$reason dscp-matched=$dscp_matched-want=0 (the dscp rule saw a mark collected after it was evaluated)"
    [ "$dscp_dropped" = 0 ] || reason="$reason dscp-dropped=$dscp_dropped-want=0"
    [ "$mark_matched" = "$n" ] || reason="$reason mark-matched=$mark_matched-want=$n"
    [ "$marked" = "$n" ] || reason="$reason marked=$marked-want=$n"
    [ "$marked_delivered" = ok ] || reason="$reason parse-time-dscp-leaked:$(last_recv /tmp/s74-marked.log)"
    [ "$dscp_matched_ctl" = "$n" ] || reason="$reason dscp-matched-control=$dscp_matched_ctl-want=$n (the dscp component never matched parse-time DSCP 46)"
    [ "$dscp_dropped_ctl" = "$n" ] || reason="$reason dscp-dropped-control=$dscp_dropped_ctl-want=$n"
    [ "$mark_after" = "$mark_matched" ] || reason="$reason mark-matched-moved=$mark_matched->$mark_after (the drop must stop the walk before the mark rule)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s75() {
    name="S75 default-instance-unconditional"
    # F080-12: every SAFI-133 adapter path addresses the `default` instance by
    # name (the dump that opens each reconcile cycle, the cycle's commit, the
    # post-commit read-back), so the instance must exist even when the
    # operator's table maps no interface to it. The batch table maps fs-a to
    # `default`, so this scenario restarts the agent with a table that maps
    # only fs-e and then drives a real gobgpd through the adapter: with the
    # store missing, the adapter's dump is refused with `unknown_vrf` (a
    # "reading the agent's rule set failed" warning per poll in
    # sync.rs::default_view) and the injected route never reaches the agent.
    s75_table=/tmp/s75-vrf.json
    cat >"$s75_table" <<'EOF'
{
  "ifaces": [{"iface": "fs-e", "vrf": "blue"}],
  "rds": []
}
EOF
    s75_ifaces=$AGENT_IFACES
    s75_opts=$AGENT_OPTS
    AGENT_IFACES="--iface fs-e"
    AGENT_OPTS="--vrf-table $s75_table"
    started=no
    if restart_agent; then started=yes; fi

    # The agent's answer for the instance the adapter's dump names. With the
    # store missing this is exit 1 with "error: unknown_vrf".
    default_ok=no
    default_out=$(ctl --vrf default dump 2>&1)
    default_rc=$?
    if [ "$default_rc" -eq 0 ] && printf '%s\n' "$default_out" | grep -q '^vrf: default'; then
        default_ok=yes
    fi
    installed=no
    dump_failures=0
    gobgp_ok=no
    if [ "$started" = yes ] && [ "$default_ok" = yes ]; then
        write_gobgpd_conf
        "$GOBGPD" -f /tmp/gobgpd.conf --api-hosts 127.0.0.1:50051 --pprof-disable \
            --metrics-path= >/tmp/s75-gobgpd.log 2>&1 &
        gobgpd_pid=$!
        tries=0
        while [ "$tries" -lt 15 ]; do
            if "$INJECT" --gobgp 127.0.0.1:50051 --family v4 list >/tmp/s75-list.log 2>&1; then
                gobgp_ok=yes
                break
            fi
            kill -0 "$gobgpd_pid" 2>/dev/null || break
            tries=$((tries + 1))
            sleep 1
        done
        if [ "$gobgp_ok" = yes ]; then
            "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family v4 --poll-secs 1 >/tmp/s75-adapter.log 2>&1 &
            adapter_pid=$!
            "$INJECT" --gobgp 127.0.0.1:50051 --family v4 add \
                --nlri 060120c0a86409 --action '[{"kind":"discard"}]' >/tmp/s75-inject.log 2>&1
            tries=0
            while [ "$tries" -lt 8 ]; do
                if ctl --vrf default dump 2>/dev/null | grep -q '"192.168.100.9"'; then
                    installed=yes
                    break
                fi
                tries=$((tries + 1))
                sleep 1
            done
            dump_failures=$(grep -c "reading the agent's rule set failed" /tmp/s75-adapter.log 2>/dev/null || true)
            kill "$adapter_pid" 2>/dev/null
            wait "$adapter_pid" 2>/dev/null
            adapter_pid=""
        fi
        kill "$gobgpd_pid" 2>/dev/null
        wait "$gobgpd_pid" 2>/dev/null
        gobgpd_pid=""
    fi
    ctl --vrf default flush >/dev/null 2>&1
    ctl --vrf default commit >/dev/null 2>&1

    # The batch topology comes back whatever this scenario proved: the scenario
    # runs last, but one that hands its successor a different agent is how a
    # failure hides inside the next one.
    AGENT_IFACES=$s75_ifaces
    AGENT_OPTS=$s75_opts
    restored=no
    if restart_agent; then restored=yes; fi

    hint "S75 default dump: $(printf '%s\n' "$default_out" | head -n1) adapter-dump-failures=${dump_failures:-0} installed=$installed restored=$restored"
    reason=""
    [ "$started" = yes ] || reason="$reason agent-refused-the-no-default-table:[$(tail -1 "$AGENT_LOG" 2>/dev/null)]"
    [ "$default_ok" = yes ] || reason="$reason default-dump-refused:[$(printf '%s' "$default_out" | tail -1)]"
    # The adapter leg only ran when the two above held; a skipped leg is
    # already reported by the reason that skipped it.
    if [ "$started" = yes ] && [ "$default_ok" = yes ]; then
        [ "$gobgp_ok" = yes ] || reason="$reason gobgpd-never-answered:[$(tail -1 /tmp/s75-gobgpd.log 2>/dev/null)]"
        [ "$installed" = yes ] || reason="$reason adapter-never-installed-into-default:[$(tail -1 /tmp/s75-adapter.log 2>/dev/null)]"
        [ "${dump_failures:-0}" -eq 0 ] || reason="$reason adapter-dump-failures=$dump_failures (the SAFI-133 cycle could not read default)"
    fi
    [ "$restored" = yes ] || reason="$reason batch-agent-not-restored:[$(tail -1 "$AGENT_LOG" 2>/dev/null)]"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s76() {
    name="S76 multi-queue-rps-aggregate"
    # F080-24, the documented N-times aggregate: README's rate-limit note says
    # that on an N-CPU box the aggregate rate can reach N times the configured
    # value. TOKENS is a PerCpuArray indexed by CPU, and take_tokens takes the
    # row of the CPU that ran the hook (crates/flowspec-ebpf/src/engine.rs), so
    # every CPU holds its own bucket for the rule slot and one policed flow is
    # admitted up to N bursts' worth at once. S51 fills two buckets with two
    # senders pinned to two CPUs; this scenario widens that to every CPU the
    # guest reports.
    #
    # The steering config is asserted instead of assumed: the scenario reads the
    # guest's CPU count, writes an RPS mask covering exactly those CPUs to
    # fs-a's rx-0 queue, and fails unless the kernel hands that mask back before
    # any traffic is measured. On this veth pair the hooked path runs on the CPU
    # that transmits into the pair (S51's note), so the buckets below are filled
    # by one sender pinned per CPU: the mask is the operator-side steering the
    # finding records, no assertion here credits it with spreading this traffic,
    # and the counters below are what say each CPU reached the rule.
    port=7517
    n=300
    pps=200
    rate_pps=100

    cpus=$(nproc 2>/dev/null)
    case "$cpus" in
    '' | *[!0-9]*) cpus=$(grep -c '^processor' /proc/cpuinfo 2>/dev/null) ;;
    esac
    case "$cpus" in
    '' | *[!0-9]* | 0 | 1)
        fail "$name" "cpu-count=${cpus:-unknown}-want-at-least-2 (a one-CPU guest has one bucket, so there is no N-times aggregate to reproduce)"
        return
        ;;
    esac

    # cpumask bit i for CPU i, in the hex form the sysfs attribute takes.
    mask_num=0
    i=0
    while [ "$i" -lt "$cpus" ]; do
        mask_num=$((mask_num * 2 + 1))
        i=$((i + 1))
    done
    mask_hex=$(printf '%x' "$mask_num")
    rps=/sys/class/net/fs-a/queues/rx-0/rps_cpus
    rps_write=ok
    rps_err=""
    if ! printf '%s\n' "$mask_hex" >"$rps" 2>/tmp/s76-rps.err; then
        rps_write=refused
        rps_err=$(tail -1 /tmp/s76-rps.err 2>/dev/null)
    fi
    # The kernel prints a cpumask as comma-separated 32-bit groups, so the
    # read-back is compared as a value: separators and leading zeros dropped.
    rps_read=$(cat "$rps" 2>/dev/null)
    rps_norm=$(printf '%s' "$rps_read" | tr -d ' ,' | tr 'A-F' 'a-f' | sed 's/^0*//')
    [ -n "$rps_norm" ] || rps_norm=0
    hint "S76 cpus=$cpus rps-mask=$mask_hex write=$rps_write read-back=${rps_read:-missing}"
    if [ "$rps_write" != ok ] || [ "$rps_norm" != "$mask_hex" ]; then
        fail "$name" "rps-mask=${rps_norm}-want=${mask_hex} (the steering mask this scenario claims was never applied): write=${rps_write} ${rps_err}"
        return
    fi

    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    # Warm the path before the rule exists, so the phase-A burst is not spent on
    # ARP resolution (S51). The warm port is not the measured one.
    send_flow --port $((port - 1)) --count 5 --pps 50 >/dev/null 2>&1
    match='[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32},{"type":"ip-protocol","op":"eq","value":17}]'
    action='[{"kind":"rate-limit-packets","pps":'"$rate_pps"'.0}]'
    id=$(add_rule_vrf default /tmp/s76-default.err "$match" "$action") || {
        fail "$name" "the agent rejected the policer rule: $(cat /tmp/s76-default.err)"
        return
    }
    if [ -z "$id" ]; then
        fail "$name" "the agent returned no rule id: $(cat /tmp/s76-default.err)"
        return
    fi

    # Phase A: one sending CPU, so one bucket decides the whole offer. 300
    # packets at 200 pps against the 100 pps rule drain a fresh 100-packet burst
    # plus its refill, which S51 measured into [200,300] admitted packets.
    recv_in_netns --bind "$B_IP" --port "$port" --timeout 3 >/tmp/s76-a-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --cpu 0 --port "$port" --count "$n" --pps "$pps" >/tmp/s76-a-send.log 2>&1
    wait "$recv_pid"
    received_a=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s76-a-recv.log)
    clock_a=$(sed -n 's/^SENDCLOCK elapsed_ms=\([0-9][0-9]*\) achieved_pps=\([0-9][0-9]*\)$/\1 \2/p' /tmp/s76-a-send.log | tail -1)
    elapsed_a=${clock_a%% *}
    offer_a=${clock_a##* }
    matched_a=$(rule_stat "$id" 2)
    passed_a=$(rule_stat "$id" 3)
    dropped_a=$(rule_stat "$id" 5)

    # Let the drained bucket refill to its burst, so phase B measures fresh
    # buckets instead of a carried-over deficit.
    sleep 1

    # Phase B: the same policed flow once per CPU, so each CPU charges its own
    # bucket with its own 300-packet offer. The offered total is what no single
    # CPU could have admitted.
    recv_in_netns --bind "$B_IP" --port "$port" --timeout 3 >/tmp/s76-b-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    senders=""
    i=0
    while [ "$i" -lt "$cpus" ]; do
        send_flow --cpu "$i" --port "$port" --count "$n" --pps "$pps" >"/tmp/s76-b$i-send.log" 2>&1 &
        senders="$senders $!"
        i=$((i + 1))
    done
    for sender in $senders; do
        wait "$sender"
    done
    wait "$recv_pid"
    received_b=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s76-b-recv.log)
    matched_b=$(rule_stat "$id" 2)
    passed_b=$(rule_stat "$id" 3)
    dropped_b=$(rule_stat "$id" 5)

    # The slowest paced loop is the window the aggregate was delivered in, and
    # every sender must report the offer it was asked to make: S34 established
    # that a sender that fell behind reports its own rate, and a slow phase-A
    # sender would otherwise inflate the ratio under test.
    offer_slack=$((pps / 20))
    window_b=0
    clocks_b=0
    offers_b=ok
    i=0
    while [ "$i" -lt "$cpus" ]; do
        clock=$(sed -n 's/^SENDCLOCK elapsed_ms=\([0-9][0-9]*\) achieved_pps=\([0-9][0-9]*\)$/\1 \2/p' "/tmp/s76-b$i-send.log" | tail -1)
        elapsed=${clock%% *}
        offer=${clock##* }
        case "$elapsed" in '' | *[!0-9]*) elapsed="" ;; esac
        case "$offer" in '' | *[!0-9]*) offer="" ;; esac
        if [ -z "$elapsed" ] || [ -z "$offer" ]; then
            offers_b=not-reported
        else
            clocks_b=$((clocks_b + 1))
            if [ "$elapsed" -gt "$window_b" ]; then
                window_b=$elapsed
            fi
            if [ "$offer" -lt $((pps - offer_slack)) ] || [ "$offer" -gt $((pps + offer_slack)) ]; then
                offers_b=outside
            fi
        fi
        i=$((i + 1))
    done

    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    # S76 runs last in the batch, so nothing behind it inherits the mask; the
    # reset is hygiene for anything inserted after it.
    printf '0\n' >"$rps" 2>/dev/null

    case "$elapsed_a" in '' | *[!0-9]*) elapsed_a="" ;; esac
    case "$offer_a" in '' | *[!0-9]*) offer_a="" ;; esac
    case "$received_a" in '' | *[!0-9]*) received_a="" ;; esac
    case "$received_b" in '' | *[!0-9]*) received_b="" ;; esac
    # rule_stat prints nothing when the row is absent; a missing counter reads
    # as 0 so the arithmetic stays defined and the assertion names the gap.
    matched_a=${matched_a:-0}
    passed_a=${passed_a:-0}
    dropped_a=${dropped_a:-0}
    matched_b=${matched_b:-0}
    passed_b=${passed_b:-0}
    dropped_b=${dropped_b:-0}
    matched_d=$((matched_b - matched_a))
    passed_d=$((passed_b - passed_a))
    dropped_d=$((dropped_b - dropped_a))

    pps_a=""
    pps_b=""
    if [ -n "$elapsed_a" ] && [ "$elapsed_a" -gt 0 ] && [ -n "$received_a" ]; then
        pps_a=$((received_a * 1000 / elapsed_a))
    fi
    if [ "$window_b" -gt 0 ] && [ -n "$received_b" ]; then
        pps_b=$((received_b * 1000 / window_b))
    fi
    hint "S76 single-cpu received=${received_a:-missing} (${pps_a:-missing} pps) vs aggregate received=${received_b:-missing} (${pps_b:-missing} pps over ${window_b} ms, $cpus buckets); counters matched=$matched_a+$matched_d dropped=$dropped_a+$dropped_d"

    reason=""
    # Preconditions, in the counters: every offered packet reached the rule in
    # both phases, so the shortfall is the policer and not a missed match; each
    # CPU's own offer is in matched_d, so a silent CPU would show here; the
    # baseline rule dropped, so phase A measures a policed rate and not a
    # pass-through; and matched = passed + dropped holds for the baseline.
    [ "$matched_a" = "$n" ] || reason="$reason baseline-matched=$matched_a-want=$n:[$(last_recv /tmp/s76-a-recv.log)]"
    [ "$matched_d" = "$((n * cpus))" ] || reason="$reason aggregate-matched=$matched_d-want=$((n * cpus))(one-$n-packet-offer-per-cpu)"
    [ "$dropped_a" -gt 0 ] || reason="$reason baseline-dropped=$dropped_a-want-at-least-1(the-$pps-pps-offer-was-not-policed)"
    [ "$dropped_d" -gt 0 ] || reason="$reason aggregate-dropped=$dropped_d-want-at-least-1"
    [ "$matched_a" = "$((passed_a + dropped_a))" ] || reason="$reason baseline-counters-matched=$matched_a-vs-passed=$passed_a+dropped=$dropped_a"
    [ "$passed_d" -ge "${received_b:-0}" ] || reason="$reason aggregate-passed=$passed_d-below-delivered=${received_b:-missing}"
    # The offer each sending CPU made: a sender that fell behind is a different
    # offer and must not become a measurement in either phase.
    if [ -z "$offer_a" ] || [ "$offer_a" -lt $((pps - offer_slack)) ] || [ "$offer_a" -gt $((pps + offer_slack)) ]; then
        reason="$reason baseline-offer=${offer_a:-missing}-want-within-${offer_slack}-of-$pps-pps:[$(tail -1 /tmp/s76-a-send.log 2>/dev/null)]"
    fi
    [ "$clocks_b" = "$cpus" ] || reason="$reason aggregate-sendclocks=$clocks_b-want=$cpus"
    [ "$offers_b" = ok ] || reason="$reason aggregate-offer-$offers_b-expected-$pps+-${offer_slack}-pps"

    # The measurement, in S51's one-bucket band widened to N buckets: each CPU
    # admits 200..300 of its 300-packet offer, so the aggregate lands in
    # 200N..300N delivered packets.
    if [ -z "$received_a" ] || [ "$received_a" -lt 200 ] || [ "$received_a" -gt 300 ]; then
        reason="$reason baseline-received=${received_a:-missing}-want-in[200,300]-$(last_recv /tmp/s76-a-recv.log)"
    fi
    if [ -z "$received_b" ] || [ "$received_b" -lt $((200 * cpus)) ] || [ "$received_b" -gt $((300 * cpus)) ]; then
        reason="$reason aggregate-received=${received_b:-missing}-want-in[$((200 * cpus)),$((300 * cpus))]-$(last_recv /tmp/s76-b-recv.log)"
    fi
    # The documented factor is N, one bucket per CPU. The bar is 0.8N, the same
    # fraction S51 pins for N=2, because the ratio of two banded measurements
    # carries their spread; an aggregate that reproduced N times clears it.
    if [ -z "$pps_a" ] || [ -z "$pps_b" ]; then
        reason="$reason achieved-pps-missing-single=${pps_a:-missing}-aggregate=${pps_b:-missing}"
    elif [ "$pps_a" -gt 0 ]; then
        [ "$((pps_b * 100))" -ge "$((pps_a * 80 * cpus))" ] ||
            reason="$reason aggregate-pps=$pps_b-vs-single-pps=$pps_a-below-0.8xN(cpus=$cpus)"
    fi
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s77() {
    name="S77 v6-component-twins"
    # RFC 8956 §3 keeps the RFC 8955 component numbers over IPv6 but moves the
    # bytes they read, and S17/S20/S21 only drive the IPv4 half of the matrix
    # (F080-44). Each leg here is the IPv6 twin: the ICMP group must be gated on
    # next header 58 and read at the ICMPv6 header (type 128 = echo request,
    # 129 = reply), the packet-length component must compare 40 + Payload
    # Length, and the dscp component must read the traffic-class DS bits.
    #
    # The ICMP legs run on the ICMPv6 sender flowspec-qa forges: its checksum
    # covers the IPv6 pseudo-header (RFC 4443 §2.3), so the guest's kernel
    # accepts the request and answers with an echo reply only when that
    # checksum is right. The reply is both the precondition (the forged packet
    # is real traffic, not a frame the guest dropped before any rule decided)
    # and the delivery signal of the drop legs, which count replies of type 129
    # only: the stack hands an ICMPv6 raw socket every type it receives,
    # neighbour discovery included.
    port_len=7581
    port_dscp=7582
    n=20
    offered=50

    # Resolve the sender's address in the guest before any count is taken: the
    # reply's path back to $A_IP6 spends the first echo on NS/NA, and a short
    # baseline would otherwise read as the data plane's fault.
    icmp6_recv_local --type 129 --timeout 3 >/tmp/s77-warm-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    icmp6_send --type 128 --count 5 --pps 50 >/dev/null 2>&1
    wait "$recv_pid"
    neigh=$("$IP" netns exec "$NETNS" "$IP" -6 neigh show "$A_IP6" 2>/dev/null)
    case "$neigh" in
    *lladdr*) warmed=ok ;;
    *) warmed=bad ;;
    esac

    # Precondition: the guest answers the forged request with an echo reply.
    icmp6_recv_local --type 129 --timeout 4 --expect "$n" >/tmp/s77-base.log 2>&1 &
    recv_pid=$!
    sleep 1
    icmp6_send --type 128 --count "$n" --pps 100 >/tmp/s77-base-send.log 2>&1
    if wait "$recv_pid"; then base=ok; else base=bad; fi

    # icmp-type (RFC 8956 §3, type 7 over ICMPv6): the echo requests drop and
    # the guest never sees them, so no reply is generated.
    id=$(add_rule6 '[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128},{"type":"icmp-type","op":"eq","value":128}]' '[{"kind":"discard"}]') || id=""
    if [ -z "$id" ]; then
        fail "$name" "the agent rejected the v6 icmp-type rule"
        return
    fi
    icmp6_recv_local --type 129 --timeout 4 --expect 0 >/tmp/s77-type.log 2>&1 &
    recv_pid=$!
    sleep 1
    icmp6_send --type 128 --count "$n" --pps 100 >/tmp/s77-type-send.log 2>&1
    if wait "$recv_pid"; then type_leak=ok; else type_leak=bad; fi
    type_matched=$(rule_stat "$id" 2)
    type_dropped=$(rule_stat "$id" 5)
    ctl del "$id" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    # icmp-code (type 8 over ICMPv6): a rule naming code 7 must not hit code 0,
    # and the echo replies must keep arriving under it - the same direction S17
    # pins for ICMPv4.
    id2=$(add_rule6 '[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128},{"type":"icmp-code","op":"eq","value":7}]' '[{"kind":"discard"}]') || id2=""
    if [ -z "$id2" ]; then
        fail "$name" "the agent rejected the v6 icmp-code rule"
        return
    fi
    icmp6_recv_local --type 129 --timeout 4 --expect "$n" >/tmp/s77-code.log 2>&1 &
    recv_pid=$!
    sleep 1
    icmp6_send --type 128 --code 0 --count "$n" --pps 100 >/dev/null 2>&1
    if wait "$recv_pid"; then code_pass=ok; else code_pass=bad; fi
    code_matched=$(rule_stat "$id2" 2)
    ctl del "$id2" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    # packet-length (type 10): 40 + Payload Length, so a 1400-octet payload is
    # a 1448-octet datagram and a 64-octet one is 112.
    id3=$(add_rule6 '[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128},{"type":"packet-length","op":"gte","value":1000}]' '[{"kind":"discard"}]') || id3=""
    if [ -z "$id3" ]; then
        fail "$name" "the agent rejected the v6 packet-length rule"
        return
    fi
    recv_in_netns --bind "$B_IP6" --port "$port_len" --timeout 3 --expect 0 >/tmp/s77-len-big.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" send --dst "$B_IP6" --bind "$A_IP6" --port "$port_len" --count "$offered" --size 1400 --pps 100 >/dev/null 2>&1
    if wait "$recv_pid"; then len_big=ok; else len_big=bad; fi
    len_dropped=$(rule_stat "$id3" 5)
    recv_in_netns --bind "$B_IP6" --port "$port_len" --timeout 3 --expect "$offered" >/tmp/s77-len-small.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" send --dst "$B_IP6" --bind "$A_IP6" --port "$port_len" --count "$offered" --size 64 --pps 100 >/dev/null 2>&1
    if wait "$recv_pid"; then len_small=ok; else len_small=bad; fi
    ctl del "$id3" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    # dscp (type 11): the traffic-class DS field, the IPv6 twin of S21.
    id4=$(add_rule6 '[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128},{"type":"dscp","op":"eq","value":46}]' '[{"kind":"discard"}]') || id4=""
    if [ -z "$id4" ]; then
        fail "$name" "the agent rejected the v6 dscp rule"
        return
    fi
    recv_in_netns --bind "$B_IP6" --port "$port_dscp" --timeout 3 --expect 0 >/tmp/s77-ef.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" send --dst "$B_IP6" --bind "$A_IP6" --port "$port_dscp" --count "$offered" --tos 0xb8 --pps 100 >/dev/null 2>&1
    if wait "$recv_pid"; then ef=ok; else ef=bad; fi
    dscp_dropped=$(rule_stat "$id4" 5)
    recv_in_netns --bind "$B_IP6" --port "$port_dscp" --timeout 3 --expect "$offered" >/tmp/s77-def.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" send --dst "$B_IP6" --bind "$A_IP6" --port "$port_dscp" --count "$offered" --pps 100 >/dev/null 2>&1
    if wait "$recv_pid"; then def=ok; else def=bad; fi
    ctl del "$id4" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    hint "S77 warmed=$warmed baseline=$base icmp-type matched=${type_matched:-0} dropped=${type_dropped:-0} icmp-code matched=${code_matched:-0} length-dropped=${len_dropped:-0} dscp-dropped=${dscp_dropped:-0}"

    reason=""
    [ "$warmed" = ok ] || reason="$reason sender-unresolved-in-the-guest:[$neigh]"
    [ "$base" = ok ] || reason="$reason icmpv6-echo-replies-lost:$(last_icmprecv /tmp/s77-base.log) $(tail -1 /tmp/s77-base-send.log 2>/dev/null)"
    [ "$type_leak" = ok ] || reason="$reason echo-request-leaked:$(last_icmprecv /tmp/s77-type.log)"
    [ "$type_matched" = "$n" ] || reason="$reason icmp-type-matched=${type_matched:-0}-want=$n (the ICMP group is not gated on ICMPv6 here)"
    [ "$type_dropped" = "$n" ] || reason="$reason icmp-type-dropped=${type_dropped:-0}-want=$n"
    [ "$code_pass" = ok ] || reason="$reason code7-rule-hit-code0:$(last_icmprecv /tmp/s77-code.log)"
    [ "${code_matched:-0}" = 0 ] || reason="$reason icmp-code-matched=$code_matched-want=0"
    [ "$len_big" = ok ] || reason="$reason big-v6-datagram-leaked:$(last_recv /tmp/s77-len-big.log)"
    [ "$len_dropped" = "$offered" ] || reason="$reason packet-length-dropped=${len_dropped:-0}-want=$offered (the component must compare 40 + Payload Length)"
    [ "$len_small" = ok ] || reason="$reason small-v6-datagram-hit:$(last_recv /tmp/s77-len-small.log)"
    [ "$ef" = ok ] || reason="$reason ef-v6-leaked:$(last_recv /tmp/s77-ef.log)"
    [ "$dscp_dropped" = "$offered" ] || reason="$reason dscp-dropped=${dscp_dropped:-0}-want=$offered (the component must read the IPv6 traffic class)"
    [ "$def" = ok ] || reason="$reason default-tc-v6-hit:$(last_recv /tmp/s77-def.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s78() {
    name="S78 v6-tcp-flags"
    # RFC 8956 §3 keeps the type-9 TCP-flags component for IPv6 segments: the
    # flags byte sits at the same offset behind next header 6. S18 pins the
    # component for IPv4 only, because the QA tool had no TCPv6 sender; this
    # twin forges the segment (checksum over the IPv6 pseudo-header, RFC 8200
    # §8.1) and asserts the component three ways.
    port=7580
    n=20
    half=10

    # Leg 1 - the forged segment is valid traffic, not just internally
    # consistent. A SYN to a closed port makes the guest answer RST|ACK, and
    # that reply exists only when the guest's kernel accepted the segment: it
    # validates the TCP checksum before the stack sees the SYN. The sample-only
    # pair (outbound SYN, inbound RST) therefore proves the wire format - next
    # header 6, the destination port, the flags offset and the checksum - before
    # any drop leg reads a counter. Deltas, because the first SYN spends its
    # reply on neighbour discovery.
    syn_match='[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128},{"type":"ip-protocol","op":"eq","value":6},{"type":"dst-port","op":"eq","value":'"$port"'},{"type":"tcp-flags","op":"match","mask":2}]'
    rst_match='[{"type":"dst-prefix","addr":"'"$A_IP6"'","prefix_len":128},{"type":"ip-protocol","op":"eq","value":6},{"type":"src-port","op":"eq","value":'"$port"'},{"type":"tcp-flags","op":"match","mask":4}]'
    id_syn=$(add_rule6 "$syn_match" '[{"kind":"traffic-action","sample":true}]') || id_syn=""
    id_rst=$(add_rule6 "$rst_match" '[{"kind":"traffic-action","sample":true}]') || id_rst=""
    if [ -z "$id_syn" ] || [ -z "$id_rst" ]; then
        ctl flush >/dev/null 2>&1
        ctl commit >/dev/null 2>&1
        fail "$name" "the agent rejected the TCPv6 precondition rules (syn=${id_syn:-none} rst=${id_rst:-none})"
        return
    fi
    tcp6_send --port "$port" --flags 0x02 --count 5 --pps 100 >/dev/null 2>&1
    sleep 1
    syn0=$(rule_stat "$id_syn" 4)
    rst0=$(rule_stat "$id_rst" 4)
    tcp6_send --port "$port" --flags 0x02 --count "$n" --pps 100 >/tmp/s78-syn-send.log 2>&1
    sleep 1
    syn1=$(rule_stat "$id_syn" 4)
    rst1=$(rule_stat "$id_rst" 4)
    syn_delta=$(( ${syn1:-0} - ${syn0:-0} ))
    rst_delta=$(( ${rst1:-0} - ${rst0:-0} ))
    ctl del "$id_syn" >/dev/null 2>&1
    ctl del "$id_rst" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    # Leg 2 - the matching mask drops, and the SAME rule samples first, so a
    # flags component that stopped matching cannot hide behind a zero Dropped.
    id_a=$(add_rule6 '[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128},{"type":"tcp-flags","op":"match","mask":2}]' '[{"kind":"traffic-action","sample":true},{"kind":"discard"}]') || id_a=""
    if [ -z "$id_a" ]; then
        fail "$name" "the agent rejected the v6 tcp-flags SYN rule"
        return
    fi
    tcp6_send --port "$port" --flags 0x02 --count "$n" --pps 100 >/tmp/s78-syn.log 2>&1
    a_matched=$(rule_stat "$id_a" 2)
    a_sampled=$(rule_stat "$id_a" 4)
    a_dropped=$(rule_stat "$id_a" 5)
    ctl del "$id_a" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    # Leg 3 - RFC 8955 §4.2.1.2 over IPv6: an all-of mask of SYN|ACK (18) must
    # match neither the SYN packets nor the ACK packets; the guest's RST|ACK
    # replies (which S18 reads for IPv4) are ingress here and the dst-prefix
    # pins the outbound half.
    id_b=$(add_rule6 '[{"type":"dst-prefix","addr":"'"$B_IP6"'","prefix_len":128},{"type":"tcp-flags","op":"match","mask":18}]' '[{"kind":"discard"}]') || id_b=""
    if [ -z "$id_b" ]; then
        fail "$name" "the agent rejected the v6 SYN|ACK mask rule"
        return
    fi
    tcp6_send --port "$port" --flags 0x02 --count "$half" --pps 100 >/dev/null 2>&1
    tcp6_send --port "$port" --flags 0x10 --count "$half" --pps 100 >/dev/null 2>&1
    b_matched=$(rule_stat "$id_b" 2)
    b_dropped=$(rule_stat "$id_b" 5)
    ctl del "$id_b" >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    hint "S78 syn-sample-delta=$syn_delta rst-sample-delta=$rst_delta mask2 matched=${a_matched:-0} sampled=${a_sampled:-0} dropped=${a_dropped:-0} mask18 matched=${b_matched:-0} dropped=${b_dropped:-0}"

    reason=""
    [ "$syn_delta" = "$n" ] || reason="$reason syn-samples=$syn_delta-want=$n (the forged segment is not attributed as TCPv6 on port $port: $(tail -1 /tmp/s78-syn-send.log 2>/dev/null))"
    if [ "$rst_delta" -lt 1 ] || [ "$rst_delta" -gt "$n" ]; then
        reason="$reason guest-rst-samples=$rst_delta-want-in[1,$n] (the guest never accepted the forged TCPv6 segment: its checksum must cover the IPv6 pseudo-header)"
    fi
    [ "${a_matched:-0}" = "$n" ] || reason="$reason mask2-matched=${a_matched:-0}-want=$n"
    [ "${a_sampled:-0}" = "$n" ] || reason="$reason mask2-sampled=${a_sampled:-0}-want=$n (the SYN never reached the walk)"
    [ "${a_dropped:-0}" = "$n" ] || reason="$reason mask2-dropped=${a_dropped:-0}-want=$n"
    [ "${b_matched:-0}" = 0 ] || reason="$reason mask18-matched=$b_matched-want=0"
    [ "${b_dropped:-0}" = 0 ] || reason="$reason mask18-dropped=$b_dropped-want=0"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# S79 re-runs S58's ingress redirect with the agent in NATIVE mode, which is the
# mode the batch ships in (qa-run.sh starts the agent with --xdp-mode native).
# S58 pins the GENERIC path because a native redirect needs a receive ring that
# veth initialises only on a device carrying an XDP program of its own: the ring
# (rq->napi, rq->xdp_ring) is set up by veth_enable_xdp, which runs from the
# driver's ndo_bpf, and a generic/SKB attach installs generic_xdp_install
# instead and never reaches the driver. Without a program on the target's peer,
# veth_xdp_xmit answers -ENXIO and xdp_do_redirect drops the frame without a
# trace, so the redirect is invisible.
#
# The peer therefore carries a pass-through program: a second agent process on
# the peer interface, with its own socket and pin root, whose empty table
# returns XDP_PASS for every frame. It must not be this batch's agent attached
# to the peer, because that one would evaluate the very src-prefix rule that
# redirected the frame and redirect it again. The peer must own fs-a's address
# for the reason S58 gives: the native XDP_PASS rebuild honours the frame's L2
# destination through eth_type_trans on the receiving device, and ip_rcv drops
# PACKET_OTHERHOST whatever the interface's promiscuity says.
S79_SRC=fs-n
S79_DST=fs-o
S79_PEER_SOCK=/tmp/s79-peer.sock
S79_PEER_PIN=/sys/fs/bpf/flowspec-s79
S79_PEER_LOG=/tmp/s79-peer.log
S79_PEER_HOOKS=/tmp/s79-peer-hooks.json
S79_PEER_PID=""

s79_cleanup() {
    if [ -n "$S79_PEER_PID" ]; then
        kill "$S79_PEER_PID" 2>/dev/null
        wait "$S79_PEER_PID" 2>/dev/null
        S79_PEER_PID=""
    fi
    "$IP" link del "$S79_SRC" 2>/dev/null
    rm -f "$S79_PEER_SOCK" "$S79_PEER_HOOKS"
    rm -rf "$S79_PEER_PIN"
}

scenario_s79() {
    name="S79 native-ingress-redirect"
    # F080-41 (T080-32): the shipped XDP mode is native, and the only ingress
    # redirect the battery ran (S58) restarts the agent into generic mode to get
    # delivery at all, so the native data path of the redirect action was
    # asserted nowhere. Here the agent stays native, the peer of the redirect
    # target carries a pass-through program, and the packet must leave fs-a,
    # cross the target's XDP ring and be delivered with the peer's ifindex while
    # the control leg still arrives on fs-a.
    port=7422
    want_ifaces=$(agent_iface_count)
    driver_attaches=0
    skb_attaches=0
    a_attached=no
    peer_ready=no
    peer_attached=no
    peer_mode=0
    delivered=missing
    arrived_on=""
    natural=missing
    natural_on=""
    reason=""

    s79_cleanup
    if ! "$IP" link add "$S79_SRC" type veth peer name "$S79_DST"; then
        fail "$name" "cannot create the $S79_SRC/$S79_DST pair"
        return
    fi
    a_mac=$(cat /sys/class/net/fs-a/address 2>/dev/null)
    if [ -z "$a_mac" ]; then
        s79_cleanup
        fail "$name" "cannot read fs-a's address"
        return
    fi
    if ! "$IP" link set "$S79_DST" address "$a_mac"; then
        s79_cleanup
        fail "$name" "cannot give $S79_DST the destination MAC the XDP action carries ($a_mac)"
        return
    fi
    if ! "$IP" link set "$S79_SRC" up || ! "$IP" link set "$S79_DST" up; then
        s79_cleanup
        fail "$name" "cannot bring the $S79_SRC/$S79_DST pair up"
        return
    fi
    n_ifindex=$(cat /sys/class/net/$S79_SRC/ifindex 2>/dev/null)
    o_ifindex=$(cat /sys/class/net/$S79_DST/ifindex 2>/dev/null)
    a_ifindex=$(cat /sys/class/net/fs-a/ifindex 2>/dev/null)
    if [ -z "$n_ifindex" ] || [ -z "$o_ifindex" ] || [ -z "$a_ifindex" ]; then
        s79_cleanup
        fail "$name" "ifindex unavailable ($S79_SRC=[$n_ifindex] $S79_DST=[$o_ifindex] fs-a=[$a_ifindex])"
        return
    fi

    # Precondition: the mode is read from the log the agent itself writes. Its
    # attach line names the mode it used per interface, so a native run shows
    # one mode=Driver line per attached interface and no mode=Skb line at all.
    if ! restart_agent --xdp-mode native; then
        s79_cleanup
        fail "$name" "the agent did not restart in native XDP mode: $(tail -2 "$AGENT_LOG")"
        return
    fi
    driver_attaches=$(strip_ansi "$AGENT_LOG" | grep -c 'xdp program attached .*mode=Driver')
    skb_attaches=$(strip_ansi "$AGENT_LOG" | grep -c 'xdp program attached .*mode=Skb')
    "$IP" -d link show dev fs-a 2>/dev/null | grep -q 'prog/xdp' && a_attached=yes

    # The peer's pass-through program: an agent process of its own whose empty
    # rule table passes every frame, loaded the way every program in the battery
    # is loaded (by an agent process), not by bpftool.
    # RUST_LOG=debug: the attach line is info-level and the scenario's peer
    # precondition reads it from this log.
    RUST_LOG=debug "$AGENT" --iface "$S79_DST" --xdp-mode native --socket "$S79_PEER_SOCK" \
        --pin-dir "$S79_PEER_PIN" --hook-state "$S79_PEER_HOOKS" \
        >"$S79_PEER_LOG" 2>&1 &
    S79_PEER_PID=$!
    tries=0
    while [ ! -S "$S79_PEER_SOCK" ]; do
        if [ "$tries" -ge 90 ] || ! kill -0 "$S79_PEER_PID" 2>/dev/null; then
            break
        fi
        tries=$((tries + 1))
        sleep 1
    done
    [ -S "$S79_PEER_SOCK" ] && peer_ready=yes
    peer_mode=$(strip_ansi "$S79_PEER_LOG" | grep -c "xdp program attached .*iface=$S79_DST mode=Driver")
    "$IP" -d link show dev "$S79_DST" 2>/dev/null | grep -q 'prog/xdp' && peer_attached=yes
    if [ "$peer_ready" != yes ] || [ "$peer_mode" -lt 1 ]; then
        # Preserve the evidence before the cleanup destroys it: the whole peer
        # log (a fresh agent's startup log is a handful of lines), the link's
        # XDP state and the pin root as the agent left them.
        peer_diag=$(cat "$S79_PEER_LOG" 2>/dev/null)
        peer_link=$("$IP" -d link show dev "$S79_DST" 2>/dev/null | tail -3 | tr '\n' '|')
        # The pin directory holds BPF pin names; the listing only fills the
        # fail message below.
        # shellcheck disable=SC2012
        peer_pins=$(ls "$S79_PEER_PIN" 2>/dev/null | tr '\n' ' ')
        s79_cleanup
        fail "$name" "the peer's pass-through program never attached in native mode (socket=$peer_ready attaches=$peer_mode) peer-log:
$peer_diag
link: $peer_link pins: $peer_pins"
        return
    fi

    id=$(add_rule '[{"type":"src-prefix","addr":"'"$B_IP"'","prefix_len":32}]' \
        "[{\"kind\":\"redirect\",\"redirect_id\":7,\"ifindex\":$n_ifindex}]") || id=""
    # Kernel-side ground truth for the native-redirect question, enabled before
    # any frame is sent: the XDP tracepoints record every bpf_redirect and its
    # result, and the softnet processed total moves only for frames that a
    # NAPI poll actually delivered upward - a ring drained into a drop does
    # not move it.
    trace=/sys/kernel/tracing
    mount -t tracefs none "$trace" 2>/dev/null || true
    trace_on=no
    if [ -f "$trace/events/xdp/xdp_redirect/enable" ]; then
        echo 1 > "$trace/events/xdp/xdp_redirect/enable" 2>/dev/null &&
            echo 1 > "$trace/events/xdp/xdp_redirect_err/enable" 2>/dev/null &&
            echo 1 > "$trace/events/net/netif_receive_skb/enable" 2>/dev/null &&
            echo 1 > "$trace/events/skb/kfree_skb/enable" 2>/dev/null && trace_on=yes
    fi
    softnet_pre=$(awk '{s+=strtonum("0x" $1)} END {print s+0}' /proc/net/softnet_stat 2>/dev/null)
    if [ -z "$id" ]; then
        reason="$reason redirect-rule-rejected"
    else
        recv_local --bind "$A_IP" --port "$port" --timeout 3 --expect 20 >/tmp/s79-redirected.log 2>&1 &
        recv_pid=$!
        sleep 1
        # The frames ride send_flow_inbound_raw: this kernel's ring-frame
        # rebuild drops checksummed UDP at udp_rcv (the tracepoint names
        # UDP_CSUM) while the generic path delivers the same bytes, so the
        # checksummed proof would test the rebuild, not the redirect.
        send_flow_inbound_raw --port "$port" --count 20 --pps 100 >/tmp/s79-send.log 2>&1
        if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi
        arrived_on=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=[^ ]* tos_set=[^ ]* in_ifindex=\([0-9]*\).*/\1/p' /tmp/s79-redirected.log)
        ctl del "$id" >/dev/null 2>&1
        ctl commit >/dev/null 2>&1

        recv_local --bind "$A_IP" --port "$port" --timeout 3 --expect 20 >/tmp/s79-natural.log 2>&1 &
        recv_pid=$!
        sleep 1
        send_flow_inbound --port "$port" --count 20 --pps 100 >/dev/null 2>&1
        if wait "$recv_pid"; then natural=ok; else natural=bad; fi
        natural_on=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=[^ ]* tos_set=[^ ]* in_ifindex=\([0-9]*\).*/\1/p' /tmp/s79-natural.log)
    fi

    hint "S79 mode=Driver:$driver_attaches/$want_ifaces peer=$peer_attached delivered=$delivered arrived_on=$arrived_on natural=$natural natural_on=$natural_on counters: $(grep -E "^ *($S79_SRC|$S79_DST):" /proc/net/dev 2>/dev/null | tr -s ' ' | tr '\n' ' ')"
    # Kernel-side evidence, captured BEFORE the cleanup destroys the pair: the
    # attach modes of both ends, the peer program's run_cnt (did the ring's
    # frames ever reach the pass-through program), the REDIR map entries, the
    # xdp tracepoint records, and the softnet processed delta (a ring drained
    # into a drop does not move it).
    diag_modes_n="$("$IP" -d link show dev "$S79_SRC" 2>/dev/null | grep -oE 'prog/xdp[a-z]* id [0-9]+' | tr '\n' ',')"
    diag_modes_o="$("$IP" -d link show dev "$S79_DST" 2>/dev/null | grep -oE 'prog/xdp[a-z]* id [0-9]+' | tr '\n' ',')"
    o_id=$("$IP" -d link show dev "$S79_DST" 2>/dev/null | grep -oE 'prog/xdp[a-z]* id [0-9]+' | grep -oE '[0-9]+$' | head -1)
    diag_runcnt="o=$o_id $(bpftool prog show id "$o_id" 2>/dev/null | grep -oE 'run_cnt [0-9]+' | tr '\n' ' ')"
    diag_peerstats="$(for m in $(find /sys/fs/bpf/flowspec-s79 -name STATS 2>/dev/null | head -1); do bpftool map dump pinned "$m" 2>/dev/null | head -4; done | tr '\n' ';')"
    diag_softnet="pre=$softnet_pre post=$(awk '{s+=strtonum("0x" $1)} END {print s+0}' /proc/net/softnet_stat 2>/dev/null)"
    diag_trace="on=$trace_on xdp=$(grep -c 'xdp_redirect:' "$trace/trace" 2>/dev/null) rx_fs_a=$(grep -c 'netif_receive_skb.*dev=fs-a' "$trace/trace" 2>/dev/null) rx_fs_o=$(grep -c 'netif_receive_skb.*dev=fs-o' "$trace/trace" 2>/dev/null) drops:$(grep 'kfree_skb' "$trace/trace" 2>/dev/null | grep -oE 'location=.*|reason=.*' | tail -6 | tr '\n' '|')"
    diag_mac="o=$(cat /sys/class/net/$S79_DST/address 2>/dev/null) a=$(cat /sys/class/net/fs-a/address 2>/dev/null)"
    diag_agent="$(strip_ansi "$AGENT_LOG" 2>/dev/null | tail -6 | tr '\n' '|')"
    diag_peer="$(strip_ansi "$S79_PEER_LOG" 2>/dev/null | tail -3 | tr '\n' '|')"
    diag_redir="$(for m in $(find /sys/fs/bpf/flowspec -name REDIR 2>/dev/null | head -2); do echo "[$m]"; bpftool map dump pinned "$m" 2>&1 | head -3; done | tr '\n' ';')"
    s79_cleanup

    [ "$driver_attaches" -eq "$want_ifaces" ] || reason="$reason native-attaches=$driver_attaches-want=$want_ifaces (the log names the mode of every attach; want one per attach interface)"
    [ "$skb_attaches" -eq 0 ] || reason="$reason generic-attaches=$skb_attaches-want=0"
    [ "$a_attached" = yes ] || reason="$reason fs-a-carries-no-prog/xdp"
    [ "$peer_attached" = yes ] || reason="$reason $S79_DST-carries-no-pass-through-program"
    [ "$delivered" = ok ] || reason="$reason redirected-lost:$(last_recv /tmp/s79-redirected.log)"
    [ "$arrived_on" = "$o_ifindex" ] || reason="$reason arrived-on=$arrived_on want=$o_ifindex ($S79_DST, the peer of the redirect target): the native redirect never reached the peer's XDP ring"
    [ "$natural" = ok ] || reason="$reason control-path-lost:$(last_recv /tmp/s79-natural.log)"
    [ "$natural_on" = "$a_ifindex" ] || reason="$reason control-arrived-on=$natural_on want=$a_ifindex (fs-a)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason :: modes-n:$diag_modes_n modes-o:$diag_modes_o runcnt:$diag_runcnt redir:$diag_redir pstats:$diag_peerstats softnet:$diag_softnet trace:$diag_trace mac:$diag_mac agent:$diag_agent peer:$diag_peer"
    fi
}

scenario_s80() {
    name="S80 generic-mode-subset"
    # F080-42 (T080-33): S58 is the only scenario that ever runs the agent in
    # generic (SKB) mode, and it drives the inbound redirect alone. The other
    # verdicts therefore have no generic-mode evidence at all: the outbound
    # discard and the mark travel the TC egress hook, the inbound verdict
    # travels the XDP ingress hook through a different kernel path than native
    # (skb mode runs inside __netif_receive_skb_core instead of the driver),
    # and an operator who sets --xdp-mode generic gets exactly those two paths.
    # This scenario restarts the agent into generic mode and re-runs the three
    # shapes as one subset - S3's discard, S5b's mark and an S57 twin (an
    # inbound src-prefix discard) - then restores the shipped native mode so no
    # later scenario inherits generic.
    port_discard=7430
    port_mark=7431
    port_ingress=7432
    offered=50
    n=20
    want_ifaces=$(agent_iface_count)
    skb_attaches=-1
    driver_attaches=-1
    a_attached=no
    discard_id=""
    mark_id=""
    ingress_id=""
    discard_leaked=missing
    discard_dropped=""
    discard_passed=missing
    tos=""
    ingress_leaked=missing
    ingress_dropped=""
    ingress_passed=missing
    mode_restored=no
    reason=""

    if ! restart_agent --xdp-mode generic; then
        fail "$name" "the agent did not restart in generic XDP mode: $(tail -2 "$AGENT_LOG")"
        return
    fi
    # Preconditions: the mode the agent itself reports for every attach, and
    # the kernel-side attach. Both feed the verdict, so a leg that passes over
    # an agent which never switched mode fails the scenario anyway. The attach
    # lines are this run's own (start_agent truncates the log, and every start
    # prints one per interface under RUST_LOG=debug), so the counts prove the
    # mode the kernel was actually asked for. The kernel's prog/xdp proves the
    # attach reached the interface independently of the mode string.
    skb_attaches=$(strip_ansi "$AGENT_LOG" | grep -c 'xdp program attached .*mode=Skb')
    driver_attaches=$(strip_ansi "$AGENT_LOG" | grep -c 'xdp program attached .*mode=Driver')
    [ "$skb_attaches" -ge 1 ] 2>/dev/null ||
        reason="$reason generic-mode-attach-missing (mode=Skb:$skb_attaches want>=1)"
    [ "$driver_attaches" -eq 0 ] 2>/dev/null ||
        reason="$reason generic-mode-run-attached-natively (mode=Driver:$driver_attaches want=0)"
    "$IP" -d link show dev fs-a 2>/dev/null | grep -q 'prog/xdp' && a_attached=yes

    # Leg 1 - S3's discard shape, the TC egress direction.
    discard_id=$(add_rule '[{"type":"dst-prefix","addr":"'"$B_IP"'","prefix_len":32}]' '[{"kind":"discard"}]') || discard_id=""
    if [ -n "$discard_id" ]; then
        recv_in_netns --port "$port_discard" --timeout 3 --expect 0 >/tmp/s80-drop.log 2>&1 &
        recv_pid=$!
        sleep 1
        send_flow --port "$port_discard" --count "$offered" >/tmp/s80-send-drop.log 2>&1
        if wait "$recv_pid"; then discard_leaked=ok; else discard_leaked=bad; fi
        discard_dropped=$(rule_stat "$discard_id" 5)
        ctl del "$discard_id" >/dev/null 2>&1
        ctl commit >/dev/null 2>&1

        recv_in_netns --port "$port_discard" --timeout 3 --expect "$offered" >/tmp/s80-pass.log 2>&1 &
        recv_pid=$!
        sleep 1
        send_flow --port "$port_discard" --count "$offered" >/tmp/s80-send-pass.log 2>&1
        if wait "$recv_pid"; then discard_passed=ok; else discard_passed=bad; fi
    fi

    # Leg 2 - S5b's mark shape: the DSCP the mark action writes must reach the
    # receiver as 0xb8, so a generic-mode agent that skipped its egress hook or
    # applied the rule twice cannot pass this unnoticed.
    mark_id=$(add_rule '[{"type":"src-prefix","addr":"'"$A_IP"'","prefix_len":32}]' '[{"kind":"mark","dscp":46}]') || mark_id=""
    if [ -n "$mark_id" ]; then
        recv_in_netns --port "$port_mark" --timeout 3 >/tmp/s80-mark.log 2>&1 &
        recv_pid=$!
        sleep 1
        send_flow --port "$port_mark" --count 10 >/tmp/s80-send-mark.log 2>&1
        wait "$recv_pid"
        tos=$(sed -n 's/^RECV count=[0-9][0-9]* tos_first=\(0x[0-9a-f][0-9a-f]\) .*/\1/p' /tmp/s80-mark.log)
        ctl del "$mark_id" >/dev/null 2>&1
        ctl commit >/dev/null 2>&1
    fi

    # Leg 3 - the S57 twin: the inbound src-prefix discard is the XDP ingress
    # verdict, and this is the leg that exercises the generic code path itself.
    ingress_id=$(add_rule '[{"type":"src-prefix","addr":"'"$B_IP"'","prefix_len":32}]' '[{"kind":"discard"}]') || ingress_id=""
    if [ -n "$ingress_id" ]; then
        recv_local --bind "$A_IP" --port "$port_ingress" --timeout 3 --expect 0 >/tmp/s80-ingress-drop.log 2>&1 &
        recv_pid=$!
        sleep 1
        send_flow_inbound --port "$port_ingress" --count "$n" --pps 100 >/tmp/s80-send-ingress.log 2>&1
        if wait "$recv_pid"; then ingress_leaked=ok; else ingress_leaked=bad; fi
        ingress_dropped=$(rule_stat "$ingress_id" 5)
        ctl del "$ingress_id" >/dev/null 2>&1
        ctl commit >/dev/null 2>&1

        recv_local --bind "$A_IP" --port "$port_ingress" --timeout 3 --expect "$n" >/tmp/s80-ingress-pass.log 2>&1 &
        recv_pid=$!
        sleep 1
        send_flow_inbound --port "$port_ingress" --count "$n" --pps 100 >/tmp/s80-send-ingress-pass.log 2>&1
        if wait "$recv_pid"; then ingress_passed=ok; else ingress_passed=bad; fi
    fi

    # Restore the mode the batch ships in, and prove it from the fresh log:
    # the restart truncates it, so a mode=Driver line per attach here is the
    # restored run's own evidence.
    if restart_agent --xdp-mode native; then
        "$IP" -d link show dev fs-a 2>/dev/null | grep -q 'prog/xdp' && mode_restored=yes
        driver_attaches=$(strip_ansi "$AGENT_LOG" | grep -c 'xdp program attached .*mode=Driver')
    fi

    hint "S80 mode=Skb:$skb_attaches/$want_ifaces attached=$a_attached discard(dropped=${discard_dropped:-0} passed=$discard_passed) mark(tos=${tos:-none}) ingress(dropped=${ingress_dropped:-0} passed=$ingress_passed) restored=$mode_restored(Driver:$driver_attaches/$want_ifaces)"

    [ "$a_attached" = yes ] || reason="$reason fs-a-carries-no-prog/xdp (the generic attach never reached the kernel)"
    [ -n "$discard_id" ] || reason="$reason discard-rule-rejected"
    [ "$discard_leaked" = ok ] || reason="$reason discard-phase-leaked:$(last_recv /tmp/s80-drop.log)"
    case "$discard_dropped" in
    '' | 0) reason="$reason dropped=$discard_dropped-want-non-zero (the egress verdict never reached the rule)" ;;
    esac
    [ "$discard_passed" = ok ] || reason="$reason pass-phase-lost:$(last_recv /tmp/s80-pass.log)"
    [ -n "$mark_id" ] || reason="$reason mark-rule-rejected"
    [ "$tos" = "0xb8" ] || reason="$reason tos_first=${tos:-none}-want=0xb8:$(last_recv /tmp/s80-mark.log)"
    [ -n "$ingress_id" ] || reason="$reason ingress-rule-rejected"
    [ "$ingress_leaked" = ok ] || reason="$reason inbound-discard-leaked:$(last_recv /tmp/s80-ingress-drop.log)"
    [ "$ingress_dropped" = "$n" ] || reason="$reason ingress-dropped=${ingress_dropped:-0}-want=$n (the generic XDP verdict must reach the rule)"
    [ "$ingress_passed" = ok ] || reason="$reason inbound-control-path-lost:$(last_recv /tmp/s80-ingress-pass.log)"
    [ "$mode_restored" = yes ] || reason="$reason native-mode-restore-failed (attaches=$driver_attaches want=$want_ifaces):$(tail -2 "$AGENT_LOG")"
    [ "$driver_attaches" -ge 1 ] 2>/dev/null ||
        reason="$reason native-restore-attach-missing (mode=Driver:$driver_attaches want>=1):$(tail -2 "$AGENT_LOG")"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# --- S81/S82: the adapter's IPv6 address families (T080-34, F080-43). The
# FamilyArg set already carries v6 (SAFI 133, AFI 2) and vpn-v6 (SAFI 134,
# AFI 2); these scenarios drive both through a real gobgpd the way S67 drives
# vpn-v4. S81 covers the global IPv6 FlowSpec table end to end - the install,
# the enforcement through the default path's IPv6 flow, the withdrawal. S82
# covers the RD-framed IPv6 table's control plane - the install into the
# RD-mapped instance, the dump's rds attribution, the withdrawal by RD; its
# enforcement asymmetry is a recorded BOUNDARY row (the blue path carries no
# IPv6 policy routing in the batch topology). ---

write_gobgpd_conf_v6() {
    cat >/tmp/s81-gobgpd.conf <<'EOF'
[global.config]
  as = 65001
  router-id = "192.168.100.1"
  port = 179

[[global.afi-safis]]
  [global.afi-safis.config]
    afi-safi-name = "ipv6-flowspec"
EOF
}

start_gobgpd_v6() {
    write_gobgpd_conf_v6
    "$GOBGPD" -f /tmp/s81-gobgpd.conf --api-hosts 127.0.0.1:50051 --pprof-disable \
        --metrics-path= >/tmp/s81-gobgpd.log 2>&1 &
    gobgpd_pid=$!
    tries=0
    while [ "$tries" -lt 15 ]; do
        if "$INJECT" --gobgp 127.0.0.1:50051 --family v6 list >/tmp/s81-boot-list.log 2>&1; then
            return 0
        fi
        kill -0 "$gobgpd_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    return 1
}

# The framed IPv6 FlowSpec NLRI: [len=0x16 = 22][type 01 = dst-prefix]
# [plen 0x80][offset 00][fd00:100::2 (16 bytes)][type 03 = IP protocol]
# [op 0x81 = end + len-1][17 = UDP]. The v4 twin is S7's 060120c0a86402.
S81_V6_NLRI=16018000fd000100000000000000000000000002038111

scenario_s81() {
    name="S81 ipv6-flowspec-family"
    if ! start_gobgpd_v6; then
        kill "$gobgpd_pid" 2>/dev/null
        wait "$gobgpd_pid" 2>/dev/null
        fail "$name" "the gobgpd IPv6 FlowSpec table never answered: $(tail -1 /tmp/s81-gobgpd.log 2>/dev/null)"
        return
    fi
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    injected=0
    "$INJECT" --gobgp 127.0.0.1:50051 --family v6 add --nlri "$S81_V6_NLRI" \
        --action '[{"kind":"discard"}]' >/tmp/s81-inject.log 2>&1 || injected=1
    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family v6 --poll-secs 1 \
        >/tmp/s81-adapter.log 2>&1 &
    adapter_pid=$!
    installed=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl dump 2>/dev/null | grep -q '"fd00:100::2"' && installed=yes && break
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    # Enforcement through the default path's IPv6 flow: the rule discards the
    # UDP packets the IPv6 FlowSpec route names.
    recv_in_netns --bind "$B_IP6" --port 7670 --timeout 3 --expect 0 >/tmp/s81-blocked.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" send --bind "$A_IP6" --dst "$B_IP6" --port 7670 --count 20 --pps 100 \
        >/tmp/s81-blocked-send.log 2>&1
    if wait "$recv_pid"; then blocked=ok; else blocked=bad; fi

    # The wrong-family leg needs an empty store and a live gobgpd: the add was
    # never withdrawn from the global table, so an adapter whose family flag
    # gates the table must install nothing and the dump must stay clean. The
    # still-running v6 adapter would re-install the rule on every poll, so it
    # stops first; gobgpd dies only after this leg.
    kill "$adapter_pid" 2>/dev/null
    wait "$adapter_pid" 2>/dev/null
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family vpn-v4 --poll-secs 1 \
        >/tmp/s81-adapter-wrong.log 2>&1 &
    wrong_pid=$!
    sleep 3
    ctl dump 2>/dev/null | grep -q '"fd00:100::2"' && wrong_leak=yes || wrong_leak=no
    kill "$wrong_pid" 2>/dev/null
    wait "$wrong_pid" 2>/dev/null
    kill "$gobgpd_pid" 2>/dev/null
    wait "$gobgpd_pid" 2>/dev/null

    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1
    recv_in_netns --bind "$B_IP6" --port 7671 --timeout 3 --expect 20 >/tmp/s81-after.log 2>&1 &
    recv_pid=$!
    sleep 1
    "$QA" send --bind "$A_IP6" --dst "$B_IP6" --port 7671 --count 20 --pps 100 \
        >/tmp/s81-after-send.log 2>&1
    if wait "$recv_pid"; then delivered=ok; else delivered=bad; fi

    reason=""
    [ "$injected" -eq 0 ] || reason="$reason inject-failed:$(tail -1 /tmp/s81-inject.log)"
    [ "$installed" = yes ] ||
        reason="$reason the-ipv6-flow-spec-route-never-installed:[$(tail -1 /tmp/s81-adapter.log 2>/dev/null)]"
    [ "$blocked" = ok ] || reason="$reason the-ipv6-rule-did-not-police:$(last_recv /tmp/s81-blocked.log)"
    [ "$wrong_leak" = no ] ||
        reason="$reason a-vpn-family-adapter-served-the-global-table (the family flag must gate the table)"
    [ "$delivered" = ok ] || reason="$reason the-withdrawn-rule-still-polices:$(last_recv /tmp/s81-after.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

write_gobgpd_conf_vpn6() {
    cat >/tmp/s82-gobgpd.conf <<'EOF'
[global.config]
  as = 65001
  router-id = "192.168.100.1"
  port = 179

[[global.afi-safis]]
  [global.afi-safis.config]
    afi-safi-name = "l3vpn-ipv6-flowspec"
EOF
}

start_gobgpd_vpn6() {
    write_gobgpd_conf_vpn6
    "$GOBGPD" -f /tmp/s82-gobgpd.conf --api-hosts 127.0.0.1:50051 --pprof-disable \
        --metrics-path= >/tmp/s82-gobgpd.log 2>&1 &
    gobgpd_pid=$!
    tries=0
    while [ "$tries" -lt 15 ]; do
        if "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v6 list >/tmp/s82-boot-list.log 2>&1; then
            return 0
        fi
        kill -0 "$gobgpd_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    return 1
}

# The framed VPN IPv6 FlowSpec NLRI: [len=0x1e = 30][RD 0000:fde8:1 =
# as2:65000:1, the blue mapping][type 01][plen 0x80][offset 00]
# [fd00:100::2][type 03][op 0x81][17].
# The v4 twin is S39's 110000fde8000000010120c0a86402038111.
S82_VPN6_NLRI=1e0000fde800000001018000fd000100000000000000000000000002038111

scenario_s82() {
    name="S82 vpn-v6-rd-control-plane"
    if ! start_gobgpd_vpn6; then
        kill "$gobgpd_pid" 2>/dev/null
        wait "$gobgpd_pid" 2>/dev/null
        fail "$name" "the gobgpd l3vpn-ipv6-flowspec table never answered: $(tail -1 /tmp/s82-gobgpd.log 2>/dev/null)"
        return
    fi
    injected=0
    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v6 add --nlri "$S82_VPN6_NLRI" \
        --action '[{"kind":"discard"}]' >/tmp/s82-inject.log 2>&1 || injected=1
    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family vpn-v6 --poll-secs 1 \
        >/tmp/s82-adapter.log 2>&1 &
    adapter_pid=$!
    installed=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl --vrf blue dump >/tmp/s82-blue-1.txt 2>/dev/null
        if grep -q '"fd00:100::2"' /tmp/s82-blue-1.txt && grep -q '"rds"' /tmp/s82-blue-1.txt; then
            installed=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done

    # The control plane is the coverage: the install into the RD-mapped
    # instance with the rds attribution, the withdrawal by RD, and the
    # row leaving the dump. The enforcement asymmetry (the blue path
    # carries no IPv6 policy routing in this batch topology) is recorded
    # as a BOUNDARY row in residuals.list per SEQ-04.
    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v6 del --nlri "$S82_VPN6_NLRI" \
        --action '[{"kind":"discard"}]' >/tmp/s82-del.log 2>&1
    withdrawn=$?
    gone=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl --vrf blue dump >/tmp/s82-blue-2.txt 2>/dev/null
        if ! grep -q '"fd00:100::2"' /tmp/s82-blue-2.txt; then
            gone=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    kill "$adapter_pid" 2>/dev/null
    wait "$adapter_pid" 2>/dev/null
    kill "$gobgpd_pid" 2>/dev/null
    wait "$gobgpd_pid" 2>/dev/null

    reason=""
    [ "$injected" -eq 0 ] || reason="$reason inject-failed:$(tail -1 /tmp/s82-inject.log)"
    [ "$installed" = yes ] ||
        reason="$reason the-vpn-v6-route-never-installed:[$(tail -1 /tmp/s82-adapter.log 2>/dev/null)]"
    grep -q '"as2:65000:1"' /tmp/s82-blue-1.txt 2>/dev/null ||
        reason="$reason the-dump-does-not-carry-the-rd:[$(grep -A2 '"rds"' /tmp/s82-blue-1.txt 2>/dev/null | tail -3 | tr '\n' ' ')]"
    [ "$withdrawn" -eq 0 ] || reason="$reason inject-del-failed:$(tail -1 /tmp/s82-del.log)"
    [ "$gone" = yes ] || reason="$reason the-withdrawn-rule-still-shows-in-the-dump"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# --- S83/S84: the exporter fault coverage (T080-37, F080-48/49). The
# exporter reads the adapter's unsatisfied-state file and the agent's
# poll health every cycle; these two scenarios drive the degraded states
# a 0.8.0 reader needs evidence for: a real unsatisfied row reaching a
# RUNNING exporter, and the stale series with the agent gone.

write_gobgpd_conf_plain() {
    write_gobgpd_conf
}

scenario_s83() {
    name="S83 exporter-unsatisfied-state"
    # The exporter starts first (it serves whatever the state file holds);
    # the adapter then reconciles a route whose redirect target the
    # (absent) table cannot resolve, marks it unsatisfied, publishes the
    # state file both daemons share, and the exporter's next poll carries
    # the row - the degraded-coverage proof the plan's F080-48 asks for.
    if ! start_metrics; then
        fail "$name" "the metrics endpoint never reported a successful poll: $(tail -1 /tmp/contain-metrics.log 2>/dev/null)"
        return
    fi
    write_gobgpd_conf_plain
    "$GOBGPD" -f /tmp/gobgpd.conf --api-hosts 127.0.0.1:50051 --pprof-disable \
        --metrics-path= >/tmp/s83-gobgpd.log 2>&1 &
    gobgpd_pid=$!
    ready=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        if "$INJECT" --gobgp 127.0.0.1:50051 --family v4 list >/tmp/s83-list.log 2>&1; then
            ready=yes
            break
        fi
        kill -0 "$gobgpd_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    [ "$ready" = yes ] || {
        fail "$name" "gobgpd never answered"
        return
    }
    # The route's redirect target resolves through --redirect-table, which
    # the batch's adapter does not run with: the reconcile marks the route
    # unsatisfied (the resolve_redirects failure path) and publishes it.
    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family v4 --poll-secs 1 \
        >/tmp/s83-adapter.log 2>&1 &
    adapter_pid=$!
    "$INJECT" --gobgp 127.0.0.1:50051 --family v4 add \
        --nlri 060120c0a8640f --action '[{"kind":"redirect","redirect_id":9,"ifindex":99}]' \
        >/tmp/s83-inject.log 2>&1
    inject_rc=$?
    unsat=no
    tries=0
    while [ "$tries" -lt 20 ]; do
        wget -q -O /tmp/s83-scrape http://127.0.0.1:9106/metrics 2>/dev/null
        if grep -q 'flowspec_unsatisfied_rules 1' /tmp/s83-scrape 2>/dev/null; then
            unsat=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    reason=""
    [ "$inject_rc" -eq 0 ] || reason="$reason the-redirect-route-was-rejected-before-the-adapter:$(tail -1 /tmp/s83-inject.log)"
    [ "$unsat" = yes ] ||
        reason="$reason the-unsatisfied-row-never-reached-the-exporter:$(grep -c unsatisfied /tmp/s83-scrape 2>/dev/null || echo 0) rows; adapter: $(tail -1 /tmp/s83-adapter.log 2>/dev/null)"
    kill "$adapter_pid" "$gobgpd_pid" 2>/dev/null
    wait "$adapter_pid" 2>/dev/null
    wait "$gobgpd_pid" 2>/dev/null
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

scenario_s84() {
    name="S84 exporter-degraded-agent-up"
    # The exporter serves its last-read series while the agent is down,
    # with flowspec_agent_up 0: the degraded state an operator must be able
    # to tell from a healthy poll. The exporter starts against a live
    # agent (agent_up 1), the agent dies, and the next scrape flips the
    # gauge without stopping the exporter.
    if ! start_metrics; then
        fail "$name" "the metrics endpoint never reported a successful poll: $(tail -1 /tmp/contain-metrics.log 2>/dev/null)"
        return
    fi
    alive=no
    tries=0
    while [ "$tries" -lt 10 ]; do
        wget -q -O /tmp/s84-alive.txt http://127.0.0.1:9106/metrics 2>/dev/null
        grep -q '^flowspec_agent_up 1$' /tmp/s84-alive.txt 2>/dev/null && alive=yes && break
        tries=$((tries + 1))
        sleep 1
    done
    [ "$alive" = yes ] || {
        fail "$name" "the exporter never saw the live agent (agent_up 1)"
        return
    }
    kill "$AGENT_PID" 2>/dev/null
    wait "$AGENT_PID" 2>/dev/null
    dead=no
    tries=0
    while [ "$tries" -lt 20 ]; do
        wget -q -O /tmp/s84-dead.txt http://127.0.0.1:9106/metrics 2>/dev/null
        grep -q '^flowspec_agent_up 0$' /tmp/s84-dead.txt 2>/dev/null && dead=yes && break
        tries=$((tries + 1))
        sleep 1
    done
    still_serving=no
    grep -q '^flowspec_' /tmp/s84-dead.txt 2>/dev/null && still_serving=yes
    # The batch needs a live agent again: restart before the verdict.
    start_agent >/dev/null 2>&1
    reason=""
    [ "$dead" = yes ] || reason="$reason the-gauge-never-flipped-to-0-after-the-agent-died:$(grep agent_up /tmp/s84-dead.txt 2>/dev/null | tail -1)"
    [ "$still_serving" = yes ] || reason="$reason the-exporter-stopped-serving-on-the-agent-death"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# --- S85: the agent-restart rehydration of a SAFI-134 rule. An agent-only
# restart reuses the pinned maps, and the rule the new process adopts has to
# come back with the coverage its dump row, its safi marker and its withdrawal
# all depend on. The adapter keeps running, so nothing republishes it: the
# pinned image alone carries the identity. A rule that loses that coverage is
# framed flat, loses its safi marker (the startup sweep then cannot attribute
# it), and every `del --rd` answers `rd_not_bound` forever, which leaves the
# real rule policing after the route is gone. ---

# The framed VPN IPv6 FlowSpec NLRI S85 installs: S82's frame, [len=0x1e = 30]
# [RD as2:65000:1, the blue mapping][type 01][plen 0x80][offset 00]
# [fd00:100::2][type 03][op 0x81][17 = UDP].
S85_VPN6_NLRI=1e0000fde800000001018000fd000100000000000000000000000002038111

scenario_s85() {
    name="S85 vpn-v6-agent-restart"
    if ! start_gobgpd_vpn6; then
        kill "$gobgpd_pid" 2>/dev/null
        wait "$gobgpd_pid" 2>/dev/null
        fail "$name" "the gobgpd l3vpn-ipv6-flowspec table never answered: $(tail -1 /tmp/s82-gobgpd.log 2>/dev/null)"
        return
    fi
    ctl --vrf blue flush >/dev/null 2>&1
    ctl --vrf blue commit >/dev/null 2>&1
    injected=0
    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v6 add --nlri "$S85_VPN6_NLRI" \
        --action '[{"kind":"discard"}]' >/tmp/s85-inject.log 2>&1 || injected=1
    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family vpn-v6 --poll-secs 1 \
        >/tmp/s85-adapter.log 2>&1 &
    adapter_pid=$!
    installed=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl --vrf blue dump >/tmp/s85-blue-before.txt 2>/dev/null
        if grep -q '"fd00:100::2"' /tmp/s85-blue-before.txt && grep -q '"as2:65000:1"' /tmp/s85-blue-before.txt; then
            installed=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done

    # The restart under test: the adapter stays up, so its poll has to adopt the
    # rule the agent rehydrated instead of re-installing it. The agent's own
    # adoption line says how much coverage the pin carried, which no republish
    # can fake.
    if ! restart_agent; then
        kill "$adapter_pid" "$gobgpd_pid" 2>/dev/null
        wait "$adapter_pid" 2>/dev/null
        wait "$gobgpd_pid" 2>/dev/null
        fail "$name" "the agent did not come back after the restart: $(tail -2 "$AGENT_LOG")"
        return
    fi
    pins=$(log_count 'restart: reusing the pinned FS-FIB maps' "$AGENT_LOG")
    coverage=$(log_count 'carried the route distinguisher coverage of 1 of the 1 rule' "$AGENT_LOG")
    # Read the dump before the adapter can repair anything: the rehydrated row
    # must already be the identity the adapter installed.
    ctl --vrf blue dump >/tmp/s85-blue-restart.txt 2>/dev/null
    framed=$(grep -c '"as2:65000:1"' /tmp/s85-blue-restart.txt || true)
    marked=$(grep -c '"safi": 134' /tmp/s85-blue-restart.txt || true)
    framed_nlri=$(grep -c "\"$S85_VPN6_NLRI\"" /tmp/s85-blue-restart.txt || true)
    rows=$(grep -c '"rule_id"' /tmp/s85-blue-restart.txt || true)

    # The withdrawal: BGP drops the route, the adapter withdraws the identity it
    # recorded, and the rule has to leave the instance that enforced it.
    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v6 del --nlri "$S85_VPN6_NLRI" \
        --action '[{"kind":"discard"}]' >/tmp/s85-del.log 2>&1
    withdrawn=$?
    gone=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        # The same read-success discipline S67 uses: an empty dump is the
        # withdrawn state of a single-rule instance, while a failed read
        # (the exit code) proves nothing and keeps the loop waiting.
        if ctl --vrf blue dump >/tmp/s85-blue-after.txt 2>/dev/null &&
            ! grep -q '"fd00:100::2"' /tmp/s85-blue-after.txt; then
            gone=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    landed=$(log_count 'vpn flowspec rule withdrawn from the instance that enforced it' /tmp/s85-adapter.log)
    failed_withdrawal=$(log_count 'withdrawing a flowspec rule failed' /tmp/s85-adapter.log)
    kill "$adapter_pid" 2>/dev/null
    wait "$adapter_pid" 2>/dev/null
    kill "$gobgpd_pid" 2>/dev/null
    wait "$gobgpd_pid" 2>/dev/null
    ctl --vrf blue flush >/dev/null 2>&1
    ctl --vrf blue commit >/dev/null 2>&1
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$injected" -eq 0 ] || reason="$reason inject-failed:$(tail -1 /tmp/s85-inject.log)"
    [ "$installed" = yes ] ||
        reason="$reason the-vpn-v6-route-never-installed:[$(tail -1 /tmp/s85-adapter.log 2>/dev/null)]"
    [ "${pins:-0}" -ge 1 ] 2>/dev/null || reason="$reason the-restart-did-not-reuse-the-pins:$(tail -1 "$AGENT_LOG")"
    [ "${coverage:-0}" -ge 1 ] 2>/dev/null ||
        reason="$reason the-rehydrated-rule-lost-its-rd-coverage:$(grep 'reconciled the pinned rule set' "$AGENT_LOG" 2>/dev/null | tail -1)"
    [ "$rows" = 1 ] || reason="$reason dump-after-restart=$rows (want the one rehydrated rule)"
    [ "$framed_nlri" = 1 ] ||
        reason="$reason the-rehydrated-row-is-not-framed-with-its-rd:[$(grep -m1 nlri_hex /tmp/s85-blue-restart.txt 2>/dev/null)]"
    [ "$framed" = 1 ] || reason="$reason the-rehydrated-row-lost-its-rds-attribution"
    [ "$marked" = 1 ] || reason="$reason the-rehydrated-row-lost-its-safi-marker (the startup sweep cannot attribute it)"
    [ "$withdrawn" -eq 0 ] || reason="$reason inject-del-failed:$(tail -1 /tmp/s85-del.log)"
    [ "$gone" = yes ] ||
        reason="$reason the-withdrawn-rule-still-shows-in-the-dump:$(grep -c '"rule_id"' /tmp/s85-blue-after.txt 2>/dev/null || echo unreadable)"
    [ "${landed:-0}" -ge 1 ] 2>/dev/null ||
        reason="$reason the-withdrawal-never-landed:[$(grep -E 'withdrawing a flowspec rule failed|does not enforce' /tmp/s85-adapter.log 2>/dev/null | tail -1)]"
    [ "${failed_withdrawal:-0}" -eq 0 ] 2>/dev/null ||
        reason="$reason the-withdrawal-was-retried-forever:$failed_withdrawal attempt(s)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# --- S86: a replacement the agent refuses must not take the working rule with
# it. The adapter stages the old rule's withdrawal before it stages the new
# policy (the store refuses a new add while the old rule still holds the same
# match with another action list), so a refused add used to leave that removal
# as the cycle's only change: the one commit published the removal, and the
# traffic the rule policed went through unthrottled while the adapter reported
# the identity as merely unsatisfied. The working policy is a real rate-limit
# advertisement; the replacement states a rate below 1 B/s, which the agent
# refuses outright (crates/flowspec-agent/src/action.rs). The proof is the
# data plane plus the dump: after the poll cycle the receiver still sees drops
# at the original rate and the dump still holds the rule, and the replacement
# is never logged as landed. ---

# The IPv4 FlowSpec NLRI every leg of S86 rides: [type 06 dst-prefix]
# [plen 0x20][192.168.100.2], the address send_flow targets.
S86_NLRI=060120c0a86402
# The working rate (S5's policing rate at this packet size) and the rate the
# agent refuses: below the 1 B/s floor the data plane would run as discard-all.
S86_RATE=2000.0
S86_REFUSED_RATE=0.5

scenario_s86() {
    name="S86 refused-replacement-restore"
    write_gobgpd_conf
    "$GOBGPD" -f /tmp/gobgpd.conf --api-hosts 127.0.0.1:50051 --pprof-disable \
        --metrics-path= >/tmp/s86-gobgpd.log 2>&1 &
    gobgpd_pid=$!
    ready=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        if "$INJECT" --gobgp 127.0.0.1:50051 --family v4 list >/tmp/s86-list.log 2>&1; then
            ready=yes
            break
        fi
        kill -0 "$gobgpd_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    if [ "$ready" != yes ]; then
        fail "$name" "the gobgpd API never answered: $(tail -1 /tmp/s86-gobgpd.log)"
        return
    fi

    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family v4 --poll-secs 1 \
        >/tmp/s86-adapter.log 2>&1 &
    adapter_pid=$!

    # The working policy comes from gobgpd, so the adapter installs it: nothing
    # here touches the agent directly.
    "$INJECT" --gobgp 127.0.0.1:50051 --family v4 add --nlri "$S86_NLRI" \
        --action '[{"kind":"rate-limit","bytes_per_sec":'"$S86_RATE"'}]' \
        >/tmp/s86-inject.log 2>&1
    injected=$?
    installed=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl dump 2>/dev/null | sed -n '1,/^staged:$/p' >/tmp/s86-active-1.txt
        if grep -q '"bytes_per_sec": '"$S86_RATE" /tmp/s86-active-1.txt; then
            installed=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done

    # Positive control: the installed rate really polices this flow, so a
    # leaked flow afterwards is a change and not a rule that never worked.
    recv_in_netns --port 9986 --timeout 4 >/tmp/s86-before-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 9986 --count 200 --size 1000 --pps 100 >/tmp/s86-before-send.log 2>&1
    wait "$recv_pid"
    received_before=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s86-before-recv.log)

    # The replacement the agent refuses. gobgpd replaces the path in place
    # (one path for the NLRI, new action communities), so the adapter sees a
    # changed action set for the identity it already installed.
    "$INJECT" --gobgp 127.0.0.1:50051 --family v4 add --nlri "$S86_NLRI" \
        --action '[{"kind":"rate-limit","bytes_per_sec":'"$S86_REFUSED_RATE"'}]' \
        >/tmp/s86-replace.log 2>&1
    replaced_inject=$?
    refused=0
    restored=0
    tries=0
    while [ "$tries" -lt 20 ]; do
        refused=$(log_count 'replacing a flowspec rule failed' /tmp/s86-adapter.log)
        restored=$(log_count 'restored the working flowspec rule a refused replacement had staged for removal' /tmp/s86-adapter.log)
        [ "${refused:-0}" -ge 1 ] && [ "${restored:-0}" -ge 1 ] && break
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    # The commit that lands the (undone) withdrawal runs at the end of the
    # poll cycle; one more poll interval makes it visible in the data plane.
    sleep 2

    ctl dump 2>/dev/null | sed -n '1,/^staged:$/p' >/tmp/s86-active-2.txt
    rows=$(grep -c '"rule_id"' /tmp/s86-active-2.txt || true)
    kept=$(grep -c '"bytes_per_sec": '"$S86_RATE" /tmp/s86-active-2.txt || true)
    refused_rate=$(grep -c '"bytes_per_sec": '"$S86_REFUSED_RATE" /tmp/s86-active-2.txt || true)
    landed=$(log_count 'flowspec rule replaced' /tmp/s86-adapter.log)
    unsatisfied=$(log_count 'a FlowSpec rule is NOT enforced' /tmp/s86-adapter.log)

    # The assertion the fail-open breaks: the same flow is still policed at the
    # original rate after the refused replacement.
    recv_in_netns --port 9987 --timeout 4 >/tmp/s86-after-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 9987 --count 200 --size 1000 --pps 100 >/tmp/s86-after-send.log 2>&1
    wait "$recv_pid"
    received_after=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s86-after-recv.log)

    kill "$adapter_pid" "$gobgpd_pid" 2>/dev/null
    wait "$adapter_pid" 2>/dev/null
    wait "$gobgpd_pid" 2>/dev/null
    adapter_pid=""
    gobgpd_pid=""
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$injected" -eq 0 ] || reason="$reason inject-failed:$(tail -1 /tmp/s86-inject.log)"
    [ "$installed" = yes ] ||
        reason="$reason the-rate-rule-never-installed:[$(tail -1 /tmp/s86-adapter.log 2>/dev/null)]"
    [ -n "$received_before" ] && [ "$received_before" -gt 0 ] && [ "$received_before" -lt 120 ] ||
        reason="$reason the-working-rate-never-policed:received=$received_before $(last_recv /tmp/s86-before-recv.log)"
    [ "$replaced_inject" -eq 0 ] ||
        reason="$reason the-replacement-advertisement-was-rejected:$(tail -1 /tmp/s86-replace.log)"
    [ "${refused:-0}" -ge 1 ] 2>/dev/null ||
        reason="$reason the-adapter-never-attempted-the-replacement:$(tail -1 /tmp/s86-adapter.log 2>/dev/null)"
    [ "${restored:-0}" -ge 1 ] 2>/dev/null ||
        reason="$reason the-refused-replacement-never-restored-the-working-rule"
    [ "${landed:-0}" -eq 0 ] 2>/dev/null ||
        reason="$reason the-refused-replacement-was-logged-as-landed:$landed"
    [ "${unsatisfied:-0}" -ge 1 ] 2>/dev/null ||
        reason="$reason the-refusal-was-not-reported-as-unenforced"
    [ "$rows" = 1 ] || reason="$reason dump-rows-after-refusal=$rows (want the one restored rule)"
    [ "$kept" = 1 ] || reason="$reason the-working-rate-left-the-dump:$kept row(s)"
    [ "$refused_rate" = 0 ] || reason="$reason the-refused-rate-was-published:$refused_rate row(s)"
    [ -n "$received_after" ] && [ "$received_after" -gt 0 ] && [ "$received_after" -lt 120 ] ||
        reason="$reason the-refused-replacement-failed-open:received=$received_after $(last_recv /tmp/s86-after-recv.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# --- S87: a VPN replacement the agent refuses must not take the working rule
# with it - the SAFI-134 twin of S86. The adapter stages the old rule's
# withdrawal in the mapped instance before it commits the replacement (the
# store refuses a new add whose match a published rule still holds with a
# different action list), so a refused add used to leave that removal in the
# instance's staging set: the next commit of the instance published it, and the
# still-advertised rule stopped enforcing. The restore stages the old policy
# back, and the proof is the data plane plus the dump: after the poll cycle the
# blue flow is still policed at the original rate and the dump still holds the
# rule, and the replacement is never logged as landed. ---

# The VPN FlowSpec NLRI S87 rides: S39's frame, [len=0x11 = 17]
# [RD as2:65000:1, the blue mapping][type 01][plen 0x20][192.168.100.2]
# [type 03][op 0x81][17 = IP protocol UDP] - any UDP datagram to
# 192.168.100.2 matches, which is what the rate polices.
S87_VPN_NLRI=$S39_VPN_NLRI
S87_RATE=2000.0
S87_REFUSED_RATE=0.5

scenario_s87() {
    name="S87 vpn-refused-replacement-restore"
    start_gobgpd_vpn
    if ! kill -0 "$gobgpd_pid" 2>/dev/null; then
        fail "$name" "the gobgpd l3vpn-ipv4-flowspec table never answered: $(tail -1 /tmp/s39-gobgpd.log 2>/dev/null)"
        return
    fi
    ctl --vrf blue flush >/dev/null 2>&1
    ctl --vrf blue commit >/dev/null 2>&1

    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family vpn-v4 --poll-secs 1 \
        >/tmp/s87-adapter.log 2>&1 &
    adapter_pid=$!

    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v4 add --nlri "$S87_VPN_NLRI" \
        --action '[{"kind":"rate-limit","bytes_per_sec":'"$S87_RATE"'}]' \
        >/tmp/s87-inject.log 2>&1
    injected=$?
    installed=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl --vrf blue dump >/tmp/s87-blue-1.txt 2>/dev/null
        if grep -q '"bytes_per_sec": '"$S87_RATE" /tmp/s87-blue-1.txt 2>/dev/null; then
            installed=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done

    # Positive control: the installed rate really polices the blue flow, so a
    # leaked flow afterwards is a change and not a rule that never worked.
    recv_in_fsb2 --bind "$B_IP" --port 7630 --timeout 4 >/tmp/s87-before-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue --port 7630 --count 200 --size 1000 --pps 100 >/tmp/s87-before-send.log 2>&1
    wait "$recv_pid"
    received_before=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s87-before-recv.log)

    "$INJECT" --gobgp 127.0.0.1:50051 --family vpn-v4 add --nlri "$S87_VPN_NLRI" \
        --action '[{"kind":"rate-limit","bytes_per_sec":'"$S87_REFUSED_RATE"'}]' \
        >/tmp/s87-replace.log 2>&1
    replaced_inject=$?
    refused=0
    restored=0
    tries=0
    while [ "$tries" -lt 20 ]; do
        refused=$(log_count 'replacing a vpn flowspec rule failed' /tmp/s87-adapter.log)
        restored=$(log_count 'restored the working flowspec rule a refused replacement had staged for removal' /tmp/s87-adapter.log)
        [ "${refused:-0}" -ge 1 ] && [ "${restored:-0}" -ge 1 ] && break
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    # The commit that lands the (undone) withdrawal runs at the end of the
    # poll cycle; one more poll interval makes it visible in the data plane.
    sleep 2

    # The restore re-stages the old policy (commit=false), so the refused
    # replacement's poll leaves the published set holding the original rule
    # and the staged section holding its restored copy: read the published
    # section alone, the shape S86 reads, and count the working rate there.
    ctl --vrf blue dump 2>/dev/null | sed -n '1,/^staged:$/p' >/tmp/s87-blue-2.txt
    rows=$(grep -c '"rule_id"' /tmp/s87-blue-2.txt 2>/dev/null || true)
    kept=$(grep -c '"bytes_per_sec": '"$S87_RATE" /tmp/s87-blue-2.txt 2>/dev/null || true)
    refused_rate=$(grep -c '"bytes_per_sec": '"$S87_REFUSED_RATE" /tmp/s87-blue-2.txt 2>/dev/null || true)
    landed=$(log_count 'vpn flowspec rule replaced' /tmp/s87-adapter.log)
    unsatisfied=$(log_count 'a FlowSpec rule is NOT enforced' /tmp/s87-adapter.log)

    recv_in_fsb2 --bind "$B_IP" --port 7631 --timeout 4 >/tmp/s87-after-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow_blue --port 7631 --count 200 --size 1000 --pps 100 >/tmp/s87-after-send.log 2>&1
    wait "$recv_pid"
    received_after=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s87-after-recv.log)

    kill "$adapter_pid" 2>/dev/null
    wait "$adapter_pid" 2>/dev/null
    kill "$gobgpd_pid" 2>/dev/null
    wait "$gobgpd_pid" 2>/dev/null
    ctl --vrf blue flush >/dev/null 2>&1
    ctl --vrf blue commit >/dev/null 2>&1
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$injected" -eq 0 ] || reason="$reason inject-failed:$(tail -1 /tmp/s87-inject.log)"
    [ "$installed" = yes ] ||
        reason="$reason the-vpn-rate-rule-never-installed:[$(tail -1 /tmp/s87-adapter.log 2>/dev/null)]"
    [ -n "$received_before" ] && [ "$received_before" -gt 0 ] && [ "$received_before" -lt 120 ] ||
        reason="$reason the-working-rate-never-policed:received=$received_before $(last_recv /tmp/s87-before-recv.log)"
    [ "$replaced_inject" -eq 0 ] ||
        reason="$reason the-replacement-advertisement-was-rejected:$(tail -1 /tmp/s87-replace.log)"
    [ "${refused:-0}" -ge 1 ] 2>/dev/null ||
        reason="$reason the-adapter-never-attempted-the-replacement:$(tail -1 /tmp/s87-adapter.log 2>/dev/null)"
    [ "${restored:-0}" -ge 1 ] 2>/dev/null ||
        reason="$reason the-refused-replacement-never-restored-the-working-rule"
    [ "${landed:-0}" -eq 0 ] 2>/dev/null ||
        reason="$reason the-refused-replacement-was-logged-as-landed:$landed"
    [ "${unsatisfied:-0}" -ge 1 ] 2>/dev/null ||
        reason="$reason the-refusal-was-not-reported-as-unenforced"
    [ "$rows" = 1 ] || reason="$reason dump-rows-after-refusal=$rows (want the one restored rule)"
    [ "$kept" = 1 ] || reason="$reason the-working-rate-left-the-dump:$kept row(s)"
    [ "$refused_rate" = 0 ] || reason="$reason the-refused-rate-was-published:$refused_rate row(s)"
    [ -n "$received_after" ] && [ "$received_after" -gt 0 ] && [ "$received_after" -lt 120 ] ||
        reason="$reason the-refused-replacement-failed-open:received=$received_after $(last_recv /tmp/s87-after-recv.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}

# --- S88: the ownership proof outlives a kill anywhere in the withdrawal
# window. The adapter stages a SAFI-133 withdrawal and publishes it at the
# poll's end, and the fresh day-2 audit's P1 was the window between them: a
# crash there used to revoke the durable ownership proof while the rule stayed
# rehydrated and enforcing, so a withdrawn route kept policing forever. The
# fix defers the proof's revocation to the cycle's commit, and this scenario
# samples the whole window with a kill storm: three SIGKILLs of the agent at
# different offsets after the BGP withdrawal (before, inside and after the
# staged-del-to-commit span), each followed by a restart. Whatever phase each
# kill lands in, the withdrawal must eventually complete - the route stops
# being policed, the dump holds no rule, and the agent does not crash-loop. ---

# The IPv4 FlowSpec NLRI S88 rides: S86's, [type 06][plen 0x20][192.168.100.2]
# - the destination the discard rule polices and the blue-bypass flow targets.
S88_NLRI=060120c0a86402

scenario_s88() {
    name="S88 withdraw-window-kill-durability"
    write_gobgpd_conf
    "$GOBGPD" -f /tmp/gobgpd.conf --api-hosts 127.0.0.1:50051 --pprof-disable \
        --metrics-path= >/tmp/s88-gobgpd.log 2>&1 &
    gobgpd_pid=$!
    ready=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        if "$INJECT" --gobgp 127.0.0.1:50051 --family v4 list >/tmp/s88-list.log 2>&1; then
            ready=yes
            break
        fi
        kill -0 "$gobgpd_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done
    if [ "$ready" != yes ]; then
        fail "$name" "the gobgpd API never answered: $(tail -1 /tmp/s88-gobgpd.log)"
        return
    fi

    "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family v4 --poll-secs 1 \
        >/tmp/s88-adapter.log 2>&1 &
    adapter_pid=$!

    "$INJECT" --gobgp 127.0.0.1:50051 --family v4 add --nlri "$S88_NLRI" \
        --action '[{"kind":"discard"}]' >/tmp/s88-inject.log 2>&1
    injected=$?
    installed=no
    tries=0
    while [ "$tries" -lt 15 ]; do
        ctl dump 2>/dev/null | sed -n '1,/^staged:$/p' >/tmp/s88-active-1.txt
        if grep -q '"type": "dst-prefix"' /tmp/s88-active-1.txt 2>/dev/null; then
            installed=yes
            break
        fi
        kill -0 "$adapter_pid" 2>/dev/null || break
        tries=$((tries + 1))
        sleep 1
    done

    # Positive control: the discard really blocks this flow.
    recv_in_netns --port 9940 --timeout 4 >/tmp/s88-before-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 9940 --count 20 --size 200 --pps 20 >/tmp/s88-before-send.log 2>&1
    wait "$recv_pid"
    received_before=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s88-before-recv.log)

    # The BGP withdrawal, then the kill storm: three SIGKILLs of the agent at
    # increasing offsets, each followed by a restart. The offsets sample the
    # withdrawal window: before the staged del, inside it, and after the
    # cycle's commit.
    "$INJECT" --gobgp 127.0.0.1:50051 --family v4 del --nlri "$S88_NLRI" \
        --action '[{"kind":"discard"}]' >/tmp/s88-del.log 2>&1
    withdrawn=$?
    kills=0
    for offset in 0.1 0.4 0.9; do
        sleep "$offset"
        if kill -0 "$adapter_pid" 2>/dev/null; then
            kill -9 "$adapter_pid" 2>/dev/null || true
            wait "$adapter_pid" 2>/dev/null || true
            kills=$((kills + 1))
            if ! restart_agent; then
                fail "$name" "the agent did not come back after kill $kills: $(tail -2 "$AGENT_LOG")"
                return
            fi
            "$ADAPTER" --gobgp 127.0.0.1:50051 --agent "$SOCK" --family v4 --poll-secs 1 \
                >>/tmp/s88-adapter.log 2>&1 &
            adapter_pid=$!
        fi
    done

    # The settle: enough polls for the withdrawal to complete across whatever
    # phase the kills landed in, then the durability assertions.
    sleep 4
    ctl dump 2>/dev/null | sed -n '1,/^staged:$/p' >/tmp/s88-active-2.txt
    rows=$(grep -c '"rule_id"' /tmp/s88-active-2.txt 2>/dev/null || true)

    # The durability proof: the withdrawn route is no longer policed.
    recv_in_netns --port 9941 --timeout 4 >/tmp/s88-after-recv.log 2>&1 &
    recv_pid=$!
    sleep 1
    send_flow --port 9941 --count 20 --size 200 --pps 20 >/tmp/s88-after-send.log 2>&1
    wait "$recv_pid"
    received_after=$(sed -n 's/^RECV count=\([0-9][0-9]*\) .*/\1/p' /tmp/s88-after-recv.log)

    # The agent is up and stays up (no crash-loop from the kill storm): the
    # control socket answering a dump is the liveness probe.
    agent_up=no
    tries=0
    while [ "$tries" -lt 8 ]; do
        if ctl dump >/dev/null 2>&1; then
            agent_up=yes
            break
        fi
        tries=$((tries + 1))
        sleep 1
    done

    kill "$adapter_pid" 2>/dev/null
    wait "$adapter_pid" 2>/dev/null
    kill "$gobgpd_pid" 2>/dev/null
    wait "$gobgpd_pid" 2>/dev/null
    ctl flush >/dev/null 2>&1
    ctl commit >/dev/null 2>&1

    reason=""
    [ "$injected" -eq 0 ] || reason="$reason inject-failed:$(tail -1 /tmp/s88-inject.log)"
    [ "$installed" = yes ] ||
        reason="$reason the-discard-rule-never-installed:[$(tail -1 /tmp/s88-adapter.log 2>/dev/null)]"
    [ -n "$received_before" ] && [ "$received_before" -eq 0 ] 2>/dev/null ||
        reason="$reason the-discard-never-policed:received=$received_before $(last_recv /tmp/s88-before-recv.log)"
    [ "$withdrawn" -eq 0 ] || reason="$reason the-withdrawal-inject-failed:$(tail -1 /tmp/s88-del.log)"
    [ "$kills" -ge 1 ] 2>/dev/null ||
        reason="$reason the-kill-storm-never-ran (the adapter died before any kill)"
    [ "$agent_up" = yes ] ||
        reason="$reason the-agent-crash-looped-after-the-kill-storm"
    [ "$rows" = 0 ] || reason="$reason the-withdrawn-rule-still-shows-in-the-dump:$rows row(s)"
    [ -n "$received_after" ] && [ "$received_after" -eq 20 ] 2>/dev/null ||
        reason="$reason the-withdrawn-route-still-policed-after-the-settle:received=$received_after $(last_recv /tmp/s88-after-recv.log)"
    if [ -z "$reason" ]; then
        pass "$name"
    else
        fail "$name" "$reason"
    fi
}
