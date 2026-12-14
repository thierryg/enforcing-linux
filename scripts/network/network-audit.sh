#!/usr/bin/env bash
# shellcheck shell=bash
# scripts/network/network-audit.sh — network audit module (SPEC §20.3).
#
# Normally sourced by scripts/audit/lks-audit (-m network). Executed directly, it
# re-invokes the launcher limited to the network module, passing all arguments.
# Read-only: uses /proc/net, /sys/class/net, ip(8), tc(8); nft/bpftool only as root.

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
    exec "$here/../audit/lks-audit" -m network "$@"
fi

check_NET_001() {
    local d i out=() st
    d=$(lks_path /sys/class/net)
    [[ -d $d ]] || { lks_emit "$1" SKIPPED "/sys/class/net unavailable"; return; }
    for i in "$d"/*; do
        [[ -e $i ]] || continue
        st=$(cat "$i/operstate" 2>/dev/null || echo '?')
        out+=("${i##*/}($st)")
    done
    lks_emit "$1" INFO "${#out[@]} interfaces: ${out[*]}"
}

check_NET_002() {
    local d i fl promisc=() bridged=()
    d=$(lks_path /sys/class/net)
    [[ -d $d ]] || { lks_emit "$1" SKIPPED "/sys/class/net unavailable"; return; }
    for i in "$d"/*; do
        fl=$(cat "$i/flags" 2>/dev/null || echo 0)
        if (( fl & 0x100 )); then   # IFF_PROMISC
            # Bridge ports (brport/) are promiscuous by design (Docker/libvirt veths, bridges).
            if [[ -e $i/brport ]]; then bridged+=("${i##*/}"); else promisc+=("${i##*/}"); fi
        fi
    done
    local note=""; (( ${#bridged[@]} )) && note=" (${#bridged[@]} bridge ports promiscuous by design: $(lks__list 6 "${bridged[@]}"))"
    if (( ${#promisc[@]} == 0 )); then lks_emit "$1" PASS "no promiscuous non-bridge interfaces$note"
    else lks_emit "$1" WARN "promiscuous: ${promisc[*]}$note"; fi
}

check_NET_003() {
    lks_have ip || { lks_emit "$1" SKIPPED "ip (iproute2) not installed"; return; }
    local v4 v6 d4 d6
    v4=$(ip -4 route show table all 2>/dev/null | grep -vc '^local\|^broadcast' || true)
    v6=$(ip -6 route show table all 2>/dev/null | grep -vc '^local\|^multicast' || true)
    d4=$(ip -4 route show default 2>/dev/null | awk '{print $3"@"$5}' | tr '\n' ' ' || true)
    d6=$(ip -6 route show default 2>/dev/null | awk '{print $3"@"$5}' | tr '\n' ' ' || true)
    lks_emit "$1" INFO "IPv4 routes: $v4 (default via ${d4:-none}); IPv6 routes: $v6 (default via ${d6:-none})"
}

check_NET_004() {
    if ! lks_is_root; then lks_skip_root "$1" "reading the nftables ruleset needs CAP_NET_ADMIN"; return; fi
    lks_have nft || { lks_emit "$1" SKIPPED "nft not installed"; return; }
    local rs; rs=$(nft -a list ruleset 2>/dev/null || true)
    if [[ -z $rs ]]; then lks_emit "$1" FAIL "nftables ruleset is empty"; return; fi
    # Look for an input hook chain with policy drop, or a terminal drop/reject rule.
    if awk '/hook input/ && /policy drop/ {f=1} END{exit !f}' <<<"$rs"; then
        lks_emit "$1" PASS "an input-hook chain has policy drop"
    elif grep -qE 'hook input' <<<"$rs" && grep -qE '^\s*(drop|reject)' <<<"$rs"; then
        lks_emit "$1" WARN "input chain exists with explicit drop/reject rules but policy accept"
    else
        lks_emit "$1" FAIL "no input-hook chain with a drop policy"
    fi
}

check_NET_005() {
    if ! lks_is_root; then lks_skip_root "$1" "listing iptables rules needs CAP_NET_ADMIN"; return; fi
    local legacy=0 nft=0
    lks_have iptables-legacy-save && legacy=$(iptables-legacy-save 2>/dev/null | grep -c '^-A' || true)
    lks_have nft && nft=$(nft list ruleset 2>/dev/null | grep -c 'chain ' || true)
    if (( legacy > 0 && nft > 0 )); then lks_emit "$1" FAIL "iptables-legacy has $legacy rules and nftables has $nft chains"
    else lks_emit "$1" PASS "single backend in use (legacy rules: $legacy, nft chains: $nft)"; fi
}

# Parse /proc/net/{tcp,tcp6,udp,udp6}: wildcard listeners (no root needed).
lks__proc_listeners() {
    local f proto line hex
    for proto in tcp tcp6 udp udp6; do
        f=$(lks_path "/proc/net/$proto"); [[ -r $f ]] || continue
        # Fields: local_address(hexaddr:hexport) state; 0A = TCP_LISTEN, 07 = UDP unconnected.
        while read -r line; do
            hex=${line#*:}
            printf '%s:%d\n' "$proto" "$((16#$hex))"
        done < <(awk -v p="$proto" 'NR>1 { split($2, a, ":");
                 if (((p ~ /^tcp/ && $4 == "0A") || (p ~ /^udp/ && $4 == "07")) && a[1] ~ /^0+$/) print a[1] ":" a[2] }' "$f")
    done
}

check_NET_006() {
    local l; l=$(lks__proc_listeners | sort -u -t: -k1,1 -k2,2n | tr '\n' ' ')
    if [[ -z ${l// /} ]]; then lks_emit "$1" PASS "no wildcard listeners"
    else lks_emit "$1" WARN "wildcard listeners: $(lks__listw 25 "$l")"; fi
}

check_NET_007() {
    local c m pct
    c=$(lks_sysctl_get net.netfilter.nf_conntrack_count 2>/dev/null) || { lks_emit "$1" NA "conntrack not loaded"; return; }
    m=$(lks_sysctl_get net.netfilter.nf_conntrack_max 2>/dev/null || echo 0)
    (( m > 0 )) || { lks_emit "$1" SKIPPED "nf_conntrack_max unreadable"; return; }
    pct=$(( c * 100 / m ))
    if (( pct >= 80 )); then lks_emit "$1" FAIL "conntrack $c/$m entries ($pct%)"
    else lks_emit "$1" PASS "conntrack $c/$m entries ($pct%)"; fi
}

check_NET_008() {
    local named="" ids n
    lks_have ip && named=$(ip netns list 2>/dev/null | awk '{print $1}' | tr '\n' ' ' || true)
    ids=$(for p in "$(lks_path /proc)"/[0-9]*; do readlink "$p/ns/net" 2>/dev/null || true; done | sort -u)
    n=$(grep -c . <<<"$ids" || true)
    local note=""; lks_is_root || note=" (only namespaces of processes readable by uid $(id -u))"
    lks_emit "$1" INFO "named: ${named:-none}; distinct visible: $n$note"
}

check_NET_009() {
    lks_have ip || { lks_emit "$1" SKIPPED "ip not installed"; return; }
    local x
    # "ip -d -o link" prints "prog/xdp id N" (or xdpgeneric/xdpdrv/xdpoffload) per interface.
    x=$(ip -d -o link show 2>/dev/null | awk -F': ' '/prog\/xdp|xdpgeneric|xdpdrv|xdpoffload|xdp /{
          n = $2; sub(/@.*/, "", n); id = ""; if (match($0, /prog\/xdp[a-z]* id [0-9]+/)) id = substr($0, RSTART, RLENGTH)
          printf "%s(%s) ", n, id }' || true)
    if [[ -z ${x// /} ]]; then lks_emit "$1" PASS "no XDP programs attached"
    else lks_emit "$1" INFO "XDP attached: $x"; fi
}

check_NET_010() {
    lks_have tc || { lks_emit "$1" SKIPPED "tc not installed"; return; }
    local d i hits=()
    d=$(lks_path /sys/class/net)
    for i in "$d"/*; do
        i=${i##*/}
        local f
        f=$(tc filter show dev "$i" ingress 2>/dev/null; tc filter show dev "$i" egress 2>/dev/null)
        [[ -n $f ]] && hits+=("$i($(grep -c 'bpf' <<<"$f" || true) bpf)")
    done
    if (( ${#hits[@]} == 0 )); then lks_emit "$1" PASS "no tc ingress/egress filters"
    else lks_emit "$1" INFO "tc filters on: ${hits[*]}"; fi
}

check_NET_011() {
    if ! lks_is_root; then lks_skip_root "$1" "bpftool prog needs CAP_BPF/CAP_SYS_ADMIN"; return; fi
    lks_have bpftool || { lks_emit "$1" SKIPPED "bpftool not installed"; return; }
    local out types
    out=$(bpftool prog show 2>/dev/null | grep -E '^[0-9]+:' || true)
    types=$(awk '{print $2}' <<<"$out" | sort | uniq -c | awk '{printf "%s=%s ", $2, $1}')
    lks_emit "$1" INFO "$(grep -c . <<<"$out" || true) BPF programs: ${types:-none}"
}
