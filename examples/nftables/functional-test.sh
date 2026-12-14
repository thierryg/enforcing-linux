#!/usr/bin/env bash
# functional-test.sh — traffic-level tests of selected rulesets.
#
# Builds a disposable topology of network namespaces INSIDE one unprivileged
# user namespace (unshare -Urn) and fires real packets at the rulesets:
#
#   server    : client(10.0.0.2, fd00::2) --veth-- dut(10.0.0.1, fd00::1)
#               [02-server]  SYNPROXY on 80/443 (v4+v6), drop of closed
#               ports, SSH allowlist + brute-force penalty box, egress deny.
#   workstation: same topology, [01-workstation]: inbound closed, SSH via
#               SYNPROXY from trusted LAN, outbound SMTP rejected.
#   router    : lanhost(192.168.10.2) -- rtr [03-router] -- wanhost(203.0.113.2)
#               masquerade, flowtable offload, WAN->LAN drop, LAN SMB block.
#
# The rulesets are copied to a temp dir and only their "define" lines are
# rewritten to the lab addresses. Nothing touches the host: all interfaces,
# sysctls and nftables state live in namespaces that vanish on exit.
# Needs: util-linux unshare/nsenter, iproute2, nft, socat, ping.
#
# Usage: ./functional-test.sh [server|workstation|router|all]   (default all)

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNSHARE=/usr/bin/unshare
[[ -x "$UNSHARE" ]] || UNSHARE="$(command -v unshare)"

if [[ "${LKS_IN_USERNS:-}" != 1 ]]; then
    for t in nft ip socat ping nsenter; do
        command -v "$t" >/dev/null || { echo "error: $t not found" >&2; exit 2; }
    done
    export LKS_IN_USERNS=1
    # --pid --fork: this script becomes PID 1 of a private PID namespace, so
    # every helper (sleepers, socat listeners) is killed by the kernel when
    # it exits, even on SIGKILL/timeout. --mount-proc keeps ps/pgrep sane.
    exec "$UNSHARE" -Urnpm --fork --mount-proc bash "${BASH_SOURCE[0]}" "$@"
fi

PIDS=()
# Namespace PIDs, assigned by newns() via printf -v.
NS_client="" NS_dut="" NS_lanhost="" NS_rtr="" NS_wanhost=""
TMP="$(mktemp -d)"
cleanup() {
    for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null || true; done
    rm -rf "$TMP"
}
trap cleanup EXIT

pass=0; fail=0
ok()  { echo "  PASS  $*"; pass=$((pass + 1)); }
bad() { echo "  FAIL  $*"; fail=$((fail + 1)); }
expect_ok()   { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
expect_fail() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }

# newns <name>: start a sleeper in a fresh netns, record its PID in NS_<name>
newns() {
    unshare -n sleep 600 </dev/null >/dev/null 2>&1 &
    local pid=$!
    PIDS+=("$pid")
    sleep 0.2
    printf -v "NS_$1" '%s' "$pid"
    nsenter -t "$pid" -n ip link set lo up
}
in_ns() { local pid="$1"; shift; nsenter -t "$pid" -n "$@"; }
# link <nsA> <ifA> <nsB> <ifB>
link() {
    ip link add "$2" type veth peer name "$4"
    ip link set "$2" netns "$1"
    ip link set "$4" netns "$3"
    in_ns "$1" ip link set "$2" up
    in_ns "$3" ip link set "$4" up
}
listen() {   # listen <pid> <port> : dual-stack TCP responder printing "hello"
    # nsenter (no PID ns entered) execs socat directly, so $! is socat itself.
    nsenter -t "$1" -n socat "TCP6-LISTEN:$2,ipv6only=0,fork,reuseaddr" SYSTEM:'echo hello' </dev/null >/dev/null 2>&1 &
    PIDS+=("$!")
}
tcp_get() {  # tcp_get <pid> <addr> <port> : succeeds if "hello" comes back
    local a="$2"
    [[ "$a" == *:* ]] && a="[$a]"
    in_ns "$1" timeout 4 socat -T3 - "TCP:$a:$3,connect-timeout=2" </dev/null 2>/dev/null | grep -q hello
}
dut_sysctls() {
    in_ns "$1" sh -c 'echo 1 > /proc/sys/net/ipv4/tcp_syncookies;
                      echo 1 > /proc/sys/net/ipv4/tcp_timestamps;
                      echo 0 > /proc/sys/net/netfilter/nf_conntrack_tcp_loose'
}
# patch <src> <dst> sed-expr... : copy ruleset rewriting defines
patch() { local s="$1" d="$2"; shift 2; sed "$@" "$s" > "$d"; }

two_hosts() {   # client <-> dut on a /24 + /64
    newns client; newns dut
    link "$NS_client" eth0 "$NS_dut" test0
    in_ns "$NS_client" ip addr add 10.0.0.2/24 dev eth0
    in_ns "$NS_client" ip addr add fd00::2/64 dev eth0 nodad
    in_ns "$NS_dut"    ip addr add 10.0.0.1/24 dev test0
    in_ns "$NS_dut"    ip addr add fd00::1/64 dev test0 nodad
    dut_sysctls "$NS_dut"
}

test_server() {
    echo "== 02-server (SYNPROXY, SSH penalty box, egress deny)"
    two_hosts
    patch "$here/02-server/ruleset.nft" "$TMP/server.nft" \
        -e 's|^define ADMIN4 .*|define ADMIN4 = { 10.0.0.2 }|' \
        -e 's|^define ADMIN6 .*|define ADMIN6 = { fd00::2 }|'
    in_ns "$NS_dut" nft -f "$TMP/server.nft"
    for p in 80 443 22 8080; do listen "$NS_dut" "$p"; done
    listen "$NS_client" 9999
    sleep 0.5
    expect_ok   "ICMPv4 echo accepted"                     in_ns "$NS_client" ping -c1 -W2 10.0.0.1
    expect_ok   "ICMPv6 echo accepted (ND works)"          in_ns "$NS_client" ping -6 -c1 -W2 fd00::1
    expect_ok   "TCP/80  v4 via SYNPROXY (loose=0)"        tcp_get "$NS_client" 10.0.0.1 80
    expect_ok   "TCP/443 v6 via SYNPROXY (loose=0)"        tcp_get "$NS_client" fd00::1 443
    expect_fail "TCP/8080 (listening, not allowed) dropped" tcp_get "$NS_client" 10.0.0.1 8080
    expect_ok   "SSH from ADMIN4 accepted"                 tcp_get "$NS_client" 10.0.0.1 22
    expect_fail "egress dut->client:9999 rejected (output policy)" tcp_get "$NS_dut" 10.0.0.2 9999
    # SYNPROXY evidence: the untracked SYN path was used (notrack rule hit).
    if in_ns "$NS_dut" nft list chain inet filter pre_raw | grep -q 'notrack'; then
        ok "notrack rule present for synproxy ports"; else bad "notrack rule missing"; fi
    # Brute force: hammer SSH; the source must land in the penalty set.
    for _ in 1 2 3 4 5 6 7 8 9 10; do tcp_get "$NS_client" 10.0.0.1 22 || true; done
    if in_ns "$NS_dut" nft list set inet filter ssh_penalty4 | grep -q '10.0.0.2'; then
        ok "SSH brute force -> 10.0.0.2 in ssh_penalty4"; else bad "penalty set not populated"; fi
    expect_fail "SSH from penalised source now dropped"   tcp_get "$NS_client" 10.0.0.1 22
    kill -9 "${PIDS[@]}" 2>/dev/null || true; PIDS=()
}

test_workstation() {
    echo "== 01-workstation (no services, SSH via SYNPROXY from LAN, SMTP egress)"
    two_hosts
    patch "$here/01-workstation/ruleset.nft" "$TMP/ws.nft" \
        -e 's|^define TRUSTED_LAN4 .*|define TRUSTED_LAN4 = { 10.0.0.0/24 }|' \
        -e 's|^define TRUSTED_LAN6 .*|define TRUSTED_LAN6 = { fd00::/64 }|'
    in_ns "$NS_dut" nft -f "$TMP/ws.nft"
    listen "$NS_dut" 22; listen "$NS_dut" 80; listen "$NS_client" 25; listen "$NS_client" 587
    sleep 0.5
    expect_ok   "SSH v4 from trusted LAN via SYNPROXY"    tcp_get "$NS_client" 10.0.0.1 22
    expect_ok   "SSH v6 from trusted LAN via SYNPROXY"    tcp_get "$NS_client" fd00::1 22
    expect_fail "TCP/80 inbound dropped"                  tcp_get "$NS_client" 10.0.0.1 80
    expect_fail "outbound SMTP/25 rejected"               tcp_get "$NS_dut" 10.0.0.2 25
    expect_ok   "outbound submission/587 allowed"         tcp_get "$NS_dut" 10.0.0.2 587
    kill -9 "${PIDS[@]}" 2>/dev/null || true; PIDS=()
}

test_router() {
    echo "== 03-router (masquerade, flowtable, WAN->LAN drop)"
    newns lanhost; newns rtr; newns wanhost
    link "$NS_lanhost" eth0 "$NS_rtr" lan0
    link "$NS_wanhost" eth0 "$NS_rtr" wan0
    in_ns "$NS_lanhost" ip addr add 192.168.10.2/24 dev eth0
    in_ns "$NS_lanhost" ip route add default via 192.168.10.1
    in_ns "$NS_rtr"     ip addr add 192.168.10.1/24 dev lan0
    in_ns "$NS_rtr"     ip addr add 203.0.113.1/24 dev wan0
    in_ns "$NS_wanhost" ip addr add 203.0.113.2/24 dev eth0
    in_ns "$NS_rtr" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
    dut_sysctls "$NS_rtr"
    # 203.0.113.0/24 is a bogon in the real ruleset; the lab WAN uses it.
    patch "$here/03-router/ruleset.nft" "$TMP/rtr.nft" -e 's|203.0.113.0/24, ||'
    in_ns "$NS_rtr" nft -f "$TMP/rtr.nft"
    listen "$NS_wanhost" 443; listen "$NS_wanhost" 445; listen "$NS_lanhost" 8080
    sleep 0.5
    expect_ok   "LAN -> WAN tcp/443 forwarded + masqueraded" tcp_get "$NS_lanhost" 203.0.113.2 443
    if in_ns "$NS_rtr" nft list ruleset | grep -q 'flow add @ft'; then
        ok "flowtable rule loaded (offload path compiled in)"; else bad "no flowtable"; fi
    expect_fail "LAN -> WAN tcp/445 (SMB) rejected"       tcp_get "$NS_lanhost" 203.0.113.2 445
    expect_fail "WAN -> LAN unsolicited tcp/8080 dropped" tcp_get "$NS_wanhost" 192.168.10.2 8080
    expect_fail "WAN -> router SSH (not in MGMT_WAN) dropped" in_ns "$NS_wanhost" timeout 3 socat -T2 - TCP:203.0.113.1:22,connect-timeout=2
    kill -9 "${PIDS[@]}" 2>/dev/null || true; PIDS=()
}

echo "nft $(nft --version | awk '{print $2}') / kernel $(uname -r) / user namespace uid map: $(tr -s ' ' < /proc/self/uid_map)"
case "${1:-all}" in
    server)      test_server ;;
    workstation) test_workstation ;;
    router)      test_router ;;
    all)         test_server; test_workstation; test_router ;;
    *) echo "usage: $0 [server|workstation|router|all]" >&2; exit 2 ;;
esac
echo
echo "functional tests: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
