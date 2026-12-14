#!/usr/bin/env bash
# Lab 13 - XDP source-address firewall on a veth pair between two network
# namespaces.  [LAB ONLY] Loads and attaches an XDP program; never touches
# the VM's real interfaces.
#
# Usage: sudo ./run.sh [--dry-run] [--i-am-in-a-lab-vm] <step> [ADDR]
#   setup        build, create netns lks13-srv/lks13-cli + veth, load and
#                attach xdp_fw (native mode) to lks13-s inside lks13-srv
#   block ADDR   add an IPv4 or IPv6 source address to the blocklist
#   unblock ADDR remove it again
#   stats        dump the per-CPU verdict counters (summed per verdict)
#   test         ping srv from cli over IPv4 and IPv6, print the counters
#   demo         setup, test, block both client addresses, test, unblock
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

LAB_DIR="$(dirname "$(readlink -f "$0")")"
SRC="$LAB_DIR/src"
NS_SRV=lks13-srv
NS_CLI=lks13-cli
IF_SRV=lks13-s
IF_CLI=lks13-c
SRV4=10.13.0.1  CLI4=10.13.0.2
SRV6=fd13::1    CLI6=fd13::2
PIN=/sys/fs/bpf/lks13
STEP="${1:-}"
ADDR="${2:-}"

usage() { sed -n '6,14p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ -n "$STEP" ]] || usage

lks_require_lab_vm      # before ANY state change
lks_need_root

# ip4_key 10.13.0.2 -> "10 13 0 2"  (network byte order = textual order)
ip4_key() {
    local IFS=. o; local -a q
    read -r -a q <<<"$1"
    [[ ${#q[@]} -eq 4 ]] || lks_die "bad IPv4 address: $1"
    for o in "${q[@]}"; do
        [[ "$o" =~ ^[0-9]+$ && "$o" -le 255 ]] || lks_die "bad IPv4 address: $1"
    done
    echo "${q[*]}" | tr . ' '
}

# ip6_key fd13::2 -> "hex fd 13 00 ... 02" (16 bytes). No embedded IPv4 form.
ip6_key() {
    local a="$1" head tail g i out="hex"
    local -a h=() t=() all=()
    [[ "$a" =~ ^[0-9A-Fa-f:]+$ ]] || lks_die "bad IPv6 address: $a"
    if [[ "$a" == *::* ]]; then head="${a%%::*}"; tail="${a##*::}"; else head="$a"; tail=""; fi
    [[ -n "$head" ]] && IFS=: read -r -a h <<<"$head"
    [[ -n "$tail" ]] && IFS=: read -r -a t <<<"$tail"
    all=("${h[@]+"${h[@]}"}")
    for ((i = 0; i < 8 - ${#h[@]} - ${#t[@]}; i++)); do all+=(0); done
    all+=("${t[@]+"${t[@]}"}")
    [[ ${#all[@]} -eq 8 ]] || lks_die "bad IPv6 address: $a"
    for g in "${all[@]}"; do
        [[ ${#g} -le 4 ]] || lks_die "bad IPv6 address: $a"
        out+=$(printf ' %02x %02x' $(( 16#$g >> 8 )) $(( 16#$g & 255 )))
    done
    echo "$out"
}

# map_for ADDR -> prints "MAPNAME KEY..."
map_for() {
    if [[ "$1" == *:* ]]; then echo "blocklist_v6 $(ip6_key "$1")"
    else echo "blocklist_v4 $(ip4_key "$1")"; fi
}

step_setup() {
    lks_need_cmd ip bpftool make clang nsenter
    [[ -r /sys/kernel/btf/vmlinux ]] || lks_die "kernel lacks CONFIG_DEBUG_INFO_BTF=y"
    lks_log "1/4 build xdp_fw.bpf.o"
    lks_run make -C "$SRC"

    lks_log "2/4 namespaces and veth pair ($NS_CLI:$IF_CLI <-> $NS_SRV:$IF_SRV)"
    lks_run ip netns add "$NS_SRV"
    lks_run ip netns add "$NS_CLI"
    lks_run ip link add "$IF_SRV" netns "$NS_SRV" type veth peer name "$IF_CLI" netns "$NS_CLI"
    lks_run ip -n "$NS_SRV" addr add "$SRV4/24" dev "$IF_SRV"
    lks_run ip -n "$NS_CLI" addr add "$CLI4/24" dev "$IF_CLI"
    # nodad: usable at once, no 1-2 s duplicate-address-detection wait.
    lks_run ip -n "$NS_SRV" addr add "$SRV6/64" dev "$IF_SRV" nodad
    lks_run ip -n "$NS_CLI" addr add "$CLI6/64" dev "$IF_CLI" nodad
    lks_run ip -n "$NS_SRV" link set dev "$IF_SRV" up
    lks_run ip -n "$NS_CLI" link set dev "$IF_CLI" up
    lks_run ip -n "$NS_SRV" link set dev lo up
    lks_run ip -n "$NS_CLI" link set dev lo up

    lks_log "3/4 load the program, pin it and its maps under $PIN (bpffs)"
    mountpoint -q /sys/fs/bpf || lks_run mount -t bpf bpf /sys/fs/bpf
    lks_run mkdir -p "$PIN"
    lks_run bpftool prog load "$SRC/xdp_fw.bpf.o" "$PIN/xdp_fw" type xdp pinmaps "$PIN"

    # nsenter --net switches only the network namespace, so /sys/fs/bpf stays
    # visible (ip netns exec remounts /sys and would hide the pins).
    lks_log "4/4 attach in native (driver) mode on $IF_SRV, inside $NS_SRV"
    lks_run nsenter --net="/run/netns/$NS_SRV" \
        bpftool net attach xdpdrv pinned "$PIN/xdp_fw" dev "$IF_SRV"
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        ip -n "$NS_SRV" -d link show dev "$IF_SRV" | grep -E 'xdp|prog/xdp' || true
    fi
}

step_block() {
    [[ -n "$ADDR" ]] || lks_die "usage: $0 block ADDR"
    local map key; read -r map key <<<"$(map_for "$ADDR")"
    # shellcheck disable=SC2086  # key is a list of byte tokens
    lks_run bpftool map update pinned "$PIN/$map" key $key value 1
    lks_log "blocked $ADDR ($map)"
}

step_unblock() {
    [[ -n "$ADDR" ]] || lks_die "usage: $0 unblock ADDR"
    local map key; read -r map key <<<"$(map_for "$ADDR")"
    # shellcheck disable=SC2086
    lks_run bpftool map delete pinned "$PIN/$map" key $key
    lks_log "unblocked $ADDR ($map)"
}

step_stats() {
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        lks_run bpftool -j map dump pinned "$PIN/xdp_stats"; return 0
    fi
    lks_need_cmd jq
    local names=(PASS DROP_V4 DROP_V6 MALFORMED)
    # -j: one object per key, "values" holds one entry per possible CPU.
    bpftool -j map dump pinned "$PIN/xdp_stats" |
        jq -r '.[] | (.formatted // .) | "\(.key) \([.values[].value] | add)"' |
        while read -r k v; do printf '  %-10s %s\n' "${names[$k]:-key$k}" "$v"; done
    echo "  blocklist_v4: $(bpftool -j map dump pinned "$PIN/blocklist_v4" | jq length) entries," \
         "blocklist_v6: $(bpftool -j map dump pinned "$PIN/blocklist_v6" | jq length) entries"
}

ping_one() {   # ping_one LABEL ADDR -> never fails the script
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        lks_run ip netns exec "$NS_CLI" ping -c 3 -i 0.2 -W 1 "$2"; return 0
    fi
    if ip netns exec "$NS_CLI" ping -q -c 3 -i 0.2 -W 1 "$2" >/dev/null 2>&1; then
        echo "  $1 ping $2: reachable"
    else
        echo "  $1 ping $2: NO REPLY (dropped)"
    fi
}

step_test() {
    ping_one IPv4 "$SRV4"
    ping_one IPv6 "$SRV6"
    step_stats
}

case "$STEP" in
    setup)   step_setup ;;
    block)   step_block ;;
    unblock) step_unblock ;;
    stats)   step_stats ;;
    test)    step_test ;;
    demo)
        step_setup
        lks_log "baseline: nothing blocked"; step_test
        ADDR="$CLI4"; step_block
        ADDR="$CLI6"; step_block
        lks_log "client addresses blocked"; step_test
        ADDR="$CLI4"; step_unblock
        ADDR="$CLI6"; step_unblock
        lks_log "unblocked again"; step_test
        lks_log "done; ./verify.sh then ./cleanup.sh" ;;
    *)       usage ;;
esac
