#!/usr/bin/env bash
# Lab 13 - read-only checks of the XDP firewall lab (run as root in the VM
# after "./run.sh setup"). Pings are sent only inside the lab namespaces.
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
NS_SRV=lks13-srv NS_CLI=lks13-cli IF_SRV=lks13-s
SRV4=10.13.0.1 SRV6=fd13::1
PIN=/sys/fs/bpf/lks13

obj_is_bpf()   { file "$SRC/xdp_fw.bpf.o" | grep -q 'eBPF'; }
obj_maps()     { bpftool btf dump file "$SRC/xdp_fw.bpf.o" | grep -q "'blocklist_v6'"; }
ns_exist()     { ip netns list | grep -q "^$NS_SRV" && ip netns list | grep -q "^$NS_CLI"; }
xdp_attached() { ip -n "$NS_SRV" link show dev "$IF_SRV" | grep -q 'xdp'; }
native_mode()  { ip -n "$NS_SRV" -d link show dev "$IF_SRV" | grep -q 'xdp '; }   # "xdpgeneric" = SKB mode
pinned()       { [[ -e "$PIN/xdp_fw" && -e "$PIN/blocklist_v4" && -e "$PIN/blocklist_v6" && -e "$PIN/xdp_stats" ]]; }
percpu_stats() { bpftool map show pinned "$PIN/xdp_stats" | grep -q 'percpu_array'; }
v4_ok()        { ip netns exec "$NS_CLI" ping -q -c 2 -i 0.2 -W 1 "$SRV4"; }
v6_ok()        { ip netns exec "$NS_CLI" ping -q -c 2 -i 0.2 -W 1 "$SRV6"; }
not_on_host()  { ! ip -d link show 2>/dev/null | grep -q 'prog/xdp.*name xdp_fw'; }
unpriv_off()   { [[ "$(cat /proc/sys/kernel/unprivileged_bpf_disabled)" != 0 ]]; }

lks_check "xdp_fw.bpf.o is an eBPF ELF object"                     obj_is_bpf
lks_check "object BTF describes blocklist_v6"                       obj_maps
lks_check "namespaces $NS_SRV and $NS_CLI exist"                     ns_exist
lks_check "an XDP program is attached to $IF_SRV"                   xdp_attached
lks_check "it is attached in native (driver) mode, not generic"     native_mode
lks_check "program and maps are pinned under $PIN"                  pinned
lks_check "xdp_stats is a per-CPU array"                            percpu_stats
lks_check "no xdp_fw on the root namespace interfaces"              not_on_host
lks_check "unprivileged BPF disabled (sysctl != 0)"                 unpriv_off
lks_warn "the two reachability checks below FAIL while the client addresses are blocked"
lks_check "IPv4 $SRV4 reachable from $NS_CLI"                       v4_ok
lks_check "IPv6 $SRV6 reachable from $NS_CLI"                       v6_ok
lks_summary
