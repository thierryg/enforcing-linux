#!/usr/bin/env bash
# Lab 13 - detach the XDP program, delete the namespaces (which destroys the
# veth pair), remove the bpffs pins and the build output.  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
NS_SRV=lks13-srv NS_CLI=lks13-cli IF_SRV=lks13-s
PIN=/sys/fs/bpf/lks13

lks_require_lab_vm
lks_need_root

ns_present() { [[ "$LKS_DRY_RUN" == 1 ]] || ip netns list | grep -q "^$1\b"; }

# A netlink XDP attachment lives on the device: detach explicitly first, then
# the namespace deletion removes both veth ends.
if ns_present "$NS_SRV"; then
    lks_run ip -n "$NS_SRV" link set dev "$IF_SRV" xdp off || true
    lks_run ip netns del "$NS_SRV"
fi
if ns_present "$NS_CLI"; then
    lks_run ip netns del "$NS_CLI"
fi
# Unpinning drops the last reference: the kernel frees program and maps.
if [[ "$LKS_DRY_RUN" == 1 || -d "$PIN" ]]; then
    lks_run rm -rf -- "$PIN"
fi
lks_run make -C "$SRC" clean
lks_log "cleanup complete"
