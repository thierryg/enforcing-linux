#!/usr/bin/env bash
# Lab 18 - remove the lab table, any pending rollback timer and the test
# namespace; restart firewalld if run.sh stopped it.  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm] [--restore-saved]
#   --restore-saved  also re-load the ruleset saved before the first apply
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

WORK="${LKS_LAB18_DIR:-/root/lks-lab18}"
UNIT=lks-lab18-rollback
NFT="$(command -v nft || echo /usr/sbin/nft)"
RESTORE=0
[[ "${1:-}" == --restore-saved ]] && RESTORE=1

lks_require_lab_vm
lks_need_root

lks_run systemctl stop "$UNIT.timer" "$UNIT.service" 2>/dev/null || true
lks_run systemctl reset-failed "$UNIT.timer" "$UNIT.service" 2>/dev/null || true
if [[ "$LKS_DRY_RUN" == 1 ]] || ip netns list 2>/dev/null | grep -qw lks18; then
    lks_run ip netns del lks18
fi
if [[ "$LKS_DRY_RUN" == 1 ]] || ip link show lks18h >/dev/null 2>&1; then
    lks_run ip link del lks18h
fi
if [[ "$RESTORE" == 1 ]]; then
    [[ "$LKS_DRY_RUN" == 1 || -r "$WORK/ruleset.before.nft" ]] || lks_die "nothing saved in $WORK"
    lks_run "$NFT" flush ruleset
    lks_run "$NFT" -f "$WORK/ruleset.before.nft"
elif [[ "$LKS_DRY_RUN" == 1 ]] || "$NFT" list table inet lks_filter >/dev/null 2>&1; then
    lks_run "$NFT" delete table inet lks_filter
fi
if [[ -e "$WORK/.firewalld-was-active" || "$LKS_DRY_RUN" == 1 ]]; then
    lks_run systemctl start firewalld || true
fi
lks_run rm -rf -- "$WORK"
lks_log "cleanup complete"
