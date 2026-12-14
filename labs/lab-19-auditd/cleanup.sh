#!/usr/bin/env bash
# Lab 19 - remove the lab rules and reload. If immutable mode (-e 2) was
# enabled, the files are removed and the kernel rules go away at reboot.
# [LAB ONLY]  Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

WORK="${LKS_LAB19_DIR:-/root/lks-lab19}"
lks_require_lab_vm
lks_need_root

lks_run rm -f /etc/audit/rules.d/60-lks-lab19.rules /etc/audit/rules.d/99-lks-lab19-finalize.rules
lks_run rm -f /etc/sudoers.d/lks-lab19-probe
if [[ "$LKS_DRY_RUN" == 1 ]] || getent passwd lks-audit-probe >/dev/null; then
    lks_run userdel lks-audit-probe || true
fi
if [[ "$LKS_DRY_RUN" == 1 ]] || mountpoint -q "$WORK/mnt" 2>/dev/null; then
    lks_run umount "$WORK/mnt" || true
fi
if [[ "$LKS_DRY_RUN" != 1 ]] && auditctl -s 2>/dev/null | grep -q '^enabled 2$'; then
    lks_warn "audit rules are immutable (enabled 2): files removed, reboot to unload the rules"
else
    lks_run augenrules --load
fi
lks_run rm -rf -- "$WORK"
lks_log "cleanup complete (events already written to /var/log/audit/audit.log are kept)"
