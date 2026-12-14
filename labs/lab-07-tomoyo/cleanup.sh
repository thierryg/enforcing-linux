#!/usr/bin/env bash
# Lab 07 - undo the lab: domain back to profile 0, remove the exception, save;
# with --uninstall also remove /etc/tomoyo and every file tomoyo-tools
# installed (from the manifest), so TOMOYO stays dormant at next boot.  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm] [--uninstall]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

WORK=/root/lks-lab07
BIN=/usr/local/bin/lab07-cat
UNINSTALL=0
[[ "${1:-}" == --uninstall ]] && UNINSTALL=1

lks_require_lab_vm
lks_need_root

if [[ "$LKS_DRY_RUN" == 1 ]] || grep -q '^PROFILE_VERSION=' /sys/kernel/security/tomoyo/profile 2>/dev/null; then
    lks_run tomoyo-setprofile -r 0 "<kernel> $BIN"
    lks_run sh -c "echo 'delete initialize_domain $BIN from any' | tomoyo-loadpolicy -e"
    lks_run sh -c "echo 'delete <kernel> $BIN' | tomoyo-loadpolicy -d"
    lks_run tomoyo-savepolicy
fi
lks_run rm -f "$BIN"
if [[ "$UNINSTALL" == 1 ]]; then
    lks_run rm -rf -- /etc/tomoyo
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        echo "[dry-run] remove every path listed in $WORK/manifest"
    elif [[ -f "$WORK/manifest" ]]; then
        while IFS= read -r f; do
            [[ "$f" == /usr/* ]] && rm -f -- "$f"
        done < "$WORK/manifest"
        rmdir /usr/lib/tomoyo 2>/dev/null || true
    fi
    lks_run ldconfig
    lks_run rm -rf -- "$WORK"
    lks_log "uninstalled; at next boot the kernel logs 'Not activating Mandatory Access Control as /sbin/tomoyo-init does not exist.'"
else
    lks_log "tools and /etc/tomoyo kept (pass --uninstall to remove them)"
fi
