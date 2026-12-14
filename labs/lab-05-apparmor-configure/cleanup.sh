#!/usr/bin/env bash
# Lab 05 - undo the lab: unload and delete the demo profile, remove the GRUB
# drop-in (apparmor=0) if present.  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

PROFILE=/etc/apparmor.d/usr.local.bin.lab05-cat
GRUB_DROPIN=/etc/default/grub.d/99-lks-lab05.cfg

lks_require_lab_vm
lks_need_root

if [[ "$LKS_DRY_RUN" == 1 || -f "$PROFILE" ]]; then
    lks_run apparmor_parser -R "$PROFILE" || true     # unload from the kernel
    lks_run rm -f "$PROFILE" /etc/apparmor.d/disable/usr.local.bin.lab05-cat
fi
lks_run rm -f /usr/local/bin/lab05-cat
if [[ "$LKS_DRY_RUN" == 1 || -f "$GRUB_DROPIN" ]]; then
    lks_run rm -f "$GRUB_DROPIN"
    lks_run update-grub
    lks_log "reboot to re-enable AppArmor"
fi
lks_log "cleanup complete (apparmor-utils and apparmor-profiles kept)"
