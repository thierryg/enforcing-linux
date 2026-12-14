#!/usr/bin/env bash
# Lab 08 - undo the lab: remove any lockdown= boot parameter this lab added.
# A run-time raise ("raise" step) can only be undone by a reboot.  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

GRUB_DROPIN=/etc/default/grub.d/99-lks-lab08.cfg

lks_require_lab_vm
lks_need_root

if command -v grubby >/dev/null 2>&1; then
    lks_run grubby --update-kernel=ALL --remove-args=lockdown
elif [[ "$LKS_DRY_RUN" == 1 || -f "$GRUB_DROPIN" ]]; then
    lks_run rm -f "$GRUB_DROPIN"
    lks_run update-grub
fi
lks_run kexec -u 2>/dev/null || true
lks_log "cleanup complete; reboot to return to the boot-time lockdown level"
