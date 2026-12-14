#!/usr/bin/env bash
# Lab 06 - undo the lab: unload and delete the profile, remove the program,
# its config and state, and the saved learned profile.  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
PROFILE=/etc/apparmor.d/usr.local.bin.lab06-fetch

lks_require_lab_vm
lks_need_root

if [[ "$LKS_DRY_RUN" == 1 || -f "$PROFILE" ]]; then
    lks_run apparmor_parser -R "$PROFILE" || true
fi
lks_run rm -f "$PROFILE" /etc/apparmor.d/local/usr.local.bin.lab06-fetch \
    /usr/local/bin/lab06-fetch
lks_run rm -rf -- /etc/lab06 /var/lib/lab06 /root/lks-lab06
lks_run make -C "$SRC" clean
lks_log "cleanup complete"
