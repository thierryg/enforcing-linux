#!/usr/bin/env bash
# Lab 16 - stop and remove lks-demo.service, its drop-in and its document
# root. DynamicUser= leaves no account behind.  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

UNIT=lks-demo.service
STATE="${LKS_LAB16_DIR:-/root/lks-lab16}"
lks_require_lab_vm
lks_need_root

if [[ "$LKS_DRY_RUN" == 1 ]] || systemctl cat "$UNIT" >/dev/null 2>&1; then
    lks_run systemctl disable --now "$UNIT" || true
fi
lks_run rm -rf -- "/etc/systemd/system/$UNIT.d"
lks_run rm -f -- "/etc/systemd/system/$UNIT"
lks_run systemctl daemon-reload
lks_run systemctl reset-failed "$UNIT" || true
lks_run rm -rf -- /srv/lks-demo "$STATE"
lks_log "cleanup complete"
