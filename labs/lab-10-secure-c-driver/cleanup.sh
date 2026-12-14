#!/usr/bin/env bash
# Lab 10 - unload the driver and remove build artifacts.  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"

lks_require_lab_vm
lks_need_root
if [[ "$LKS_DRY_RUN" == 1 ]] || grep -q '^lab10_drv ' /proc/modules; then
    lks_run rmmod lab10_drv
fi
lks_run make -C "$SRC" clean
lks_log "cleanup complete"
