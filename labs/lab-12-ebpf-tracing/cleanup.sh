#!/usr/bin/env bash
# Lab 12 - stop any leftover tracer and remove build artifacts.  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
lks_require_lab_vm
lks_need_root
# The programs live only as long as the loader's file descriptors (no pins),
# so killing the loader is enough to detach and free them.
if [[ "$LKS_DRY_RUN" == 1 ]] || pgrep -x execsnoop >/dev/null; then
    lks_run pkill -INT -x execsnoop
fi
lks_run make -C "$SRC" clean
lks_log "cleanup complete"
