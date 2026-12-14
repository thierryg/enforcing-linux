#!/usr/bin/env bash
# Lab 14 - remove the build output. The demo leaves no other state: filters
# die with their processes and the systemd step used transient units.
# [LAB ONLY]
# Usage: ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
lks_require_lab_vm
lks_run make -C "$SRC" clean
lks_log "cleanup complete"
