#!/usr/bin/env bash
# Lab 20 - delete the reports, results, generated fixes and downloaded content.
# Remediation that was applied with run.sh --remediate is NOT undone: rebuild
# or revert the VM for that. Packages are left installed.  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

WORK="${LKS_LAB20_DIR:-/root/lks-lab20}"
lks_require_lab_vm
lks_need_root
if [[ "$LKS_DRY_RUN" != 1 ]] && ls "$WORK"/results-*-remediated.xml >/dev/null 2>&1; then
    lks_warn "this VM was remediated: its configuration stays changed. Destroy or revert the VM."
fi
lks_run rm -rf -- "$WORK"
lks_log "cleanup complete (openscap-scanner and SSG packages kept; remove them with your package manager)"
