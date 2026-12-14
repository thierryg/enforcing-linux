#!/usr/bin/env bash
# Lab 04 - undo the lab: stop and remove the daemon, its files, the port
# label and the policy module; restore lab04d.te to version 1.0.0.  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
PORT=9404

lks_require_lab_vm
lks_need_root

lks_run systemctl disable --now lab04d.service 2>/dev/null || true
lks_run rm -f /etc/systemd/system/lab04d.service /usr/local/sbin/lab04d
lks_run systemctl daemon-reload
lks_run rm -rf -- /etc/lab04d /var/lib/lab04d /var/log/lab04d /root/lks-lab04
# the port type belongs to the module: delete the mapping before the module
lks_run sh -c "semanage port -d -t lab04d_port_t -p tcp $PORT 2>/dev/null || true"
lks_run sh -c "semodule -X 400 -r lab04d 2>/dev/null || true"
# put the STEP2 markers back so the lab can be replayed
lks_run sed -i -E \
    -e 's/^(logging_search_logs|append_files_pattern|create_files_pattern)\(lab04d_t/#LAB04-STEP2 &/' \
    -e 's/^policy_module\(lab04d, 1\.0\.1\)/policy_module(lab04d, 1.0.0)/' "$SRC/lab04d.te"
lks_run make -C "$SRC" clean
lks_log "cleanup complete"
