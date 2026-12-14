#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# trace-module.sh — module lifecycle via the module:* trace events:
#   module_load     (name + taint flags, e.g. "OE" = out-of-tree, unsigned)
#   module_free
#   module_request  (request_module() autoload requests: name, wait, caller ip
#                    — reveals unprivileged triggers of module autoloading)
#
#   trace-module.sh [-d SECONDS]
# [ROOT REQUIRED: tracefs write access] — detection only.
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../trace-00-common/tracefs-lib.sh
. "$HERE/../trace-00-common/tracefs-lib.sh"

secs=0
while getopts ":d:h" opt; do
	case "$opt" in
	d) secs=$OPTARG ;;
	*) sed -n '4,12p' "$0"; exit 1 ;;
	esac
done
[[ "$secs" =~ ^[0-9]+$ ]] || tfs_die "invalid duration"

tfs_find
tfs_require_writable
trap tfs_cleanup EXIT
tfs_instance "lks-module-$$"
for e in module_load module_free module_request; do
	ev="$TFS_INSTANCE_DIR/events/module/$e"
	if [[ -d "$ev" ]]; then
		tfs_write 1 "$ev/enable"
	else
		tfs_info "event module:$e not present (CONFIG_MODULES?)"
	fi
done
tfs_info "watching module events (Ctrl-C to stop)"
tfs_stream "$secs"
