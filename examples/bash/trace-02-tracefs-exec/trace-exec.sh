#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# trace-exec.sh — process executions via sched:sched_process_exec, with an
# optional in-kernel histogram (hist trigger, CONFIG_HIST_TRIGGERS, 4.7+).
#
#   trace-exec.sh [-d SECONDS] [-H]
#     -H  instead of streaming, aggregate in the kernel: count execs per
#         filename and print the histogram at the end (no per-event copy to
#         user space: lowest overhead)
#
# [ROOT REQUIRED: tracefs write access] — detection only.
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../trace-00-common/tracefs-lib.sh
. "$HERE/../trace-00-common/tracefs-lib.sh"

secs=10
hist=0
while getopts ":d:Hh" opt; do
	case "$opt" in
	d) secs=$OPTARG ;;
	H) hist=1 ;;
	*) sed -n '4,12p' "$0"; exit 1 ;;
	esac
done
[[ "$secs" =~ ^[0-9]+$ ]] || tfs_die "invalid duration"

tfs_find
tfs_require_writable
trap tfs_cleanup EXIT
tfs_instance "lks-exec-$$"
ev="$TFS_INSTANCE_DIR/events/sched/sched_process_exec"
[[ -d "$ev" ]] || tfs_die "sched_process_exec event missing"

if [[ "$hist" -eq 1 ]]; then
	trig='hist:keys=filename:vals=hitcount:sort=hitcount.descending'
	tfs_append "$trig" "$ev/trigger"
	tfs_push_undo "printf '%s\n' '!$trig' >> '$ev/trigger'"
	tfs_info "aggregating for ${secs}s ..."
	if [[ "$secs" -gt 0 ]]; then sleep "$secs"; else read -r -p "press Enter to stop " _; fi
	cat "$ev/hist"
else
	tfs_write 1 "$ev/enable"
	tfs_stream "$secs"
fi
