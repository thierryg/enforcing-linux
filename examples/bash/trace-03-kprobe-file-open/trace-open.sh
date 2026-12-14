#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# trace-open.sh — dynamic probe on do_sys_openat2(): who opens what.
#
#   trace-open.sh [-m kprobe|fprobe] [-d SECONDS] [-c COMM]
#     -m kprobe  (default) classic kprobe event with positional fetch-args:
#                p:lks/openat2 do_sys_openat2 dfd=$arg1:s32 path=+0($arg2):ustring flags=+0($arg3):x64
#                ($argN: kernel 4.20+; ustring: 5.5+)
#     -m fprobe  fprobe event with BTF argument names (CONFIG_FPROBE_EVENTS,
#                kernel 6.5+; struct field access with -> needs 6.6+):
#                f:lks/openat2 do_sys_openat2 dfd filename:ustring how->flags:x64
#     -c COMM    in-kernel filter on the task name
#
# do_sys_openat2 is an internal, non-ABI symbol; if it is renamed or inlined
# the probe fails to register (fail-closed for monitoring: you notice).
# The user-space string is read at function entry: a racing thread can change
# it before the kernel's own getname() copy (TOCTOU) — see
# docs/12-ftrace-tracing/12.7-network-observation-vs-enforcement.md.
# [ROOT REQUIRED: CAP_SYS_ADMIN for kprobe_events/dynamic_events]
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../trace-00-common/tracefs-lib.sh
. "$HERE/../trace-00-common/tracefs-lib.sh"

mode=kprobe
secs=10
comm=""
while getopts ":m:d:c:h" opt; do
	case "$opt" in
	m) mode=$OPTARG ;;
	d) secs=$OPTARG ;;
	c) comm=$OPTARG ;;
	*) sed -n '4,20p' "$0"; exit 1 ;;
	esac
done
[[ "$secs" =~ ^[0-9]+$ ]] || tfs_die "invalid duration"
[[ -z "$comm" || "$comm" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || tfs_die "invalid comm"

tfs_find
tfs_require_writable
trap tfs_cleanup EXIT

case "$mode" in
kprobe)
	# shellcheck disable=SC2016  # $argN are tracefs syntax, not shell
	def='p:lks/openat2 do_sys_openat2 dfd=$arg1:s32 path=+0($arg2):ustring flags=+0($arg3):x64'
	file="$TFS/kprobe_events" ;;
fprobe)
	def='f:lks/openat2 do_sys_openat2 dfd filename:ustring how->flags:x64'
	file="$TFS/dynamic_events" ;;
*) tfs_die "mode must be kprobe or fprobe" ;;
esac

tfs_append "$def" "$file"
tfs_push_undo "printf '%s\n' '-:lks/openat2' >> '$file'"
tfs_instance "lks-open-$$"
ev="$TFS_INSTANCE_DIR/events/lks/openat2"
if [[ -n "$comm" ]]; then
	tfs_write "comm == \"$comm\"" "$ev/filter"
fi
tfs_write 1 "$ev/enable"
tfs_push_undo "printf '0\n' > '$ev/enable'"
tfs_info "probe registered ($mode); hit counts: $TFS/kprobe_profile"
tfs_stream "$secs"
