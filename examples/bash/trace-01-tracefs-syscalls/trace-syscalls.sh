#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# trace-syscalls.sh — trace selected system calls through the syscalls:*
# trace events (CONFIG_FTRACE_SYSCALLS), optionally for one PID only.
#
#   trace-syscalls.sh [-p PID] [-s SYSCALLS] [-d SECONDS] [-x]
#     -p  only this process (filter on common_pid; threads have their own pid)
#     -s  comma-separated list (default: openat,execve,connect,ptrace,init_module,finit_module,bpf)
#     -d  duration (default 10, 0 = until Ctrl-C)
#     -x  also trace sys_exit_* (return values)
#
# Uses a private instance; read-only for the rest of the system.
# [ROOT REQUIRED: tracefs write access] — observation only, cannot block a syscall.
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../trace-00-common/tracefs-lib.sh
. "$HERE/../trace-00-common/tracefs-lib.sh"

pid=""
list="openat,execve,connect,ptrace,init_module,finit_module,bpf"
secs=10
with_exit=0
while getopts ":p:s:d:xh" opt; do
	case "$opt" in
	p) pid=$OPTARG ;;
	s) list=$OPTARG ;;
	d) secs=$OPTARG ;;
	x) with_exit=1 ;;
	*) sed -n '4,12p' "$0"; exit 1 ;;
	esac
done
[[ -z "$pid" || "$pid" =~ ^[0-9]+$ ]] || tfs_die "invalid PID"
[[ "$secs" =~ ^[0-9]+$ ]] || tfs_die "invalid duration"

tfs_find
tfs_require_writable
trap tfs_cleanup EXIT
tfs_instance "lks-syscalls-$$"
I=$TFS_INSTANCE_DIR

IFS=, read -r -a calls <<< "$list"
for c in "${calls[@]}"; do
	[[ "$c" =~ ^[a-z0-9_]+$ ]] || tfs_die "invalid syscall name '$c'"
	for dir in enter exit; do
		[[ "$dir" == exit && "$with_exit" -eq 0 ]] && continue
		ev="$I/events/syscalls/sys_${dir}_$c"
		if [[ ! -d "$ev" ]]; then
			tfs_info "no event sys_${dir}_$c on this kernel/arch, skipped"
			continue
		fi
		if [[ -n "$pid" ]]; then
			tfs_write "common_pid == $pid" "$ev/filter"
		fi
		tfs_write 1 "$ev/enable"
	done
done
tfs_info "tracing [$list] in instance $(basename "$I") for ${secs}s (0 = until Ctrl-C)"
tfs_stream "$secs"
