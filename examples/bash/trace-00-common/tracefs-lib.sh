#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# tracefs-lib.sh — helpers shared by the examples/bash/trace-* recipes.
#
# Sourced, never executed. Design rules:
#   * Use a PRIVATE tracefs instance (instances/<name>) whenever the feature
#     allows it, so the global ring buffer and other users' settings are not
#     touched (instances: kernel 3.10+).
#   * Every change registers an undo action; tfs_cleanup runs them in reverse
#     order from an EXIT trap, so Ctrl-C leaves the system as it was.
#   * Never change anything outside tracefs.
#
# [ROOT REQUIRED: tracefs is mode 0700 root on most distributions; writing
#  kprobe_events/dynamic_events needs CAP_SYS_ADMIN, and lockdown
#  "confidentiality" mode refuses tracefs entirely.]

# shellcheck shell=bash

TFS=""
TFS_INSTANCE_DIR=""
declare -a TFS_UNDO=()

tfs_die() {
	printf 'error: %s\n' "$*" >&2
	exit 1
}

tfs_info() {
	printf '[*] %s\n' "$*" >&2
}

# Locate the tracefs mount. Since 4.1 tracefs is its own filesystem, normally
# at /sys/kernel/tracing; /sys/kernel/debug/tracing is the legacy automount
# inside debugfs.
tfs_find() {
	local d
	for d in /sys/kernel/tracing /sys/kernel/debug/tracing; do
		if [[ -r "$d/trace" ]]; then
			TFS="$d"
			return 0
		fi
	done
	if [[ -r /sys/kernel/security/lockdown ]] &&
	   grep -q '\[confidentiality\]' /sys/kernel/security/lockdown; then
		tfs_die "kernel lockdown is in confidentiality mode: tracefs is unavailable by design"
	fi
	tfs_die "tracefs not accessible. It is usually mode 0700 root (try as root in a LAB VM), or not mounted (mount -t tracefs nodev /sys/kernel/tracing)."
}

tfs_require_writable() {
	[[ -n "$TFS" ]] || tfs_find
	[[ -w "$TFS/tracing_on" ]] ||
		tfs_die "$TFS is read-only for uid $(id -u). [ROOT REQUIRED: write access to tracefs]"
}

# tfs_write VALUE FILE — write with a readable error.
tfs_write() {
	local value=$1 file=$2
	if ! printf '%s\n' "$value" > "$file" 2>/dev/null; then
		tfs_die "cannot write '$value' to $file (check $TFS/error_log)"
	fi
}

# tfs_append VALUE FILE — append (kprobe_events / dynamic_events / filters).
tfs_append() {
	local value=$1 file=$2
	if ! printf '%s\n' "$value" >> "$file" 2>/dev/null; then
		if [[ -r "$TFS/error_log" ]]; then
			tail -n 5 "$TFS/error_log" >&2 || true
		fi
		tfs_die "cannot append '$value' to $file"
	fi
}

tfs_push_undo() {
	TFS_UNDO+=("$1")
}

tfs_cleanup() {
	local i
	for ((i = ${#TFS_UNDO[@]} - 1; i >= 0; i--)); do
		eval "${TFS_UNDO[$i]}" 2>/dev/null || true
	done
	TFS_UNDO=()
}

# tfs_instance NAME — create a private instance and make TFS_INSTANCE_DIR point to it.
tfs_instance() {
	local name=$1
	TFS_INSTANCE_DIR="$TFS/instances/$name"
	if [[ -d "$TFS_INSTANCE_DIR" ]]; then
		tfs_die "instance $name already exists (another run in progress?)"
	fi
	mkdir "$TFS_INSTANCE_DIR" || tfs_die "cannot create instance $name"
	tfs_push_undo "rmdir '$TFS_INSTANCE_DIR'"
}

# tfs_stream SECONDS — stream the instance's trace_pipe for SECONDS (0 = until Ctrl-C).
tfs_stream() {
	local secs=$1 pipe="$TFS_INSTANCE_DIR/trace_pipe"
	[[ -n "$TFS_INSTANCE_DIR" ]] || pipe="$TFS/trace_pipe"
	if [[ "$secs" -gt 0 ]]; then
		timeout "$secs" cat "$pipe" || true
	else
		cat "$pipe" || true
	fi
}
