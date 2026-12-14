#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# trace-cred.sh — privilege transitions: probe commit_creds(struct cred *new)
# and print the NEW uid/euid/gid; the trace line header already carries the
# caller's comm and pid, so the old identity is whatever that task had.
#
#   trace-cred.sh [-d SECONDS] [-r]
#     -r  only report transitions TO euid 0 (filter in the kernel)
#
# Uses an fprobe event with BTF struct-field access (kernel >= 6.6,
# CONFIG_FPROBE_EVENTS + CONFIG_DEBUG_INFO_BTF):
#   f:lks/commit_creds commit_creds uid=new->uid.val:u32 euid=new->euid.val:u32 gid=new->gid.val:u32
# (old-vs-new comparison needs $current->cred, which is fragile here: the eBPF
# version examples/ebpf/trace-05-cred-change does the comparison in-kernel.)
# On kernels < 6.6 use the eBPF equivalent examples/ebpf/trace-05-cred-change.
# [ROOT REQUIRED: CAP_SYS_ADMIN for dynamic_events]
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../trace-00-common/tracefs-lib.sh
. "$HERE/../trace-00-common/tracefs-lib.sh"

secs=0
toroot=0
while getopts ":d:rh" opt; do
	case "$opt" in
	d) secs=$OPTARG ;;
	r) toroot=1 ;;
	*) sed -n '4,16p' "$0"; exit 1 ;;
	esac
done
[[ "$secs" =~ ^[0-9]+$ ]] || tfs_die "invalid duration"

tfs_find
tfs_require_writable
[[ -w "$TFS/dynamic_events" ]] || tfs_die "no dynamic_events (kernel too old?)"
trap tfs_cleanup EXIT
def='f:lks/commit_creds commit_creds uid=new->uid.val:u32 euid=new->euid.val:u32 gid=new->gid.val:u32'
tfs_append "$def" "$TFS/dynamic_events"
tfs_push_undo "printf '%s\n' '-:lks/commit_creds' >> '$TFS/dynamic_events'"
tfs_instance "lks-cred-$$"
ev="$TFS_INSTANCE_DIR/events/lks/commit_creds"
if [[ "$toroot" -eq 1 ]]; then
	tfs_write "euid == 0" "$ev/filter"
fi
tfs_write 1 "$ev/enable"
tfs_push_undo "printf '0\n' > '$ev/enable'"
tfs_info "watching commit_creds (Ctrl-C to stop)"
tfs_stream "$secs"
