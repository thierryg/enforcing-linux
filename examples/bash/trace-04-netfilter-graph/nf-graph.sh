#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# nf-graph.sh — [LAB ONLY] function_graph trace of the netfilter hook path
# (nf_hook_slow -> registered hook functions -> nft_do_chain / ipt_do_table,
# nf_conntrack_in, nf_nat_inet_fn, ...). Shows WHICH hooks a packet traverses
# and how long each takes. It does not, and cannot, change any verdict.
#
#   nf-graph.sh --lab [-f FUNC] [-D DEPTH] [-d SECONDS]
#     -f  graph root (default nf_hook_slow; alternatives: nft_do_chain,
#         nf_conntrack_in, ip_rcv, __netif_receive_skb_core)
#     -D  max_graph_depth (default 4; 0 = unlimited, very expensive)
#
# function_graph adds a trampoline + return hook on EVERY function under the
# root: on a busy router expect a large slowdown. This recipe uses the GLOBAL
# tracer (function_graph in instances is not available on older kernels), so
# it saves and restores the global settings and refuses to run without --lab.
# [ROOT REQUIRED: tracefs write access] [LAB ONLY]
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../trace-00-common/tracefs-lib.sh
. "$HERE/../trace-00-common/tracefs-lib.sh"

root=nf_hook_slow
depth=4
secs=5
lab=0
args=()
for a in "$@"; do
	if [[ "$a" == "--lab" ]]; then lab=1; else args+=("$a"); fi
done
set -- "${args[@]+"${args[@]}"}"
while getopts ":f:D:d:h" opt; do
	case "$opt" in
	f) root=$OPTARG ;;
	D) depth=$OPTARG ;;
	d) secs=$OPTARG ;;
	*) sed -n '4,20p' "$0"; exit 1 ;;
	esac
done
[[ "$lab" -eq 1 ]] || tfs_die "refusing to run without --lab (global tracer, high overhead)"
[[ "$root" =~ ^[A-Za-z0-9_]+$ ]] || tfs_die "invalid function name"
[[ "$depth" =~ ^[0-9]+$ && "$secs" =~ ^[0-9]+$ ]] || tfs_die "invalid number"

tfs_find
tfs_require_writable
grep -qw function_graph "$TFS/available_tracers" ||
	tfs_die "function_graph tracer not built in (CONFIG_FUNCTION_GRAPH_TRACER)"
grep -qx "$root" <(cut -d' ' -f1 "$TFS/available_filter_functions") ||
	tfs_die "$root is not traceable (notrace, inlined, or not present)"

old_tracer=$(cat "$TFS/current_tracer")
old_depth=$(cat "$TFS/max_graph_depth")
trap tfs_cleanup EXIT
tfs_push_undo "printf '%s\n' '$old_tracer' > '$TFS/current_tracer'"
tfs_push_undo "printf '%s\n' '$old_depth' > '$TFS/max_graph_depth'"
tfs_push_undo "printf '\n' > '$TFS/set_graph_function'"

tfs_write 0 "$TFS/tracing_on"
tfs_write "$root" "$TFS/set_graph_function"
tfs_write "$depth" "$TFS/max_graph_depth"
tfs_write function_graph "$TFS/current_tracer"
: > "$TFS/trace"
tfs_write 1 "$TFS/tracing_on"
tfs_push_undo "printf '0\n' > '$TFS/tracing_on'"
tfs_info "graphing $root (depth $depth) for ${secs}s — generate traffic now"
sleep "$secs"
tfs_write 0 "$TFS/tracing_on"
head -n 200 "$TFS/trace"
