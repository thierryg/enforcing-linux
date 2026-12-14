#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# run.sh — run one of the bundled bpftrace scripts with a time limit.
#
#   run.sh SCRIPT.bt [SECONDS]      (default 30 s)
#
# bpftrace is not installed on the lab host; packages: see README.md.
# [ROOT REQUIRED: CAP_BPF + CAP_PERFMON (+ CAP_SYS_ADMIN for some probe types
#  on older kernels); bpftrace normally runs as root]
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

script=${1:-}
secs=${2:-30}
[[ -n "$script" ]] || { echo "usage: $0 SCRIPT.bt [SECONDS]" >&2; exit 1; }
[[ "$secs" =~ ^[0-9]+$ ]] || { echo "invalid duration" >&2; exit 1; }
[[ "$script" == */* ]] || script="$HERE/$script"
[[ -r "$script" ]] || { echo "no such script: $script" >&2; exit 1; }
command -v bpftrace >/dev/null 2>&1 ||
	{ echo "bpftrace not installed (see README.md for packages)" >&2; exit 1; }
if [[ $(id -u) -ne 0 ]]; then
	echo "note: bpftrace usually needs root (CAP_BPF+CAP_PERFMON); trying anyway" >&2
fi
if [[ -r /sys/kernel/security/lockdown ]] &&
   grep -q '\[confidentiality\]' /sys/kernel/security/lockdown; then
	echo "lockdown=confidentiality: kprobes and bpf_probe_read_kernel are blocked" >&2
	exit 1
fi
exec timeout --signal=INT "$secs" bpftrace "$script"
