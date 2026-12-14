#!/usr/bin/env bash
# Lab 12 - build and run the CO-RE execve tracer, then the bpftrace version.
# [LAB ONLY] Loads BPF programs into the kernel.
# Usage: sudo ./run.sh [--dry-run] [--i-am-in-a-lab-vm] [SECONDS]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
SECS="${1:-5}"
[[ "$SECS" =~ ^[0-9]+$ ]] || lks_die "SECONDS must be a number"

lks_require_lab_vm      # before ANY state change
lks_need_root
lks_need_cmd clang bpftool make cc
[[ -r /sys/kernel/btf/vmlinux ]] || lks_die "no /sys/kernel/btf/vmlinux: kernel lacks CONFIG_DEBUG_INFO_BTF=y"

lks_log "build: vmlinux.h -> execsnoop.bpf.o -> skeleton -> loader"
lks_run make -C "$SRC"

# Generate some exec events in the background while the tracer runs.
workload() {
    sleep 1
    for c in /usr/bin/id /bin/true /usr/bin/uname; do "$c" >/dev/null 2>&1 || true; done
    # A non-root exec, so the UID column differs (nobody exists everywhere).
    if command -v runuser >/dev/null 2>&1; then
        runuser -u nobody -- /bin/true || true
    fi
    sh -c 'exec /bin/echo lab12' >/dev/null
}

lks_log "libbpf tracer for ${SECS}s  [CAP_BPF + CAP_PERFMON, or root]"
if [[ "$LKS_DRY_RUN" == 1 ]]; then
    lks_run "$SRC/execsnoop" -d "$SECS"
else
    workload &
    "$SRC/execsnoop" -d "$SECS"
    wait
fi

if command -v bpftrace >/dev/null 2>&1; then
    lks_log "bpftrace version for ${SECS}s"
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        lks_run timeout "$SECS" bpftrace "$SRC/execsnoop.bt"
    else
        workload &
        timeout --signal=INT "$SECS" bpftrace "$SRC/execsnoop.bt" || true
        wait
    fi
else
    lks_warn "bpftrace not installed: skipping the bpftrace part"
fi
lks_log "done; ./verify.sh then ./cleanup.sh"
