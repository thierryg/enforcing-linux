#!/usr/bin/env bash
# Lab 10 - build, load and exercise the defensive misc driver.  [LAB ONLY]
# Usage: sudo ./run.sh [--dry-run] [--i-am-in-a-lab-vm] [--verbose]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

LAB_DIR="$(dirname "$(readlink -f "$0")")"
SRC="$LAB_DIR/src"
KDIR="${KDIR:-/lib/modules/$(uname -r)/build}"
DEV=/dev/lks_lab10

lks_require_lab_vm      # before ANY state change
lks_need_root
lks_need_cmd make gcc setpriv

[[ -d "$KDIR" ]] || lks_die "no kernel build tree at $KDIR (install the headers: labs/common/install-toolchain.sh --group kernel-build)"

lks_log "building module (W=1) and test program"
lks_run make -C "$SRC" module W=1
lks_run make -C "$SRC" test

if [[ "$LKS_DRY_RUN" != 1 ]] && grep -q '^lab10_drv ' /proc/modules; then
    lks_log "lab10_drv already loaded, unloading first"
    lks_run rmmod lab10_drv
fi
lks_log "loading module  [ROOT REQUIRED: init_module(2) needs CAP_SYS_MODULE]"
lks_run insmod "$SRC/lab10_drv.ko"
if [[ "$LKS_DRY_RUN" != 1 ]]; then
    udevadm settle 2>/dev/null || true
    ls -l "$DEV"
fi

lks_log "test 1: as root with CAP_SYS_ADMIN (all checks expected to pass)"
lks_run "$SRC/test_lab10" "$DEV"

lks_log "test 2: as root WITHOUT CAP_SYS_ADMIN in the bounding set"
lks_log "        DAC still allows open() (0600 root), the capability check must deny"
lks_run setpriv --bounding-set=-sys_admin -- "$SRC/test_lab10" --no-admin "$DEV"

lks_log "kernel log (last lines from lab10_drv):"
if [[ "$LKS_DRY_RUN" != 1 ]]; then
    dmesg | grep 'lab10_drv' | tail -n 5 || true
fi
lks_log "done; run ./verify.sh, then ./cleanup.sh"
