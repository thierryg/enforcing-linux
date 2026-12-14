#!/usr/bin/env bash
# labs/common/vm/destroy-vm.sh — stop a lab VM (QEMU + swtpm) and delete its directory.
#
# Usage:
#   destroy-vm.sh <name> [--dry-run] [--keep-files]
#
#   --keep-files   stop the VM but keep ${LKS_VM_DIR}/<name>/ (disk, logs)
#   --dry-run      print what would be done
#
# Only processes whose PID is recorded in the VM directory AND whose command line
# refers to that directory are signalled. Cached base images in
# ${LKS_VM_DIR}/images are shared between VMs and are never deleted here
# (remove them by hand: rm -rf "${LKS_VM_DIR}/images").

set -euo pipefail

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
# shellcheck source=../lib.sh
. "$SCRIPT_DIR/../lib.sh"

lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

LKS_VM_DIR="${LKS_VM_DIR:-$HOME/.local/share/lks-lab-vms}"
NAME=""
KEEP=0
for a in "$@"; do
    case "$a" in
        --keep-files) KEEP=1 ;;
        -h|--help)    sed -n '2,14p' "$0"; exit 0 ;;
        -*)           lks_die "unknown option: $a" ;;
        *)            [[ -z "$NAME" ]] || lks_die "only one VM name expected"; NAME="$a" ;;
    esac
done
[[ -n "$NAME" ]] || lks_die "usage: destroy-vm.sh <name> [--dry-run] [--keep-files]"
[[ "$NAME" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]] || lks_die "invalid VM name '$NAME'"

VM_DIR="$LKS_VM_DIR/$NAME"
[[ -d "$VM_DIR" ]] || lks_die "no such VM: $VM_DIR"
# Defence in depth before any rm -rf: canonical path must be a direct child of LKS_VM_DIR.
real_vm="$(readlink -f "$VM_DIR")"
real_root="$(readlink -f "$LKS_VM_DIR")"
[[ "$(dirname "$real_vm")" == "$real_root" && "$(basename "$real_vm")" == "$NAME" ]] \
    || lks_die "refusing: $VM_DIR does not resolve to a VM directory under $LKS_VM_DIR"
[[ "$NAME" != images ]] || lks_die "refusing to delete the image cache"

# stop_pidfile FILE LABEL — TERM, wait up to 15 s, then KILL.
stop_pidfile() {
    local pf="$1" label="$2" pid i
    [[ -r "$pf" ]] || return 0
    pid="$(<"$pf")"
    [[ "$pid" =~ ^[0-9]+$ ]] || { lks_warn "ignoring corrupt $pf"; return 0; }
    if ! kill -0 "$pid" 2>/dev/null; then
        lks_log "$label (pid $pid) is not running"
        return 0
    fi
    local cmdline
    cmdline="$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null || true)"
    if [[ "$cmdline" != *"$real_vm"* && "$cmdline" != *"$VM_DIR"* ]]; then
        lks_warn "pid $pid from $pf does not reference $real_vm: NOT killing it"
        return 0
    fi
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        printf '[dry-run] kill -TERM %s   # %s\n' "$pid" "$label"
        return 0
    fi
    lks_log "stopping $label (pid $pid)"
    kill -TERM "$pid" 2>/dev/null || true
    for ((i = 0; i < 30; i++)); do
        kill -0 "$pid" 2>/dev/null || return 0
        sleep 0.5
    done
    lks_warn "$label (pid $pid) ignored SIGTERM; sending SIGKILL"
    kill -KILL "$pid" 2>/dev/null || true
}

stop_pidfile "$VM_DIR/qemu.pid" "QEMU"
stop_pidfile "$VM_DIR/swtpm.pid" "swtpm"

if [[ "$KEEP" == 1 ]]; then
    lks_log "VM $NAME stopped; files kept in $VM_DIR (restart: $VM_DIR/start.sh)"
    exit 0
fi

lks_run rm -rf -- "$real_vm"
[[ "$LKS_DRY_RUN" == 1 ]] || lks_log "VM $NAME destroyed ($real_vm removed)"
