#!/usr/bin/env bash
# labs/common/vm/list-vms.sh — list lab VMs under ${LKS_VM_DIR} and their state.
#
# Usage: list-vms.sh
# Read-only: it only reads vm.env, ssh_port and the PID files.

set -euo pipefail

LKS_VM_DIR="${LKS_VM_DIR:-$HOME/.local/share/lks-lab-vms}"

case "${1:-}" in
    -h|--help) sed -n '2,5p' "$0"; exit 0 ;;
esac

if [[ ! -d "$LKS_VM_DIR" ]]; then
    echo "no lab VMs (directory $LKS_VM_DIR does not exist)"
    exit 0
fi

# env_get FILE KEY — read KEY=value from vm.env without sourcing it.
env_get() {
    local v
    v="$(sed -n "s/^$2=//p" "$1" 2>/dev/null | head -1)"
    # vm.env values were written with printf %q; strip simple quoting.
    v="${v#\'}"; v="${v%\'}"
    printf '%s' "${v//\\ / }"
}

fmt='%-16s %-11s %-8s %-6s %-6s %-4s %-4s %-3s %-3s %s\n'
# shellcheck disable=SC2059  # the format string is a constant defined above
printf "$fmt" NAME DISTRO STATE PORT MEM CPU UEFI SB TPM IMAGE
count=0
for d in "$LKS_VM_DIR"/*/; do
    d="${d%/}"
    n="$(basename "$d")"
    [[ "$n" == images || ! -e "$d/vm.env" ]] && continue
    count=$((count + 1))
    e="$d/vm.env"
    state=stopped
    if [[ -r "$d/qemu.pid" ]] && kill -0 "$(<"$d/qemu.pid")" 2>/dev/null; then
        state=running
    fi
    yn() { [[ "$1" == 1 ]] && echo yes || echo no; }
    # shellcheck disable=SC2059
    printf "$fmt" "$n" "$(env_get "$e" DISTRO)" "$state" "$(cat "$d/ssh_port" 2>/dev/null || echo -)" \
        "$(env_get "$e" MEMORY)" "$(env_get "$e" CPUS)" "$(yn "$(env_get "$e" UEFI)")" \
        "$(yn "$(env_get "$e" SECURE_BOOT)")" "$(yn "$(env_get "$e" TPM)")" \
        "$(basename "$(env_get "$e" IMAGE)")"
done
[[ "$count" -gt 0 ]] || echo "(no VMs in $LKS_VM_DIR)"
