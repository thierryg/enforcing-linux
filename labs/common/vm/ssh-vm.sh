#!/usr/bin/env bash
# labs/common/vm/ssh-vm.sh — open a shell, or run a command, in a lab VM as user "lab".
#
# Usage:
#   ssh-vm.sh <name>                 interactive login shell
#   ssh-vm.sh <name> <cmd> [args...] run one command (arguments are passed to ssh)
#
# Examples:
#   ssh-vm.sh lab01 uname -r
#   ssh-vm.sh lab01 sudo cat /sys/kernel/security/lsm
#   tar -C "$REPO" -cf - labs | ssh-vm.sh lab01 tar -C /home/lab -xf -   # copy the labs in
#
# Uses the per-VM key and known_hosts file kept in the VM directory, so it never
# reads or modifies ~/.ssh/known_hosts. Read-only on the host.

set -euo pipefail

LKS_VM_DIR="${LKS_VM_DIR:-$HOME/.local/share/lks-lab-vms}"

die() { printf '[lab] ERROR: %s\n' "$*" >&2; exit 1; }

[[ $# -ge 1 ]] || die "usage: ssh-vm.sh <name> [cmd...]"
case "$1" in
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
esac

NAME="$1"; shift
[[ "$NAME" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]] || die "invalid VM name '$NAME'"
VM_DIR="$LKS_VM_DIR/$NAME"
[[ -d "$VM_DIR" ]] || die "no such VM: $NAME (see list-vms.sh)"
[[ -r "$VM_DIR/ssh_port" ]] || die "$VM_DIR/ssh_port is missing (VM not fully created?)"
PORT="$(<"$VM_DIR/ssh_port")"
[[ "$PORT" =~ ^[0-9]+$ ]] || die "corrupt $VM_DIR/ssh_port"

if [[ -r "$VM_DIR/qemu.pid" ]]; then
    kill -0 "$(<"$VM_DIR/qemu.pid")" 2>/dev/null || die "VM $NAME is not running (restart it with $VM_DIR/start.sh)"
else
    die "VM $NAME is not running (restart it with $VM_DIR/start.sh)"
fi

OPTS=(-p "$PORT"
      -o "UserKnownHostsFile=$VM_DIR/known_hosts"
      -o StrictHostKeyChecking=accept-new
      -o LogLevel=ERROR
      -o ServerAliveInterval=30)
if [[ -r "$VM_DIR/id_ed25519" ]]; then
    OPTS+=(-i "$VM_DIR/id_ed25519" -o IdentitiesOnly=yes)
fi
# Allocate a TTY for interactive use (no command, or stdin is a terminal).
if [[ $# -eq 0 || -t 0 ]]; then
    OPTS+=(-t)
fi

exec ssh "${OPTS[@]}" lab@127.0.0.1 "$@"
