#!/usr/bin/env bash
# SELinux tuning for an OpenSSH server: non-standard port and booleans.
# Default: dry run (prints the commands). --apply executes them.
# [LAB ONLY] [ROOT REQUIRED: semanage/setsebool modify the policy store]
set -euo pipefail

PORT="${SSH_PORT:-2222}"
APPLY=0
[[ "${1:-}" == "--apply" ]] && APPLY=1

run() {
  if (( APPLY )); then
    echo "+ $*"
    "$@"
  else
    echo "[dry-run] $*"
  fi
}

command -v semanage >/dev/null || { echo "semanage not found (policycoreutils-python-utils)" >&2; exit 1; }
command -v getsebool >/dev/null || { echo "getsebool not found" >&2; exit 1; }

# 1. Label the extra port ssh_port_t. "-a" fails if the port already has a
#    local definition; fall back to "-m" (modify) in that case.
if semanage port -l | awk '$1=="ssh_port_t"{print}' | grep -qw "$PORT"; then
  echo "tcp/$PORT already labeled ssh_port_t"
else
  run semanage port -a -t ssh_port_t -p tcp "$PORT" || run semanage port -m -t ssh_port_t -p tcp "$PORT"
fi

# 2. Booleans: turn off what a hardened server does not need. Names differ
#    between Fedora/RHEL policy and Debian refpolicy, so only touch
#    booleans that exist on this system.
want_off=(
  ssh_sysadm_login        # refpolicy + Fedora: no direct sysadm_r logins
  ssh_use_tcpd            # Fedora: tcp_wrappers is obsolete
  ssh_keysign             # Fedora: host-based auth helper
  allow_ssh_keysign       # refpolicy name of the same
  sshd_port_forwarding    # refpolicy: deny TCP forwarding at MAC level
  ssh_chroot_rw_homedirs  # Fedora: only needed for writable chroot homes
)
for b in "${want_off[@]}"; do
  if getsebool "$b" >/dev/null 2>&1; then
    run setsebool -P "$b" off
  fi
done

echo "Done. Verify with: semanage port -l | grep ssh_port_t ; getsebool -a | grep -E 'ssh'"
