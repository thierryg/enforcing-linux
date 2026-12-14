#!/usr/bin/env bash
# SELinux tuning for an authoritative BIND server.
# Default: dry run. --apply executes. [LAB ONLY] [ROOT REQUIRED]
set -euo pipefail
APPLY=0
[[ "${1:-}" == "--apply" ]] && APPLY=1
run() { if (( APPLY )); then echo "+ $*"; "$@"; else echo "[dry-run] $*"; fi; }
command -v semanage >/dev/null || { echo "semanage not found" >&2; exit 1; }

# tcp/853 (DNS over TLS) is already dns_port_t in current policies; check.
semanage port -l | grep -E '^dns_port_t' || true

for b in named_write_master_zones named_tcp_bind_http_port; do
  if getsebool "$b" >/dev/null 2>&1; then run setsebool -P "$b" off; fi
done

for d in /etc/bind/tsig /etc/named/tsig /srv/named; do
  [[ -e "$d" ]] && run restorecon -RFv "$d"
done
exit 0
