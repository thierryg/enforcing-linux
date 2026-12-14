#!/usr/bin/env bash
# SELinux tuning for a web server that reverse-proxies to one backend.
# Default: dry run. --apply executes. [LAB ONLY] [ROOT REQUIRED]
set -euo pipefail

BACKEND_PORT="${BACKEND_PORT:-8085}"
APPLY=0
[[ "${1:-}" == "--apply" ]] && APPLY=1
run() { if (( APPLY )); then echo "+ $*"; "$@"; else echo "[dry-run] $*"; fi; }

command -v semanage >/dev/null || { echo "semanage not found" >&2; exit 1; }

# Requires local_websrv.pp to be installed first (it declares the type).
if ! semodule -l 2>/dev/null | grep -qx 'local_websrv'; then
  echo "warning: module local_websrv not installed; semanage will reject websrv_backend_port_t" >&2
fi
run semanage port -a -t websrv_backend_port_t -p tcp "$BACKEND_PORT" \
  || run semanage port -m -t websrv_backend_port_t -p tcp "$BACKEND_PORT"

# The broad booleans stay OFF: the module grants the one connection needed.
for b in httpd_can_network_connect httpd_can_network_relay httpd_enable_homedirs \
         httpd_execmem httpd_unified httpd_can_sendmail; do
  if getsebool "$b" >/dev/null 2>&1; then run setsebool -P "$b" off; fi
done

run restorecon -Rv /srv/www/shop
