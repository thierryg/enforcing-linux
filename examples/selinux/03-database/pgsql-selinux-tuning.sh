#!/usr/bin/env bash
# SELinux tuning for a relocated PostgreSQL cluster on tcp/5433.
# Default: dry run. --apply executes. [LAB ONLY] [ROOT REQUIRED]
set -euo pipefail
PORT="${PG_PORT:-5433}"
APPLY=0
[[ "${1:-}" == "--apply" ]] && APPLY=1
run() { if (( APPLY )); then echo "+ $*"; "$@"; else echo "[dry-run] $*"; fi; }
command -v semanage >/dev/null || { echo "semanage not found" >&2; exit 1; }

run semanage port -a -t postgresql_port_t -p tcp "$PORT" \
  || run semanage port -m -t postgresql_port_t -p tcp "$PORT"

# Unprivileged user domains must not connect to the database directly.
for b in allow_user_postgresql_connect postgresql_can_rsync selinuxuser_postgresql_connect_enabled; do
  if getsebool "$b" >/dev/null 2>&1; then run setsebool -P "$b" off; fi
done

run restorecon -RFv /srv/pgsql /srv/backup/pgsql /usr/local/sbin/pg-nightly-dump
