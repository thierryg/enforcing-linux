#!/usr/bin/env bash
# Lab 19 - read-only checks: auditd running, lab rules loaded for both ABIs,
# no lost records, and events recorded for each key (run "run.sh test" first).
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

L="$(mktemp)"; S="$(mktemp)"; trap 'rm -f "$L" "$S"' EXIT
auditctl -l > "$L" 2>/dev/null || true
auditctl -s > "$S" 2>/dev/null || true

loaded()      { grep -qE -- "$1" "$L"; }
rule_count()  { [[ "$(grep -c 'lks_' "$L")" -eq 18 ]]; }
enabled()     { grep -qE '^enabled [12]$' "$S"; }
no_lost()     { grep -qE '^lost 0$' "$S"; }
has_events()  { ausearch -k "$1" -ts today >/dev/null 2>&1; }

lks_check "auditd service active"                          systemctl is-active --quiet auditd
lks_check "rules file installed in /etc/audit/rules.d"     test -f /etc/audit/rules.d/60-lks-lab19.rules
lks_check "kernel auditing enabled (1 or 2)"               enabled
lks_check "18 lab rules loaded"                            rule_count
lks_check "execve by euid 0 from auid>=1000, b64"          loaded 'arch=b64 -S execve,execveat -F euid=0 -F auid>=1000 -F auid!=(-1|unset|4294967295)'
lks_check "module syscalls, b32 rule present"              loaded 'arch=b32 -S init_module,delete_module,finit_module'
lks_check "identity watch on /etc/shadow"                  loaded '^-w /etc/shadow -p wa -k lks_identity'
lks_check "no lost audit records (auditctl -s: lost 0)"    no_lost
for k in lks_identity lks_sudoers lks_modules lks_time lks_mount lks_root_exec; do
    lks_check "ausearch finds events for $k today"         has_events "$k"
done
lks_summary
