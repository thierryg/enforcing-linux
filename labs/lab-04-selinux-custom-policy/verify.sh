#!/usr/bin/env bash
# Lab 04 - read-only verification of the custom policy module.
# Usage: sudo ./verify.sh
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

PORT=9404

enforcing()   { [[ "$(getenforce 2>/dev/null)" == Enforcing ]]; }
mod_loaded()  { semodule -l 2>/dev/null | grep -qw lab04d; }
not_perm()    { command -v semanage >/dev/null && ! semanage permissive -l 2>/dev/null | grep -qw lab04d_t; }
exec_label()  { [[ "$(stat -c %C /usr/local/sbin/lab04d 2>/dev/null)" == *:lab04d_exec_t:* ]]; }
port_label()  { semanage port -l 2>/dev/null | grep -E '^lab04d_port_t' | grep -qw "$PORT"; }
# shellcheck disable=SC2009  # the SELinux context column (-Z) is the point
in_domain()   { ps -eZ | grep -v grep | grep -q 'lab04d_t.*lab04d'; }
answers()     { exec 3<>"/dev/tcp/127.0.0.1/$PORT" && [[ "$(head -n1 <&3)" == ok ]]; }
log_written() { [[ -s /var/log/lab04d/lab04d.log ]]; }
no_shadow()   { command -v sesearch >/dev/null && [[ -z "$(sesearch -A -s lab04d_t -t shadow_t 2>/dev/null)" ]]; }
shadow_refused() { [[ -f /var/log/lab04d/lab04d.log ]] && ! grep -q 'OPENED' /var/log/lab04d/lab04d.log; }

lks_check "SELinux is enforcing"                                  enforcing
lks_check "module lab04d is loaded (semodule -l)"                 mod_loaded
lks_check "lab04d_t is not a permissive domain"                   not_perm
lks_check "/usr/local/sbin/lab04d is lab04d_exec_t"               exec_label
lks_check "tcp/$PORT is lab04d_port_t"                            port_label
lks_check "daemon runs in lab04d_t (init_daemon_domain transition)" in_domain
lks_check "daemon answers on 127.0.0.1:$PORT"                     answers
lks_check "log file written (STEP2 rules loaded)"                 log_written
lks_check "policy grants lab04d_t nothing on shadow_t"            no_shadow
lks_check "daemon never managed to open /etc/shadow"              shadow_refused
lks_summary
