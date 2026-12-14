#!/usr/bin/env bash
# Lab 14 - read-only checks: kernel seccomp support, hardened binaries, and
# that both self-tests pass (they only filter their own forked children).
# Runs as any user; no root needed.
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
CFG="/boot/config-$(uname -r)"

cfg_on()       { grep -q "^$1=y" "$CFG" 2>/dev/null || zgrep -q "^$1=y" /proc/config.gz 2>/dev/null; }
has_action()   { grep -qw "$1" /proc/sys/kernel/seccomp/actions_avail; }
logs_action()  { grep -qw "$1" /proc/sys/kernel/seccomp/actions_logged; }
pie()          { readelf -d "$1" | grep -q 'FLAGS_1.*PIE'; }
now()          { readelf -d "$1" | grep -q 'BIND_NOW'; }
selftest()     { "$1" | grep -qE '^([0-9]+)/\1 scenarios passed'; }
self_status()  { grep -qE '^Seccomp:[[:space:]]+0' /proc/self/status; }

lks_check "CONFIG_SECCOMP_FILTER=y"                          cfg_on CONFIG_SECCOMP_FILTER
lks_check "kernel offers kill_process"                       has_action kill_process
lks_check "kernel offers user_notif"                         has_action user_notif
lks_check "kill_process verdicts are logged"                 logs_action kill_process
lks_check "this verify shell is not itself filtered"         self_status
lks_check "seccomp_raw is PIE"                               pie "$SRC/seccomp_raw"
lks_check "seccomp_raw has full RELRO (BIND_NOW)"            now "$SRC/seccomp_raw"
lks_check "seccomp_raw self-test passes"                     selftest "$SRC/seccomp_raw"
if [[ -x "$SRC/seccomp_libseccomp" ]]; then
    lks_check "seccomp_libseccomp self-test passes"          selftest "$SRC/seccomp_libseccomp"
else
    lks_warn "seccomp_libseccomp not built: libseccomp check skipped"
fi
lks_summary
