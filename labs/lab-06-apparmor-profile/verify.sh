#!/usr/bin/env bash
# Lab 06 - read-only verification of the hand-written lab06-fetch profile.
# Usage: sudo ./verify.sh
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

BIN=/usr/local/bin/lab06-fetch
PROFILE=/etc/apparmor.d/usr.local.bin.lab06-fetch
OUT=""

run_once()    { OUT="$("$BIN" 2>&1 || true)"; }
parses()      { apparmor_parser -Q -K "$PROFILE"; }
enforced()    { grep -q '^lab06-fetch (enforce)' /sys/kernel/security/apparmor/profiles; }
has_rule()    { grep -Eq "$1" "$PROFILE"; }
line_is()     { grep -E "^$1 " <<<"$OUT" | grep -q "$2"; }

[[ -x "$BIN" ]] && run_once
lks_check "profile file parses (apparmor_parser -Q -K)"     parses
lks_check "profile lab06-fetch is loaded in enforce mode"   enforced
lks_check "profile includes abstractions/base"              has_rule 'include <abstractions/base>'
lks_check "profile has an audit deny rule for /etc/shadow"  has_rule '^\s*audit deny /etc/shadow r,'
lks_check "profile allows only stream sockets"              has_rule '^\s*network inet stream,'
lks_check "conf read: OK"                                   line_is conf OK
lks_check "TCP connect: OK"                                 line_is connect OK
lks_check "UDP socket: DENIED"                              line_is udp DENIED
lks_check "/etc/shadow probe: DENIED"                       line_is 'probe +/etc/shadow' DENIED
lks_check "exec /bin/sh: DENIED"                            line_is exec DENIED
lks_check "report written: OK"                              line_is report OK
lks_summary
