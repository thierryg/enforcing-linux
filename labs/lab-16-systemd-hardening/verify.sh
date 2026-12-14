#!/usr/bin/env bash
# Lab 16 - read-only checks of the hardened lks-demo.service.
# Usage: sudo ./verify.sh [MAX_EXPOSURE]   (default 3.0; root reads /proc/PID)
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

UNIT=lks-demo.service
MAX="${1:-3.0}"
PID="$(systemctl show -p MainPID --value "$UNIT" 2>/dev/null || echo 0)"
st() { grep -E "^$1:" "/proc/$PID/status" | awk '{print $2}'; }

active()      { systemctl is-active --quiet "$UNIT"; }
dropin()      { systemctl show -p DropInPaths --value "$UNIT" | grep -q 50-lks-hardening.conf; }
answers()     { curl -fsS --max-time 2 http://127.0.0.1:8016/ | grep -q 'lab 16 OK'; }
exposure_ok() { local e; e="$(systemd-analyze security --no-pager "$UNIT" | tail -n1 | grep -oE '[0-9]+\.[0-9]+')"
                awk -v e="$e" -v m="$MAX" 'BEGIN { exit !(e <= m) }'; }
not_root()    { [[ "$(st Uid)" != 0 ]]; }
nnp()         { [[ "$(st NoNewPrivs)" == 1 ]]; }
seccomp()     { [[ "$(st Seccomp)" == 2 ]]; }
no_caps()     { [[ "$(st CapEff)" == 0000000000000000 && "$(st CapBnd)" == 0000000000000000 ]]; }
own_mntns()   { [[ "$(readlink "/proc/$PID/ns/mnt")" != "$(readlink /proc/1/ns/mnt)" ]]; }
own_userns()  { [[ "$(readlink "/proc/$PID/ns/user")" != "$(readlink /proc/1/ns/user)" ]]; }
prop()        { [[ "$(systemctl show -p "$1" --value "$UNIT")" == "$2" ]]; }

lks_check "$UNIT is active"                                   active
lks_check "hardening drop-in is loaded"                        dropin
lks_check "service still serves http://127.0.0.1:8016/"        answers
lks_check "overall exposure <= $MAX"                           exposure_ok
lks_check "main process does not run as root"                  not_root
lks_check "NoNewPrivs: 1"                                      nnp
lks_check "Seccomp: 2 (filter mode)"                           seccomp
lks_check "no effective or bounding capabilities"              no_caps
lks_check "private mount namespace"                            own_mntns
lks_check "private user namespace (PrivateUsers=yes)"          own_userns
lks_check "ProtectSystem=strict"                               prop ProtectSystem strict
lks_check "MemoryDenyWriteExecute=yes"                         prop MemoryDenyWriteExecute yes
lks_check "SystemCallArchitectures=native"                     prop SystemCallArchitectures native
lks_summary
