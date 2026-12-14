#!/usr/bin/env bash
# Lab 05 - read-only verification of the AppArmor configuration.
# Usage: sudo ./verify.sh   (aa-status needs root)
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

lks_detect_distro

enabled()      { [[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" == Y ]]; }
in_lsm_list()  { tr ',' '\n' < /sys/kernel/security/lsm | grep -qx apparmor; }
no_disable()   { ! grep -qE '(^| )apparmor=0( |$)' /proc/cmdline; }
loaded()       { aa-status --enabled 2>/dev/null; }
some_enforce() { [[ "$(aa-status --enforced 2>/dev/null || echo 0)" -gt 0 ]]; }
demo_enforce() { grep -q '^lab05-cat (enforce)' /sys/kernel/security/apparmor/profiles; }
demo_blocks()  { [[ -x /usr/local/bin/lab05-cat ]] && ! /usr/local/bin/lab05-cat /etc/debian_version >/dev/null 2>&1; }
demo_allows()  { /usr/local/bin/lab05-cat /etc/hostname >/dev/null 2>&1; }
userns_restr() { [[ "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null)" == 1 ]]; }

lks_check "AppArmor enabled (/sys/module/apparmor/parameters/enabled = Y)" enabled
lks_check "apparmor is in /sys/kernel/security/lsm"                       in_lsm_list
lks_check "no apparmor=0 on the kernel command line"                      no_disable
lks_check "aa-status --enabled succeeds"                                  loaded
lks_check "at least one profile in enforce mode"                          some_enforce
lks_check "demo profile lab05-cat is in enforce mode"                     demo_enforce
lks_check "demo profile allows /etc/hostname"                             demo_allows
lks_check "demo profile blocks /etc/debian_version"                       demo_blocks
if [[ "$LKS_DISTRO_ID" == ubuntu ]]; then
    lks_check "Ubuntu: kernel.apparmor_restrict_unprivileged_userns = 1"  userns_restr
fi
lks_summary
