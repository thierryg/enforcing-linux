#!/usr/bin/env bash
# Lab 07 - read-only verification of TOMOYO and the lab07-cat domain.
# Usage: sudo ./verify.sh
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

BIN=/usr/local/bin/lab07-cat
DOMAIN="<kernel> $BIN"
TSEC=/sys/kernel/security/tomoyo

builtin()     { grep -q '^CONFIG_SECURITY_TOMOYO=y' "/boot/config-$(uname -r)"; }
in_lsm()      { tr ',' '\n' < /sys/kernel/security/lsm | grep -qx tomoyo; }
aa_too()      { tr ',' '\n' < /sys/kernel/security/lsm | grep -qx apparmor; }
loader()      { [[ -x /sbin/tomoyo-init ]]; }
loaded()      { grep -q '^PROFILE_VERSION=' "$TSEC/profile"; }
boot_msg()    { dmesg 2>/dev/null | grep -q 'TOMOYO: 2.6.0'; }
domain_cfg()  { sed -n "\|^$DOMAIN\$|,/^<kernel>/p" "$TSEC/domain_policy" | grep -q '^use_profile 3$'; }
acl_learned() { sed -n "\|^$DOMAIN\$|,/^<kernel>/p" "$TSEC/domain_policy" | grep -q '^file read /etc/hostname$'; }
allows()      { "$BIN" /etc/hostname >/dev/null 2>&1; }
blocks()      { [[ -x "$BIN" ]] && ! "$BIN" /etc/debian_version >/dev/null 2>&1; }
saved()       { grep -qxF "$DOMAIN" /etc/tomoyo/domain_policy.conf; }

lks_check "CONFIG_SECURITY_TOMOYO=y in the running kernel's config"  builtin
lks_check "tomoyo is in /sys/kernel/security/lsm"                    in_lsm
lks_check "apparmor is active at the same time (stacking)"           aa_too
lks_check "policy loader /sbin/tomoyo-init is installed"             loader
lks_check "policy loaded (PROFILE_VERSION in $TSEC/profile)"         loaded
lks_check "kernel logged 'TOMOYO: 2.6.0' (policy activated at boot)" boot_msg
lks_check "domain '$DOMAIN' uses profile 3 (enforcing)"              domain_cfg
lks_check "learned ACL 'file read /etc/hostname' present"            acl_learned
lks_check "enforcing: /etc/hostname still readable"                  allows
lks_check "enforcing: /etc/debian_version refused"                   blocks
lks_check "domain saved to /etc/tomoyo/domain_policy.conf"           saved
lks_summary
