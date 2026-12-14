#!/usr/bin/env bash
# lab-02 verify.sh — read-only baseline checks against the running kernel.
# A FAIL here is a finding to explain, not a broken lab: the point of lab 02 is to
# understand WHY your distribution kernel passes or fails each check.
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

cfg_text() {
    if [[ -r /proc/config.gz ]]; then zcat /proc/config.gz
    elif [[ -r "/boot/config-$(uname -r)" ]]; then cat "/boot/config-$(uname -r)"
    elif [[ -r "/lib/modules/$(uname -r)/config" ]]; then cat "/lib/modules/$(uname -r)/config"
    fi
}
CFG="$(cfg_text || true)"
has_cfg() { grep -qx "CONFIG_$1=y" <<<"$CFG"; }
sysctl_ge() { local v; v="$(cat "/proc/sys/${1//./\/}" 2>/dev/null)" || return 1; [[ "$v" -ge "$2" ]]; }
sysctl_eq() { local v; v="$(cat "/proc/sys/${1//./\/}" 2>/dev/null)" || return 1; [[ "$v" == "$2" ]]; }

lks_check "kernel config of the running kernel is readable" test -n "$CFG"
lks_check "securityfs is mounted (/sys/kernel/security/lsm)" test -r /sys/kernel/security/lsm
lks_check "capability LSM is active" grep -q capability /sys/kernel/security/lsm
lks_check "a major MAC LSM is active (selinux|apparmor|smack|tomoyo)" \
    grep -Eq 'selinux|apparmor|smack|tomoyo' /sys/kernel/security/lsm
lks_check "lockdown LSM interface present" test -r /sys/kernel/security/lockdown
lks_check "CONFIG_STRICT_KERNEL_RWX=y"        has_cfg STRICT_KERNEL_RWX
lks_check "CONFIG_RANDOMIZE_BASE=y (KASLR)"   has_cfg RANDOMIZE_BASE
lks_check "CONFIG_VMAP_STACK=y"               has_cfg VMAP_STACK
lks_check "CONFIG_STACKPROTECTOR_STRONG=y"    has_cfg STACKPROTECTOR_STRONG
lks_check "CONFIG_HARDENED_USERCOPY=y"        has_cfg HARDENED_USERCOPY
lks_check "CONFIG_FORTIFY_SOURCE=y"           has_cfg FORTIFY_SOURCE
lks_check "CONFIG_MODULE_SIG=y"               has_cfg MODULE_SIG
lks_check "CONFIG_STRICT_DEVMEM=y"            has_cfg STRICT_DEVMEM
lks_check "kernel.kptr_restrict >= 1"         sysctl_ge kernel.kptr_restrict 1
lks_check "kernel.dmesg_restrict = 1"         sysctl_eq kernel.dmesg_restrict 1
lks_check "kernel.randomize_va_space = 2"     sysctl_eq kernel.randomize_va_space 2
lks_check "kernel.unprivileged_bpf_disabled >= 1" sysctl_ge kernel.unprivileged_bpf_disabled 1
lks_check "fs.protected_symlinks = 1"         sysctl_eq fs.protected_symlinks 1
lks_check "fs.protected_hardlinks = 1"        sysctl_eq fs.protected_hardlinks 1
lks_check "fs.suid_dumpable = 0"              sysctl_eq fs.suid_dumpable 0
lks_check "no CPU vulnerability reported as 'Vulnerable'" \
    bash -c '! grep -l "^Vulnerable" /sys/devices/system/cpu/vulnerabilities/* 2>/dev/null | grep -q .'
lks_summary
