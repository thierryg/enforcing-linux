#!/usr/bin/env bash
# lab-02 run.sh — read-only report of the running kernel's security configuration.
#
# Usage: ./run.sh [--out FILE] [--config FILE] [--dry-run] [--verbose]
#   --out FILE     also write the report to FILE (the only write this script performs;
#                  it goes to a path you choose, never to system files)
#   --config FILE  read this kernel config instead of auto-detecting it
#
# This script never changes system state, so it does not call lks_require_lab_vm.
# It is safe on any host, including production. It runs as an unprivileged user;
# a few files (for example /proc/kallsyms addresses) show more detail as root.
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

OUT=""
CONFIG=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --out)    OUT="${2:?--out needs a file}"; shift 2 ;;
        --config) CONFIG="${2:?--config needs a file}"; shift 2 ;;
        -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
        *) lks_die "unknown argument: $1" ;;
    esac
done

# Find the kernel configuration of the RUNNING kernel.
find_config() {
    if [[ -n "$CONFIG" ]]; then
        [[ -r "$CONFIG" ]] || lks_die "cannot read $CONFIG"
        printf '%s\n' "$CONFIG"; return
    fi
    if [[ -r /proc/config.gz ]]; then
        printf '/proc/config.gz\n'; return
    fi
    local f
    f="/boot/config-$(uname -r)"
    if [[ -r "$f" ]]; then
        printf '%s\n' "$f"; return
    fi
    f="/lib/modules/$(uname -r)/config"   # Arch, some Gentoo setups
    if [[ -r "$f" ]]; then
        printf '%s\n' "$f"; return
    fi
    printf '\n'
}

# cfg_get SYMBOL — prints y/m/value, "not set", or "absent".
CFG_TEXT=""
cfg_get() {
    local sym="CONFIG_$1" line
    line="$(grep -E "^(# )?${sym}[= ]" <<<"$CFG_TEXT" | head -n1 || true)"
    case "$line" in
        "")                 printf 'absent' ;;
        "# ${sym} is not set") printf 'not set' ;;
        *)                  printf '%s' "${line#*=}" ;;
    esac
}

rd() { # rd FILE — print a file's first line or a marker
    if [[ -r "$1" ]]; then
        head -n1 "$1" 2>/dev/null || printf '(unreadable)'
    elif [[ -e "$1" ]]; then
        printf '(permission denied)'
    else
        printf '(absent)'
    fi
}

section() { printf '\n=== %s ===\n' "$*"; }

report() {
    section "Kernel"
    printf 'release      : %s\n' "$(uname -r)"
    printf 'machine      : %s\n' "$(uname -m)"
    printf 'cmdline      : %s\n' "$(rd /proc/cmdline)"
    printf 'virt         : %s\n' "$(lks_virt_type)"

    local cfg
    cfg="$(find_config)"
    section "Kernel configuration source"
    if [[ -z "$cfg" ]]; then
        printf 'no config found (/proc/config.gz needs CONFIG_IKCONFIG_PROC=y)\n'
    else
        printf 'file         : %s\n' "$cfg"
        if [[ "$cfg" == *.gz ]]; then
            CFG_TEXT="$(zcat -- "$cfg")"
        else
            CFG_TEXT="$(cat -- "$cfg")"
        fi
    fi

    if [[ -n "$CFG_TEXT" ]]; then
        section "LSM build options (SPEC 4.3)"
        local s
        for s in SECURITY SECURITYFS SECURITY_SELINUX SECURITY_APPARMOR SECURITY_TOMOYO \
                 SECURITY_SMACK SECURITY_YAMA SECURITY_LOADPIN SECURITY_SAFESETID \
                 SECURITY_LOCKDOWN_LSM SECURITY_LANDLOCK BPF_LSM SECURITY_IPE \
                 LSM DEFAULT_SECURITY_APPARMOR DEFAULT_SECURITY_SELINUX; do
            printf '%-34s %s\n' "CONFIG_$s" "$(cfg_get "$s")"
        done

        section "Lockdown and module signing"
        for s in LOCK_DOWN_KERNEL_FORCE_NONE LOCK_DOWN_KERNEL_FORCE_INTEGRITY \
                 LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY LOCK_DOWN_IN_EFI_SECURE_BOOT \
                 LOCK_DOWN_IN_SECURE_BOOT MODULE_SIG MODULE_SIG_FORCE MODULE_SIG_ALL \
                 MODULE_SIG_SHA512 MODULE_SIG_HASH; do
            printf '%-40s %s\n' "CONFIG_$s" "$(cfg_get "$s")"
        done

        section "Memory and self-protection"
        for s in STRICT_KERNEL_RWX STRICT_MODULE_RWX RANDOMIZE_BASE RANDOMIZE_MEMORY \
                 VMAP_STACK STACKPROTECTOR_STRONG FORTIFY_SOURCE HARDENED_USERCOPY \
                 SLAB_FREELIST_HARDENED SLAB_FREELIST_RANDOM INIT_ON_ALLOC_DEFAULT_ON \
                 INIT_ON_FREE_DEFAULT_ON INIT_STACK_ALL_ZERO RANDOMIZE_KSTACK_OFFSET_DEFAULT \
                 LIST_HARDENED BUG_ON_DATA_CORRUPTION SCHED_STACK_END_CHECK \
                 PAGE_TABLE_ISOLATION MITIGATION_PAGE_TABLE_ISOLATION UNMAP_KERNEL_AT_EL0 \
                 SHADOW_CALL_STACK CFI_CLANG CFI KFENCE UBSAN_BOUNDS \
                 STRICT_DEVMEM IO_STRICT_DEVMEM DEVMEM PROC_KCORE KEXEC KEXEC_SIG \
                 HIBERNATION SECURITY_DMESG_RESTRICT; do
            printf '%-40s %s\n' "CONFIG_$s" "$(cfg_get "$s")"
        done

        section "Debug / test options (must be off in production)"
        for s in KASAN KMSAN KCSAN UBSAN DEBUG_LIST DEBUG_SG DEBUG_CREDENTIALS WERROR; do
            printf '%-40s %s\n' "CONFIG_$s" "$(cfg_get "$s")"
        done
    fi

    section "Active LSMs (runtime)"
    printf '/sys/kernel/security/lsm      : %s\n' "$(rd /sys/kernel/security/lsm)"
    printf '/sys/kernel/security/lockdown : %s\n' "$(rd /sys/kernel/security/lockdown)"
    printf 'SELinux enforce               : %s\n' "$(rd /sys/fs/selinux/enforce)"
    printf 'AppArmor enabled              : %s\n' "$(rd /sys/module/apparmor/parameters/enabled)"
    printf 'TOMOYO policy dir             : %s\n' \
        "$( [[ -d /sys/kernel/security/tomoyo ]] && echo present || echo absent)"
    printf 'Landlock ABI (needs a probe)  : see lab text\n'

    section "CPU vulnerabilities (/sys/devices/system/cpu/vulnerabilities)"
    local f
    if [[ -d /sys/devices/system/cpu/vulnerabilities ]]; then
        for f in /sys/devices/system/cpu/vulnerabilities/*; do
            printf '%-28s %s\n' "$(basename "$f")" "$(rd "$f")"
        done
    else
        printf '(absent: kernel built without CONFIG_GENERIC_CPU_VULNERABILITIES)\n'
    fi

    section "Security-relevant sysctls"
    local k p
    for k in kernel.kptr_restrict kernel.dmesg_restrict kernel.perf_event_paranoid \
             kernel.yama.ptrace_scope kernel.unprivileged_bpf_disabled \
             net.core.bpf_jit_harden kernel.kexec_load_disabled kernel.modules_disabled \
             kernel.randomize_va_space kernel.sysrq kernel.unprivileged_userns_clone \
             user.max_user_namespaces kernel.apparmor_restrict_unprivileged_userns \
             kernel.io_uring_disabled fs.protected_symlinks fs.protected_hardlinks \
             fs.protected_fifos fs.protected_regular fs.suid_dumpable vm.mmap_min_addr \
             vm.unprivileged_userfaultfd dev.tty.ldisc_autoload dev.tty.legacy_tiocsti; do
        p="/proc/sys/${k//./\/}"
        printf '%-46s %s\n' "$k" "$(rd "$p")"
    done

    section "Module and kernel-image state"
    printf 'tainted                       : %s\n' "$(rd /proc/sys/kernel/tainted)"
    printf 'modules loaded                : %s\n' \
        "$( [[ -r /proc/modules ]] && wc -l </proc/modules || echo '?')"
    printf 'module sig_enforce            : %s\n' "$(rd /sys/module/module/parameters/sig_enforce)"
    printf 'Secure Boot (mokutil)         : %s\n' \
        "$(command -v mokutil >/dev/null 2>&1 && mokutil --sb-state 2>/dev/null | head -n1 || echo 'mokutil not installed')"
}

if [[ -n "$OUT" ]]; then
    report | tee -- "$OUT"
    lks_log "report written to $OUT"
else
    report
fi
