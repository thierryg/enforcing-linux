#!/usr/bin/env bash
# lab-01 verify.sh — read-only. Checks that every request in the lab fragments is
# present in a kernel config, then (for the running kernel) checks runtime effects.
#
# Usage: ./verify.sh                    # running kernel: /boot/config-$(uname -r) + runtime checks
#        ./verify.sh --config FILE      # any .config (used by run.sh --step config)
#        ./verify.sh --khc              # also run kernel-hardening-checker if installed
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

LAB_DIR="$(dirname "$(readlink -f "$0")")"
CONFIG=""
KHC=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --config) CONFIG="${2:?}"; shift 2 ;;
        --khc)    KHC=1; shift ;;
        *) lks_die "unknown argument: $1" ;;
    esac
done
RUNNING=0
if [[ -z "$CONFIG" ]]; then
    RUNNING=1
    CONFIG="/boot/config-$(uname -r)"
    [[ -r "$CONFIG" ]] || { [[ -r /proc/config.gz ]] && CONFIG=/proc/config.gz; }
fi
[[ -r "$CONFIG" ]] || lks_die "cannot read kernel config $CONFIG"

case "$(uname -m)" in
    x86_64)  ARCH_FRAG="$LAB_DIR/hardening-x86_64.config" ;;
    aarch64) ARCH_FRAG="$LAB_DIR/hardening-arm64.config" ;;
    *)       ARCH_FRAG="" ;;
esac
if [[ "$CONFIG" == *.gz ]]; then CFG="$(zcat -- "$CONFIG")"; else CFG="$(cat -- "$CONFIG")"; fi

is_set_to()  { grep -qxF -- "$1" <<<"$CFG"; }
is_not_set() { ! grep -qE -- "^$1=(y|m)$" <<<"$CFG"; }
is_lab_kernel() { [[ "$(uname -r)" == *-lab01 ]]; }
no_kcore()      { [[ ! -e /proc/kcore ]]; }
bpf_unpriv_off() { [[ "$(cat /proc/sys/kernel/unprivileged_bpf_disabled)" -ge 1 ]]; }

printf '== Fragment requests vs %s\n' "$CONFIG"
for frag in "$LAB_DIR/hardening-lab.config" ${ARCH_FRAG:+"$ARCH_FRAG"}; do
    while IFS= read -r line; do
        case "$line" in
            CONFIG_*=*)
                lks_check "$line" is_set_to "$line" ;;
            "# CONFIG_"*" is not set")
                sym="${line#\# }"; sym="${sym%% *}"
                lks_check "$sym not enabled" is_not_set "$sym" ;;
        esac
    done <"$frag"
done

if [[ "$RUNNING" == 1 ]]; then
    printf '\n== Runtime effects of the running kernel (%s)\n' "$(uname -r)"
    lks_check "running kernel is the lab build (*-lab01)" is_lab_kernel
    lks_check "module signature enforcement is on (sig_enforce=Y)" \
        grep -qx Y /sys/module/module/parameters/sig_enforce
    lks_check "/proc/kcore does not exist (PROC_KCORE off)" no_kcore
    lks_check "lockdown LSM is active" grep -q lockdown /sys/kernel/security/lsm
    # mm/mm_init.c prints "mem auto-init: stack:..., heap alloc:on, heap free:on" at boot.
    # Reading the kernel log needs root when dmesg_restrict=1.
    lks_check "boot log reports heap alloc:on, heap free:on (run as root)" \
        bash -c 'dmesg 2>/dev/null | grep -q "heap alloc:on, heap free:on"'
    lks_check "unprivileged BPF disabled by default (sysctl >= 1)" \
        bpf_unpriv_off
fi

if [[ "$KHC" == 1 ]]; then
    if command -v kernel-hardening-checker >/dev/null 2>&1; then
        printf '\n== kernel-hardening-checker (informational, does not affect the exit status)\n'
        args=(-c "$CONFIG")
        [[ "$RUNNING" == 1 ]] && args+=(-l /proc/cmdline)
        kernel-hardening-checker "${args[@]}" -m show_fail | tail -n 25 || true
    else
        lks_warn "kernel-hardening-checker not installed (see README section 3)"
    fi
fi
lks_summary
