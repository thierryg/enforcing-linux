#!/usr/bin/env bash
# Lab 08 - kernel lockdown: read the state, probe what it blocks with safe
# commands, raise it at run time, show that it cannot be lowered.  [LAB ONLY]
#
# Usage: sudo ./run.sh [--dry-run] [--i-am-in-a-lab-vm] <step> [arg]
#   inspect          read-only: lockdown state, Secure Boot, config, boot log
#   probe            safe, read-only probes of interfaces lockdown restricts
#   lower            try to write "none" (expected: Operation not permitted)
#   raise            write "confidentiality" - IRREVERSIBLE until reboot
#   bootparam LEVEL  add lockdown=integrity|confidentiality (VMs without
#                    Secure Boot), or "remove"; takes effect at next boot
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

LOCKDOWN=/sys/kernel/security/lockdown
GRUB_DROPIN=/etc/default/grub.d/99-lks-lab08.cfg
STEP="${1:-}"; ARG="${2:-}"

usage() { sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 2; }
[[ -n "$STEP" ]] || usage

show() { printf '\n$ %s\n' "$*"; "$@" 2>&1 || true; }
try() {   # try DESCRIPTION CMD... : run a read-only probe, print allowed/blocked
    local desc="$1" out; shift
    if out="$("$@" 2>&1 >/dev/null)"; then
        printf '  %-44s allowed\n' "$desc"
    else
        printf '  %-44s BLOCKED: %s\n' "$desc" "$(head -n1 <<<"$out")"
    fi
}

step_inspect() {
    show cat "$LOCKDOWN"
    show mokutil --sb-state
    show cat /proc/cmdline
    show sh -c "grep -E '^(# )?CONFIG_(SECURITY_LOCKDOWN_LSM|SECURITY_LOCKDOWN_LSM_EARLY|LOCK_DOWN_[A-Z_]+|MODULE_SIG_FORCE|KEXEC_SIG|KEXEC_SIG_FORCE|DEVMEM|STRICT_DEVMEM)( |=)' /boot/config-\$(uname -r)"
    show sh -c 'dmesg | grep -iE "locked down|lockdown" | head -n 5'
    show cat /sys/module/module/parameters/sig_enforce
}

step_probe() {
    lks_need_root
    [[ "$LKS_DRY_RUN" == 1 ]] && { echo "[dry-run] read-only probes (dd /dev/mem, /dev/port, /proc/kcore, tracefs, /sys/power/disk, kexec_load)"; return 0; }
    echo "lockdown: $(cat "$LOCKDOWN")"
    echo "integrity-level reasons (blocked in integrity AND confidentiality):"
    try "read 1 byte of /dev/mem (LOCKDOWN_DEV_MEM)"   dd if=/dev/mem of=/dev/null bs=1 count=1
    try "read 1 byte of /dev/port (LOCKDOWN_DEV_MEM)"  dd if=/dev/port of=/dev/null bs=1 count=1
    printf '  %-44s %s\n' "hibernation (/sys/power/disk)" "$(cat /sys/power/disk 2>&1)"
    if command -v kexec >/dev/null 2>&1; then
        # load only (never executed), with the legacy kexec_load syscall (-c)
        local initrd; initrd="/boot/initrd.img-$(uname -r)"               # Debian/Ubuntu
        [[ -e "$initrd" ]] || initrd="/boot/initramfs-$(uname -r).img"    # Fedora/Rocky
        try "kexec_load of the running kernel (LOCKDOWN_KEXEC)" \
            kexec -l -c "/boot/vmlinuz-$(uname -r)" --initrd="$initrd" --reuse-cmdline
        kexec -u 2>/dev/null || true
    else
        printf '  %-44s skipped (kexec-tools not installed)\n' "kexec_load"
    fi
    echo "confidentiality-level reasons (allowed in integrity, blocked in confidentiality):"
    try "read 1 byte of /proc/kcore (LOCKDOWN_KCORE)"  dd if=/proc/kcore of=/dev/null bs=1 count=1
    # LOCKDOWN_TRACEFS is checked when tracefs files are CREATED (boot time),
    # so only a boot-time confidentiality lockdown empties the directory.
    printf '  %-44s %s entries\n' "tracefs files (LOCKDOWN_TRACEFS, at creation)" \
        "$(find /sys/kernel/tracing -maxdepth 1 2>/dev/null | tail -n +2 | wc -l)"
    echo "kernel log:"
    dmesg | grep 'Lockdown:' | tail -n 6 || true
}

step_lower() {
    lks_require_lab_vm
    lks_need_root
    lks_log "attempting to lower lockdown to 'none' (expected to fail with EPERM)"
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        printf '[dry-run] echo none > %s\n' "$LOCKDOWN"; return 0
    fi
    if echo none > "$LOCKDOWN" 2>/dev/null; then
        lks_warn "write accepted: lockdown was already 'none'"
    else
        echo "write 'none' -> refused (Operation not permitted); state: $(cat "$LOCKDOWN")"
    fi
}

step_raise() {
    lks_require_lab_vm
    lks_need_root
    lks_warn "raising lockdown to confidentiality: there is NO way back until reboot"
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        printf '[dry-run] echo confidentiality > %s\n' "$LOCKDOWN"; return 0
    fi
    echo confidentiality > "$LOCKDOWN"
    echo "state: $(cat "$LOCKDOWN")"
    dmesg | grep 'Kernel is locked down from' | tail -n 1 || true
    step_probe
}

step_bootparam() {
    lks_require_lab_vm
    lks_need_root
    case "$ARG" in
        integrity|confidentiality)
            if command -v grubby >/dev/null 2>&1; then
                lks_run grubby --update-kernel=ALL --remove-args=lockdown
                lks_run grubby --update-kernel=ALL --args="lockdown=$ARG"
            else
                if [[ "$LKS_DRY_RUN" == 1 ]]; then
                    printf '[dry-run] write %s with lockdown=%s\n' "$GRUB_DROPIN" "$ARG"
                else
                    install -d -m 0755 /etc/default/grub.d
                    # shellcheck disable=SC2016  # expanded later by grub-mkconfig
                    printf '# LKS lab 08 - removed by cleanup.sh\nGRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT lockdown=%s"\n' "$ARG" > "$GRUB_DROPIN"
                fi
                lks_run update-grub
            fi ;;
        remove)
            if command -v grubby >/dev/null 2>&1; then
                lks_run grubby --update-kernel=ALL --remove-args=lockdown
            else
                lks_run rm -f "$GRUB_DROPIN"
                lks_run update-grub
            fi ;;
        *) usage ;;
    esac
    lks_log "reboot, then: cat $LOCKDOWN"
}

case "$STEP" in
    inspect)   step_inspect ;;
    probe)     step_probe ;;
    lower)     step_lower ;;
    raise)     step_raise ;;
    bootparam) step_bootparam ;;
    *)         usage ;;
esac
