#!/usr/bin/env bash
# Lab 08 - read-only verification of kernel lockdown.
# Usage: sudo ./verify.sh   (the /dev/mem probe needs root)
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

LOCKDOWN=/sys/kernel/security/lockdown
[[ "$(id -u)" -eq 0 ]] || lks_warn "not root: the /dev/mem and lower-lockdown probes are then refused by DAC, not by lockdown"

lsm_active()   { tr ',' '\n' < /sys/kernel/security/lsm | grep -qx lockdown; }
iface()        { [[ -r "$LOCKDOWN" ]]; }
level_on()     { grep -qE '\[(integrity|confidentiality)\]' "$LOCKDOWN"; }
sb_on()        { mokutil --sb-state 2>/dev/null | grep -q 'SecureBoot enabled'; }
devmem_shut()  { ! dd if=/dev/mem of=/dev/null bs=1 count=1 2>/dev/null; }
no_hibernate() { ! grep -q '\[platform\]\|\[shutdown\]\|\[reboot\]' /sys/power/disk 2>/dev/null; }
# Writing "none" never changes state: lock_kernel_down() returns -EPERM for any
# level <= the current one, so this probe is safe in a read-only script.
cant_lower()   { ! sh -c "echo none > $LOCKDOWN" 2>/dev/null; }
logged()       { dmesg 2>/dev/null | grep -q 'Kernel is locked down from'; }

lks_check "lockdown LSM is in /sys/kernel/security/lsm"       lsm_active
lks_check "$LOCKDOWN is readable"                             iface
lks_check "lockdown level is integrity or confidentiality"    level_on
lks_check "UEFI Secure Boot is enabled (mokutil --sb-state)"  sb_on
lks_check "/dev/mem cannot be read"                           devmem_shut
lks_check "hibernation is disabled (/sys/power/disk)"         no_hibernate
lks_check "lockdown cannot be lowered to 'none'"              cant_lower
lks_check "kernel logged 'Kernel is locked down from ...'"    logged
lks_summary
