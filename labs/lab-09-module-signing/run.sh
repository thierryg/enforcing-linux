#!/usr/bin/env bash
# Lab 09 - sign an out-of-tree module with a Machine Owner Key (MOK).  [LAB ONLY]
#
# Usage: sudo ./run.sh [--dry-run] [--i-am-in-a-lab-vm] <step>
#   prepare  build the module, create the MOK, sign a copy, queue the MOK
#            for enrollment (mokutil --import asks for a one-time password)
#            -> then reboot and enroll the key in MokManager (README 7.3)
#   test     after enrollment: try the unsigned and the signed module
#   enforce  non-Secure-Boot VMs only: add module.sig_enforce=1 to the
#            kernel command line (takes effect at the next boot)
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

LAB_DIR="$(dirname "$(readlink -f "$0")")"
SRC="$LAB_DIR/src"
KDIR="${KDIR:-/lib/modules/$(uname -r)/build}"
KEYDIR="${LKS_LAB09_KEYDIR:-/root/lks-lab09}"   # private key never leaves root's home
MOD=lab09_hello
STEP="${1:-}"

usage() { sed -n '3,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ -n "$STEP" ]] || usage

lks_require_lab_vm      # before ANY state change
lks_need_root

# Pick the signing tool: Ubuntu ships kmodsign (package sbsigntool); every
# distribution ships scripts/sign-file in its kernel headers / kbuild package.
signer() {
    if command -v kmodsign >/dev/null 2>&1; then
        echo kmodsign
    elif [[ -x "$KDIR/scripts/sign-file" ]]; then
        echo "$KDIR/scripts/sign-file"
    else
        lks_die "neither kmodsign nor $KDIR/scripts/sign-file found (install the kernel headers)"
    fi
}

step_prepare() {
    lks_need_cmd make openssl mokutil modinfo
    lks_log "1/4 build the trivial module"
    lks_run make -C "$SRC"
    lks_run cp -f "$SRC/$MOD.ko" "$SRC/$MOD-unsigned.ko"

    lks_log "2/4 create the MOK key pair in $KEYDIR (mode 0700)"
    if [[ -e "$KEYDIR/MOK.priv" ]]; then
        lks_log "    key already exists, reusing it"
    else
        lks_run install -d -m 0700 "$KEYDIR"
        lks_run openssl req -new -x509 -nodes -utf8 -sha256 -days 3650 -batch \
            -config "$SRC/mok.genkey" -outform DER \
            -out "$KEYDIR/MOK.der" -keyout "$KEYDIR/MOK.priv"
        lks_run chmod 0600 "$KEYDIR/MOK.priv"
    fi

    lks_log "3/4 sign a copy of the module (sha512, appended PKCS#7)"
    local tool; tool="$(signer)"
    lks_run cp -f "$SRC/$MOD.ko" "$SRC/$MOD-signed.ko"
    lks_run "$tool" sha512 "$KEYDIR/MOK.priv" "$KEYDIR/MOK.der" "$SRC/$MOD-signed.ko"
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        printf 'signer: %s\nsig_id: %s\nsig_hashalgo: %s\n' \
            "$(modinfo -F signer "$SRC/$MOD-signed.ko")" \
            "$(modinfo -F sig_id "$SRC/$MOD-signed.ko")" \
            "$(modinfo -F sig_hashalgo "$SRC/$MOD-signed.ko")"
    fi

    lks_log "4/4 queue the public key for enrollment (you will choose a one-time password)"
    lks_run mokutil --import "$KEYDIR/MOK.der"
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        mokutil --list-new | grep -E 'Subject:|SHA1 Fingerprint' || true
    fi
    lks_log "now REBOOT, choose 'Enroll MOK' in MokManager, enter the password, then run: sudo $0 test"
}

try_insmod() {   # try_insmod FILE -> prints result, never fails the script
    local f="$1" out
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        printf '[dry-run] insmod %s\n' "$f"; return 0
    fi
    if out="$(insmod "$f" 2>&1)"; then
        echo "    insmod $(basename "$f"): loaded"
        rmmod "$MOD"
    else
        echo "    insmod $(basename "$f"): REFUSED: $out"
    fi
}

step_test() {
    lks_need_cmd mokutil modinfo insmod rmmod
    [[ "$LKS_DRY_RUN" == 1 || -e "$SRC/$MOD-signed.ko" ]] || lks_die "run '$0 prepare' first"
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        echo "Secure Boot : $(mokutil --sb-state 2>&1 | head -n1)"
        echo "Lockdown    : $(cat /sys/kernel/security/lockdown 2>/dev/null || echo n/a)"
        echo "sig_enforce : $(cat /sys/module/module/parameters/sig_enforce 2>/dev/null || echo n/a)"
        echo "MOK state   : $(mokutil --test-key "$KEYDIR/MOK.der" 2>&1 | head -n1)"
        echo "tainted     : $(cat /proc/sys/kernel/tainted) (before)"
    fi
    lks_log "unsigned module (expected: refused when sig_enforce=Y or lockdown is active)"
    try_insmod "$SRC/$MOD-unsigned.ko"
    lks_log "signed module (expected: loaded once the MOK is enrolled)"
    try_insmod "$SRC/$MOD-signed.ko"
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        echo "tainted     : $(cat /proc/sys/kernel/tainted) (after)"
        dmesg | grep -E "$MOD|Lockdown|module verification|Loading of" | tail -n 6 || true
    fi
}

step_enforce() {
    lks_detect_distro
    if command -v grubby >/dev/null 2>&1; then       # Fedora, RHEL, Rocky
        lks_run grubby --update-kernel=ALL --args=module.sig_enforce=1
    elif [[ -f /etc/default/grub ]]; then            # Debian, Ubuntu
        lks_backup /etc/default/grub
        lks_run sed -i -E \
            's/^(GRUB_CMDLINE_LINUX_DEFAULT="[^"]*)"/\1 module.sig_enforce=1"/' /etc/default/grub
        if command -v update-grub >/dev/null 2>&1; then
            lks_run update-grub
        else
            lks_run grub2-mkconfig -o /boot/grub2/grub.cfg
        fi
    else
        lks_die "unknown boot loader setup on $LKS_DISTRO_ID: add module.sig_enforce=1 by hand"
    fi
    lks_log "reboot, then check: cat /sys/module/module/parameters/sig_enforce  (expect Y)"
}

case "$STEP" in
    prepare) step_prepare ;;
    test)    step_test ;;
    enforce) step_enforce ;;
    *)       usage ;;
esac
