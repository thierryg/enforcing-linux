#!/usr/bin/env bash
# Lab 09 - undo the lab: unload the module, schedule MOK deletion, revert
# module.sig_enforce, remove build output. The private key is deleted only
# with --delete-key.  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm] [--delete-key]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
KEYDIR="${LKS_LAB09_KEYDIR:-/root/lks-lab09}"
MOD=lab09_hello
DELETE_KEY=0
[[ "${1:-}" == --delete-key ]] && DELETE_KEY=1

lks_require_lab_vm
lks_need_root

if [[ "$LKS_DRY_RUN" == 1 ]] || grep -q "^$MOD " /proc/modules; then
    lks_run rmmod "$MOD"
fi
if [[ "$LKS_DRY_RUN" == 1 ]] || { [[ -e "$KEYDIR/MOK.der" ]] && \
        mokutil --test-key "$KEYDIR/MOK.der" 2>&1 | grep -q 'already enrolled'; }; then
    lks_log "scheduling MOK deletion (confirm in MokManager at next boot)"
    lks_run mokutil --delete "$KEYDIR/MOK.der"
fi
if command -v grubby >/dev/null 2>&1; then
    lks_run grubby --update-kernel=ALL --remove-args=module.sig_enforce=1
elif [[ -e /etc/default/grub.lks-bak ]]; then
    lks_restore /etc/default/grub
    if command -v update-grub >/dev/null 2>&1; then lks_run update-grub
    else lks_run grub2-mkconfig -o /boot/grub2/grub.cfg; fi
fi
lks_run make -C "$SRC" clean
lks_run rm -f "$SRC/$MOD-signed.ko" "$SRC/$MOD-unsigned.ko"
if [[ "$DELETE_KEY" == 1 ]]; then
    lks_run rm -rf -- "$KEYDIR"
else
    lks_log "kept $KEYDIR (pass --delete-key to remove the private key)"
fi
lks_log "cleanup complete; reboot to finish MOK deletion"
