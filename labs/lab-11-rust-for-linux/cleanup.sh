#!/usr/bin/env bash
# Lab 11 - unload lab modules, remove build output, restore the .rs file.
# The installed lab kernel is removed only with --remove-kernel.  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm] [--remove-kernel]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

LAB_DIR="$(dirname "$(readlink -f "$0")")"
SRC="$LAB_DIR/src"
KVER="${KVER:-6.18}"
WORK="${WORK:-${SUDO_USER:+/home/$SUDO_USER}/lks-lab11}"

lks_require_lab_vm
lks_need_root
for m in rust_lab11 rust_misc_device rust_minimal; do
    if [[ "$LKS_DRY_RUN" == 1 ]] || grep -q "^$m " /proc/modules; then
        lks_run rmmod "$m"
    fi
done
if [[ -d "/lib/modules/$(uname -r)/build" ]]; then
    lks_run make -C "$SRC" KDIR="/lib/modules/$(uname -r)/build" clean
fi
lks_run rm -f "$SRC/test_rust_misc"
# Undo the 6.12 'author:' rewrite done by run.sh oot.
lks_run sed -i -E 's/^    author: "(.*)",/    authors: ["\1"],/' "$SRC/rust_lab11.rs"
if [[ "${1:-}" == --remove-kernel ]]; then
    [[ "$(uname -r)" != "$KVER"* ]] || lks_die "boot the distribution kernel before removing the lab kernel"
    for d in /lib/modules/"$KVER"*; do
        [[ -d "$d" ]] || continue
        lks_run rm -rf -- "$d"
        lks_run rm -f -- "/boot/vmlinuz-${d##*/}" "/boot/initrd.img-${d##*/}" \
            "/boot/initramfs-${d##*/}.img" "/boot/System.map-${d##*/}" "/boot/config-${d##*/}"
    done
    if command -v update-grub >/dev/null 2>&1; then lks_run update-grub
    elif command -v grub2-mkconfig >/dev/null 2>&1; then lks_run grub2-mkconfig -o /boot/grub2/grub.cfg; fi
    lks_log "source tree left in $WORK (delete it by hand)"
fi
lks_log "cleanup complete"
