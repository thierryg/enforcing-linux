#!/usr/bin/env bash
# Lab 17 - remove the lab user's containers, images and storage, disable
# linger, and delete the user (userdel also removes its /etc/subuid and
# /etc/subgid entries).  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

LUSER="${LKS_LAB17_USER:-lks-rootless}"
lks_require_lab_vm
lks_need_root

if [[ "$LKS_DRY_RUN" == 1 ]] || getent passwd "$LUSER" >/dev/null; then
    # podman system reset deletes every container, image, volume and the
    # storage of THIS user only (files owned by subordinate uids included).
    lks_run systemd-run --machine="$LUSER@" --quiet --user --collect --pipe --wait \
        podman system reset --force || lks_warn "podman system reset failed; userdel -r will remove the files"
    lks_run loginctl disable-linger "$LUSER"
    lks_run loginctl terminate-user "$LUSER" || true
    lks_run userdel -r "$LUSER" || true
fi
for f in /etc/subuid /etc/subgid; do
    if [[ "$LKS_DRY_RUN" != 1 ]] && grep -q "^$LUSER:" "$f"; then
        lks_warn "$f still lists $LUSER: delete that line by hand"
    fi
done
lks_log "cleanup complete (podman/passt packages kept)"
