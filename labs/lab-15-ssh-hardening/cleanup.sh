#!/usr/bin/env bash
# Lab 15 - remove the drop-in, the CA trust, the lab accounts and the SFTP
# chroot, then reload sshd. The CA private key directory is deleted only with
# --delete-keys.  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm] [--delete-keys]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

WORK="${LKS_LAB15_DIR:-/root/lks-lab15}"
DROPIN=/etc/ssh/sshd_config.d/10-lks-hardening.conf
SSHD="$(command -v sshd || echo /usr/sbin/sshd)"
DELETE_KEYS=0
[[ "${1:-}" == --delete-keys ]] && DELETE_KEYS=1

lks_require_lab_vm
lks_need_root

if [[ -e "$DROPIN.lks-bak" ]]; then
    lks_restore "$DROPIN"
else
    lks_run rm -f "$DROPIN"
fi
lks_run rm -f /etc/ssh/lks_user_ca.pub /etc/ssh/auth_principals/lks-alice
lks_run rmdir --ignore-fail-on-non-empty /etc/ssh/auth_principals
for u in lks-alice lks-bob; do
    if [[ "$LKS_DRY_RUN" == 1 ]] || getent passwd "$u" >/dev/null; then
        lks_run userdel -r "$u" || true
    fi
done
for g in lks-ssh lks-sftp lks-fido; do
    if [[ "$LKS_DRY_RUN" == 1 ]] || getent group "$g" >/dev/null; then
        lks_run groupdel "$g" || true
    fi
done
lks_run rm -rf -- /srv/sftp/lks-bob
lks_run rmdir --ignore-fail-on-non-empty /srv/sftp

if [[ "$LKS_DRY_RUN" == 1 ]] || "$SSHD" -t; then
    if systemctl cat ssh.service >/dev/null 2>&1; then unit=ssh; else unit=sshd; fi
    lks_run systemctl try-reload-or-restart "$unit.service"
else
    lks_warn "sshd -t fails after cleanup: fix /etc/ssh before closing your session"
fi
if [[ "$DELETE_KEYS" == 1 ]]; then
    lks_run rm -rf -- "$WORK"
else
    lks_log "kept $WORK (CA and client keys; pass --delete-keys to remove)"
fi
lks_log "cleanup complete"
