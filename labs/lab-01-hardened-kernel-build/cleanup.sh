#!/usr/bin/env bash
# lab-01 cleanup.sh — remove the lab kernel package and, optionally, the build tree.
#
# Usage: sudo ./cleanup.sh [--version 6.12.N] [--workdir DIR] [--purge-workdir] [--dry-run]
# Refuses to remove the kernel you are currently running: reboot into the
# distribution kernel first.
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

VERSION="${LAB01_VERSION:-6.12.121}"
WORKDIR="${LAB01_WORKDIR:-${SUDO_USER:+$(getent passwd "$SUDO_USER" | cut -d: -f6)}/lab01}"
[[ "$WORKDIR" == /lab01 ]] && WORKDIR="$HOME/lab01"
PURGE=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)       VERSION="${2:?}"; shift 2 ;;
        --workdir)       WORKDIR="${2:?}"; shift 2 ;;
        --purge-workdir) PURGE=1; shift ;;
        *) lks_die "unknown argument: $1" ;;
    esac
done
KREL="${VERSION}-lab01"

lks_require_lab_vm
lks_need_root

[[ "$(uname -r)" != "$KREL" ]] || lks_die "you are running $KREL: reboot into another kernel first"

lks_detect_distro
case "$LKS_DISTRO_FAMILY" in
    debian)
        if dpkg-query -W "linux-image-$KREL" >/dev/null 2>&1; then
            lks_run apt-get purge -y "linux-image-$KREL"
        else
            lks_log "linux-image-$KREL not installed"
        fi
        # bindeb-pkg also builds linux-headers-* and linux-libc-dev; remove headers if installed.
        if dpkg-query -W "linux-headers-$KREL" >/dev/null 2>&1; then
            lks_run apt-get purge -y "linux-headers-$KREL"
        fi ;;
    rhel|suse)
        pkg="kernel-${KREL//-/_}"
        if rpm -q "$pkg" >/dev/null 2>&1; then
            lks_run dnf remove -y "$pkg"
        else
            lks_log "$pkg not installed"
        fi ;;
    *) lks_warn "unknown family: remove /boot/*-$KREL and /lib/modules/$KREL by hand" ;;
esac

if [[ "$PURGE" == 1 ]]; then
    case "$WORKDIR" in
        ""|/|/root|/home|/home/*/) lks_die "refusing to delete suspicious workdir '$WORKDIR'" ;;
    esac
    [[ -d "$WORKDIR" ]] && lks_run rm -rf -- "$WORKDIR"
else
    lks_log "build tree kept in $WORKDIR (use --purge-workdir to delete it, ~25 GB with debug info)"
fi
lks_log "cleanup done; the boot loader entry is removed by the package's postrm/kernel-install"
