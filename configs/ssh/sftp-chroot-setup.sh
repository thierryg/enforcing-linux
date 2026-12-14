#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# sftp-chroot-setup.sh - create an SFTP-only account jailed by the
# "Match Group sftp-only" block of configs/ssh/sshd_config.
#
# Usage: sftp-chroot-setup.sh [--apply] [--base DIR] USER [PUBKEY_FILE]
#
# Dry-run by default: prints the commands. --apply executes them
# [ROOT REQUIRED: creates a system account and root-owned directories].
#
# Layout created (sshd refuses the chroot unless every path component is
# root-owned and not writable by group or others, see ChrootDirectory in
# sshd_config(5)):
#   /srv/sftp                 root:root 0755
#   /srv/sftp/USER            root:root 0755   <- ChrootDirectory /srv/sftp/%u
#   /srv/sftp/USER/upload     USER:sftp-only 0750   <- the only writable dir
#   /etc/ssh/authorized_keys/USER  root:root 0644 (keys outside the jail,
#        so the user cannot replace them; needs
#        AuthorizedKeysFile /etc/ssh/authorized_keys/%u in the Match block)
set -euo pipefail

APPLY=0
BASE=/srv/sftp
GROUP=sftp-only
usage() { sed -n '4,20p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

while [[ $# -gt 0 ]]; do
	case "$1" in
	--apply) APPLY=1; shift ;;
	--base) BASE="$2"; shift 2 ;;
	-h | --help) usage ;;
	-*) usage ;;
	*) break ;;
	esac
done
[[ $# -ge 1 ]] || usage
USER_NAME="$1"
PUBKEY="${2:-}"
[[ "$USER_NAME" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "error: invalid user name" >&2; exit 1; }
[[ -z "$PUBKEY" || -r "$PUBKEY" ]] || { echo "error: cannot read $PUBKEY" >&2; exit 1; }

NOLOGIN=/usr/sbin/nologin
[[ -x "$NOLOGIN" ]] || NOLOGIN=/sbin/nologin

run() {
	if ((APPLY)); then
		echo "+ $*"
		"$@"
	else
		printf '[dry-run]'; printf ' %q' "$@"; echo
	fi
}

if ((APPLY)) && [[ $EUID -ne 0 ]]; then
	echo "error: --apply needs root (account and root-owned chroot)" >&2
	exit 1
fi

getent group "$GROUP" >/dev/null || run groupadd --system "$GROUP"
if ! getent passwd "$USER_NAME" >/dev/null; then
	run useradd --no-create-home --home-dir / --shell "$NOLOGIN" --gid "$GROUP" "$USER_NAME"
fi
run install -d -o root -g root -m 0755 "$BASE"
run install -d -o root -g root -m 0755 "$BASE/$USER_NAME"
run install -d -o "$USER_NAME" -g "$GROUP" -m 0750 "$BASE/$USER_NAME/upload"
if [[ -n "$PUBKEY" ]]; then
	run install -d -o root -g root -m 0755 /etc/ssh/authorized_keys
	run install -o root -g root -m 0644 "$PUBKEY" "/etc/ssh/authorized_keys/$USER_NAME"
fi
echo "Next: sshd -t && systemctl reload sshd (ssh on Debian/Ubuntu); test with: sftp $USER_NAME@host"
