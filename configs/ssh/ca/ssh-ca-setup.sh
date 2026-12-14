#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# ssh-ca-setup.sh - minimal OpenSSH certificate authority (user + host CA).
#
# Works only inside the directory given with -d (default ./ssh-ca). It never
# touches /etc/ssh: the "install" hints it prints are for you to apply.
#
# Usage:
#   ssh-ca-setup.sh [-d DIR] [-n] init
#   ssh-ca-setup.sh [-d DIR] sign-user PUBKEY IDENTITY PRINCIPALS [VALIDITY] [SOURCE_CIDRS]
#   ssh-ca-setup.sh [-d DIR] sign-host PUBKEY HOSTNAMES [VALIDITY]
#   ssh-ca-setup.sh [-d DIR] revoke CERT_OR_PUBKEY
#   ssh-ca-setup.sh [-d DIR] show CERT
#
#   -n   create CA keys WITHOUT a passphrase (labs/CI only; production CA keys
#        belong on an HSM, a FIDO2 token (ssh-keygen -t ed25519-sk), or at
#        least an offline host with a passphrase)
#
# Defaults: user certs valid 8h ("+8h"), host certs 52 weeks. User certs get
# only permit-pty (no agent/port/X11 forwarding, no ~/.ssh/rc).
#
# Requirements: OpenSSH >= 8.2 (ssh-keygen -Y, sk keys); >= 8.4 for
# verify-required. Tested with OpenSSH 8.9p1 and 10.0p2.
set -euo pipefail

DIR="./ssh-ca"
NOPASS=0
usage() { sed -n '4,22p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-2}"; }
die() { echo "error: $*" >&2; exit 1; }

while getopts ":d:nh" opt; do
	case "$opt" in
	d) DIR="$OPTARG" ;;
	n) NOPASS=1 ;;
	h) usage 0 ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
[[ $# -ge 1 ]] || usage
cmd="$1"; shift

command -v ssh-keygen >/dev/null || die "ssh-keygen not found"
umask 077

next_serial() {
	local f="$DIR/serial" n
	[[ -f "$f" ]] || echo 1 >"$f"
	n=$(<"$f")
	[[ "$n" =~ ^[0-9]+$ ]] || die "corrupt serial file $f"
	echo $((n + 1)) >"$f"
	echo "$n"
}

log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >>"$DIR/issued.log"; }

case "$cmd" in
init)
	[[ ! -e "$DIR/user_ca" && ! -e "$DIR/host_ca" ]] || die "$DIR already contains a CA"
	mkdir -p "$DIR"
	chmod 700 "$DIR"
	pass_opt=()
	if ((NOPASS)); then pass_opt=(-N ""); fi
	ssh-keygen -q -t ed25519 -C "user-ca@$(hostname -s 2>/dev/null || echo ca)" -f "$DIR/user_ca" "${pass_opt[@]}"
	ssh-keygen -q -t ed25519 -C "host-ca@$(hostname -s 2>/dev/null || echo ca)" -f "$DIR/host_ca" "${pass_opt[@]}"
	echo 1 >"$DIR/serial"
	# Empty KRL signed by nobody; sshd requires the file to exist if RevokedKeys is set.
	ssh-keygen -q -k -f "$DIR/revoked_keys"
	log "init"
	cat <<EOF
CA created in $DIR
Servers:  install $DIR/user_ca.pub as /etc/ssh/user_ca.pub and set
          TrustedUserCAKeys /etc/ssh/user_ca.pub
          RevokedKeys /etc/ssh/revoked_keys   (copy $DIR/revoked_keys)
Clients:  add to ~/.ssh/known_hosts or /etc/ssh/ssh_known_hosts:
          @cert-authority *.example.com $(cat "$DIR/host_ca.pub")
EOF
	;;
sign-user)
	[[ $# -ge 3 ]] || usage
	pub="$1" ident="$2" principals="$3" validity="${4:-+8h}" src="${5:-}"
	[[ -r "$pub" ]] || die "cannot read $pub"
	[[ -r "$DIR/user_ca" ]] || die "no user CA in $DIR (run init)"
	serial=$(next_serial)
	opts=(-O clear -O permit-pty)
	[[ -n "$src" ]] && opts+=(-O "source-address=$src")
	# For FIDO2 keys, require PIN/biometric verification at every signature.
	if grep -q '^sk-' "$pub"; then opts+=(-O verify-required); fi
	ssh-keygen -q -s "$DIR/user_ca" -I "$ident" -n "$principals" -V "$validity" -z "$serial" "${opts[@]}" "$pub"
	log "sign-user serial=$serial id=$ident principals=$principals validity=$validity src=${src:-any} key=$(ssh-keygen -lf "$pub" | awk '{print $2}')"
	echo "certificate: ${pub%.pub}-cert.pub (serial $serial)"
	;;
sign-host)
	[[ $# -ge 2 ]] || usage
	pub="$1" names="$2" validity="${3:-+52w}"
	[[ -r "$pub" ]] || die "cannot read $pub"
	[[ -r "$DIR/host_ca" ]] || die "no host CA in $DIR (run init)"
	serial=$(next_serial)
	ssh-keygen -q -s "$DIR/host_ca" -h -I "host:${names%%,*}" -n "$names" -V "$validity" -z "$serial" "$pub"
	log "sign-host serial=$serial names=$names validity=$validity"
	echo "certificate: ${pub%.pub}-cert.pub (serial $serial)"
	echo "server: HostCertificate /etc/ssh/$(basename "${pub%.pub}")-cert.pub"
	;;
revoke)
	[[ $# -eq 1 ]] || usage
	[[ -r "$1" ]] || die "cannot read $1"
	# -u updates the existing KRL; -s binds it to the CA so serial/ID revocations work.
	ssh-keygen -q -k -u -s "$DIR/user_ca.pub" -f "$DIR/revoked_keys" "$1"
	log "revoke $(ssh-keygen -lf "$1" | awk '{print $2}')"
	echo "updated $DIR/revoked_keys - distribute it to every server (RevokedKeys)"
	;;
show)
	[[ $# -eq 1 ]] || usage
	ssh-keygen -L -f "$1"
	;;
*)
	usage
	;;
esac
