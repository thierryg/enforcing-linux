#!/usr/bin/env bash
# Lab 15 - read-only checks of the effective sshd configuration and of the
# lab CA material. Run as root (sshd -T reads the host keys).
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

WORK="${LKS_LAB15_DIR:-/root/lks-lab15}"
SSHD="$(command -v sshd || echo /usr/sbin/sshd)"
EFF="$(mktemp)"; BOB="$(mktemp)"
trap 'rm -f "$EFF" "$BOB"' EXIT
"$SSHD" -T > "$EFF" 2>/dev/null || true
"$SSHD" -T -C user=lks-bob,host=localhost,addr=127.0.0.1 > "$BOB" 2>/dev/null || true

eff()          { grep -qx "$1" "$EFF"; }
syntax_ok()    { "$SSHD" -t; }
pq_kex_first() { grep -qE '^kexalgorithms (mlkem768x25519-sha256|sntrup761x25519-sha512)' "$EFF"; }
no_cbc()       { ! grep -E '^ciphers ' "$EFF" | grep -q -- '-cbc'; }
no_sha1_mac()  { ! grep -E '^macs ' "$EFF" | grep -qE 'hmac-sha1|md5'; }
bob_chroot()   { grep -qx 'chrootdirectory /srv/sftp/%u' "$BOB"; }
bob_sftp()     { grep -q '^forcecommand internal-sftp' "$BOB"; }
chroot_safe()  { [[ "$(stat -c '%U %a' /srv/sftp/lks-bob)" == "root 755" ]]; }
ca_private()   { [[ "$(stat -c %a "$WORK/user_ca")" == 600 ]]; }
cert_clean()   { local c; c="$(ssh-keygen -L -f "$WORK/alice_ed25519-cert.pub")" || return 1
                 grep -q 'permit-pty' <<<"$c" && ! grep -qE 'permit-(port|agent|X11)' <<<"$c"; }

lks_check "sshd -t accepts the configuration"                 syntax_ok
lks_check "permitrootlogin no"                                 eff 'permitrootlogin no'
lks_check "passwordauthentication no"                          eff 'passwordauthentication no'
lks_check "kbdinteractiveauthentication no"                    eff 'kbdinteractiveauthentication no'
lks_check "authenticationmethods publickey"                    eff 'authenticationmethods publickey'
lks_check "disableforwarding yes"                              eff 'disableforwarding yes'
lks_check "x11forwarding no"                                   eff 'x11forwarding no'
lks_check "permituserenvironment no"                           eff 'permituserenvironment no'
lks_check "maxauthtries 3"                                     eff 'maxauthtries 3'
lks_check "trustedusercakeys /etc/ssh/lks_user_ca.pub"         eff 'trustedusercakeys /etc/ssh/lks_user_ca.pub'
lks_check "post-quantum hybrid KEX offered first"              pq_kex_first
lks_check "no CBC ciphers"                                     no_cbc
lks_check "no SHA-1/MD5 MACs"                                  no_sha1_mac
lks_check "lks-bob: chrootdirectory /srv/sftp/%u"              bob_chroot
lks_check "lks-bob: forcecommand internal-sftp"                bob_sftp
lks_check "chroot directory is root-owned 0755"                chroot_safe
lks_check "user CA private key is mode 0600"                   ca_private
lks_check "alice's certificate: permit-pty only (-O clear)"    cert_clean
lks_summary
