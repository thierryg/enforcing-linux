#!/usr/bin/env bash
# Lab 15 - harden OpenSSH: keys/certificates only, a user CA, an SFTP-only
# chroot, modern (post-quantum hybrid) key exchange, no forwarding.
# [LAB ONLY] Rewrites the sshd configuration of the VM.
#
# Usage: sudo ./run.sh [--dry-run] [--i-am-in-a-lab-vm] <step>
#   prepare  users/groups, user CA, signed certificate, SFTP chroot, render
#            src/10-lks-hardening.conf.in, check with sshd -t, install, reload
#   test     log in over 127.0.0.1: certificate OK, plain key refused, root
#            refused, SFTP-only account refused a shell, SFTP inside the chroot
#   audit    sshd -T effective values, and ssh-audit if it is installed
#   all      prepare, test, audit
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
WORK="${LKS_LAB15_DIR:-/root/lks-lab15}"      # CA private key and client keys
DROPIN=/etc/ssh/sshd_config.d/10-lks-hardening.conf
CA_PUB=/etc/ssh/lks_user_ca.pub
PRINC_DIR=/etc/ssh/auth_principals
SFTP_ROOT=/srv/sftp
STEP="${1:-}"

usage() { sed -n '6,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ -n "$STEP" ]] || usage

lks_require_lab_vm      # before ANY state change
lks_need_root

SSHD="$(command -v sshd || echo /usr/sbin/sshd)"
NOLOGIN="$(command -v nologin || echo /usr/sbin/nologin)"
# Client options: never touch ~/.ssh of root, never prompt.
SSH_OPTS=(-o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none
          -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$WORK/known_hosts"
          -o ConnectTimeout=5)

ssh_unit() {   # Debian/Ubuntu: ssh.service; Fedora/RHEL/SUSE/Arch: sshd.service
    if systemctl cat ssh.service >/dev/null 2>&1; then echo ssh; else echo sshd; fi
}

# render > FILE: substitute @KEX@ and drop @OPTIONAL@ lines sshd does not know.
render() {
    local supported; supported="$(ssh -Q kex)"
    local want=(mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com
                curve25519-sha256 curve25519-sha256@libssh.org) have=() k kex
    for k in "${want[@]}"; do
        grep -qx "$k" <<<"$supported" && have+=("$k")
    done
    [[ ${#have[@]} -gt 0 ]] || lks_die "this OpenSSH supports none of: ${want[*]}"
    kex="$(IFS=,; echo "${have[*]}")"
    local opt_ok=0
    # RequiredRSASize exists since OpenSSH 9.1: sshd -T prints it if known.
    # (no "sshd -T | grep -q": with pipefail, grep's early exit -> SIGPIPE -> false)
    local eff; eff="$("$SSHD" -T 2>/dev/null || true)"
    grep -qi '^requiredrsasize ' <<<"$eff" && opt_ok=1
    sed -e "s/@KEX@/$kex/" "$SRC/10-lks-hardening.conf.in" |
        if [[ "$opt_ok" == 1 ]]; then sed -e 's/^@OPTIONAL@//'; else sed -e '/^@OPTIONAL@/d'; fi
}

step_prepare() {
    lks_need_cmd ssh ssh-keygen "$SSHD" getent useradd groupadd
    grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config \
        || lks_die "/etc/ssh/sshd_config does not Include sshd_config.d/*.conf (add it as the FIRST line)"

    lks_log "1/6 groups and accounts (lks-alice: certificate, lks-bob: sftp only)"
    local g
    for g in lks-ssh lks-sftp lks-fido; do
        getent group "$g" >/dev/null || lks_run groupadd --system "$g"
    done
    getent passwd lks-alice >/dev/null || lks_run useradd -m -s /bin/bash -G lks-ssh lks-alice
    getent passwd lks-bob   >/dev/null || lks_run useradd -m -s "$NOLOGIN" -G lks-sftp lks-bob
    # Keep the admin who ran sudo able to log in (AllowGroups is a whitelist).
    if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != root ]]; then
        lks_run usermod -aG lks-ssh "$SUDO_USER"
        [[ -s "$(getent passwd "$SUDO_USER" | cut -d: -f6)/.ssh/authorized_keys" ]] || \
            lks_warn "$SUDO_USER has no authorized_keys: password logins stop working after this step"
    fi

    lks_log "2/6 user CA in $WORK (private key 0600, root only)"
    lks_run install -d -m 0700 "$WORK"
    [[ -e "$WORK/user_ca" ]] || \
        lks_run ssh-keygen -q -t ed25519 -N '' -C 'LKS lab 15 user CA' -f "$WORK/user_ca"
    lks_run install -m 0644 "$WORK/user_ca.pub" "$CA_PUB"
    lks_run install -d -m 0755 "$PRINC_DIR"
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        lks_run tee "$PRINC_DIR/lks-alice" <<<"lks-alice"
    else
        echo lks-alice > "$PRINC_DIR/lks-alice"; chmod 0644 "$PRINC_DIR/lks-alice"
    fi

    lks_log "3/6 client keys; sign alice's key: 1 day, principal lks-alice, PTY only"
    local k
    for k in alice bob mallory; do
        [[ -e "$WORK/${k}_ed25519" ]] || \
            lks_run ssh-keygen -q -t ed25519 -N '' -C "$k@lks-lab15" -f "$WORK/${k}_ed25519"
    done
    # -O clear drops the default permit-X11/agent/port-forwarding/user-rc
    # extensions; permit-pty is added back so an interactive shell works.
    lks_run ssh-keygen -q -s "$WORK/user_ca" -I "alice@lks-lab15" -n lks-alice -V -5m:+1d \
        -O clear -O permit-pty "$WORK/alice_ed25519.pub"

    lks_log "4/6 SFTP chroot for lks-bob (chroot path must be root-owned, not group/world-writable)"
    lks_run install -d -o root -g root -m 0755 "$SFTP_ROOT" "$SFTP_ROOT/lks-bob"
    lks_run install -d -o lks-bob -g lks-bob -m 0750 "$SFTP_ROOT/lks-bob/upload"
    lks_run install -d -o lks-bob -g lks-bob -m 0700 /home/lks-bob/.ssh
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        lks_run tee /home/lks-bob/.ssh/authorized_keys <<<"restrict <bob_ed25519.pub>"
    else
        printf 'restrict %s\n' "$(cat "$WORK/bob_ed25519.pub")" > /home/lks-bob/.ssh/authorized_keys
        chown lks-bob:lks-bob /home/lks-bob/.ssh/authorized_keys
        chmod 0600 /home/lks-bob/.ssh/authorized_keys
    fi

    lks_log "5/6 render the drop-in and validate the WHOLE configuration with sshd -t"
    local tmp; tmp="$(mktemp)"
    render > "$tmp"
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        grep -E '^(KexAlgorithms|RequiredRSASize)' "$tmp" | sed 's/^/[dry-run] rendered: /'
        lks_run install -m 0600 "$tmp" "$DROPIN"
        rm -f "$tmp"
    else
        lks_backup "$DROPIN"
        install -m 0600 "$tmp" "$DROPIN"; rm -f "$tmp"
        if ! "$SSHD" -t; then
            lks_restore "$DROPIN" || true
            [[ -e "$DROPIN.lks-bak" ]] || rm -f "$DROPIN"
            lks_die "sshd -t rejected the configuration; the drop-in was removed, sshd untouched"
        fi
        echo "sshd -t: OK"
    fi

    lks_log "6/6 reload sshd (existing sessions are kept)"
    lks_run systemctl try-reload-or-restart "$(ssh_unit).service"
    lks_log "keep your current session open and test a NEW login before logging out"
}

try_ssh() {   # try_ssh LABEL ssh-args... -> prints the outcome, never fails
    local label="$1" out; shift
    if [[ "$LKS_DRY_RUN" == 1 ]]; then lks_run ssh "${SSH_OPTS[@]}" "$@"; return 0; fi
    # shellcheck disable=SC2029  # the remote command is meant to be literal
    if out="$(ssh "${SSH_OPTS[@]}" "$@" 2>&1)"; then
        printf '  %-34s OK: %s\n' "$label" "$(head -n1 <<<"$out")"
    else
        printf '  %-34s REFUSED: %s\n' "$label" "$(tail -n1 <<<"$out")"
    fi
}

step_test() {
    lks_need_cmd ssh sftp
    # sshd re-executes itself on reload: wait until it accepts connections again.
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            ssh-keyscan -T 1 127.0.0.1 >/dev/null 2>&1 && break
            sleep 0.5
        done
    fi
    lks_log "expected: OK, REFUSED, REFUSED, REFUSED (sftp-only message), then sftp works"
    try_ssh "alice + certificate"       -i "$WORK/alice_ed25519" lks-alice@127.0.0.1 id
    try_ssh "alice + uncertified key"   -i "$WORK/mallory_ed25519" lks-alice@127.0.0.1 id
    try_ssh "root (PermitRootLogin no)" -i "$WORK/alice_ed25519" root@127.0.0.1 id
    try_ssh "bob shell (sftp only)"     -i "$WORK/bob_ed25519" lks-bob@127.0.0.1 id
    lks_log "sftp as lks-bob: the chroot is / and only upload/ is writable"
    local batch; batch="$(mktemp)"
    printf 'pwd\nput /etc/hostname upload/h\nls -l upload\ncd /etc\n' > "$batch"
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        lks_run sftp "${SSH_OPTS[@]}" -i "$WORK/bob_ed25519" -b "$batch" lks-bob@127.0.0.1
    else
        sftp "${SSH_OPTS[@]}" -i "$WORK/bob_ed25519" -b "$batch" lks-bob@127.0.0.1 2>&1 || true
    fi
    rm -f "$batch"
    lks_log "certificate details (no forwarding extensions expected):"
    lks_run ssh-keygen -L -f "$WORK/alice_ed25519-cert.pub"
}

step_audit() {
    lks_log "effective server values (sshd -T), global and for the sftp account"
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        lks_run "$SSHD" -T
        lks_run "$SSHD" -T -C user=lks-bob,host=localhost,addr=127.0.0.1
    else
        "$SSHD" -T | grep -E '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|authenticationmethods|kexalgorithms|ciphers|macs|disableforwarding|allowagentforwarding|x11forwarding|trustedusercakeys|maxauthtries|requiredrsasize) ' || true
        echo "  -- Match Group lks-sftp (user lks-bob):"
        "$SSHD" -T -C user=lks-bob,host=localhost,addr=127.0.0.1 | grep -E '^(chrootdirectory|forcecommand|permittty) ' || true
    fi
    if command -v ssh-audit >/dev/null 2>&1; then
        lks_log "ssh-audit (no colors), warnings and failures only"
        if [[ "$LKS_DRY_RUN" == 1 ]]; then lks_run ssh-audit -n 127.0.0.1
        else ssh-audit -n 127.0.0.1 | grep -E '\((fail|warn)\)|^# (general|key exchange)' || true; fi
    else
        lks_warn "ssh-audit not installed (README 3): skipped"
    fi
}

case "$STEP" in
    prepare) step_prepare ;;
    test)    step_test ;;
    audit)   step_audit ;;
    all)     step_prepare; step_test; step_audit
             lks_log "done; ./verify.sh then ./cleanup.sh" ;;
    *)       usage ;;
esac
