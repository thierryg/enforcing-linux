#!/usr/bin/env bash
# Lab 07 - TOMOYO Linux on Debian 13: build tomoyo-tools (not packaged in
# trixie), initialize the policy, then take ONE domain through
# learning -> permissive -> enforcing.  [LAB ONLY]
#
# Usage: sudo ./run.sh [--dry-run] [--i-am-in-a-lab-vm] <step>
#   inspect     read-only: LSM list, kernel config, TOMOYO boot messages
#   install     build tomoyo-tools 2.6.1-20250707 (sha256-checked), install it,
#               run init_policy  -> then REBOOT so /sbin/tomoyo-init loads it
#   domain      after reboot: create the domain "<kernel> /usr/local/bin/lab07-cat"
#   learning    profile 1 for that domain, exercise it, show learned ACLs
#   permissive  profile 2, exercise (violations logged, not blocked)
#   enforcing   profile 3, exercise (violations blocked)
#   save        tomoyo-savepolicy (persist kernel policy to /etc/tomoyo)
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

TT_VER=2.6.1-20250707
TT_URL="https://sourceforge.net/projects/tomoyo/files/tomoyo-tools/2.6/tomoyo-tools-${TT_VER}.tar.gz/download"
TT_SHA256=f5d1f422df0f68937245fb97c18336bcd813221955cbcdb3b1a3f65b3cae1a06
WORK=/root/lks-lab07
BIN=/usr/local/bin/lab07-cat
DOMAIN="<kernel> $BIN"
TSEC=/sys/kernel/security/tomoyo
STEP="${1:-}"

usage() { sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 2; }
[[ -n "$STEP" ]] || usage

show() { printf '\n$ %s\n' "$*"; "$@" 2>&1 || true; }
need_active() {
    [[ "$LKS_DRY_RUN" == 1 ]] && return 0
    [[ -r "$TSEC/profile" ]] || lks_die "TOMOYO securityfs missing: is tomoyo in /sys/kernel/security/lsm?"
    grep -q '^PROFILE_VERSION=' "$TSEC/profile" \
        || lks_die "no policy loaded yet: run '$0 install', then reboot"
}
exercise() {
    [[ "$LKS_DRY_RUN" == 1 ]] && { echo "[dry-run] $BIN /etc/hostname; $BIN /etc/debian_version"; return 0; }
    printf '%-26s ' "read /etc/hostname:";       "$BIN" /etc/hostname 2>&1 | head -n1 || true
    printf '%-26s ' "read /etc/debian_version:"; "$BIN" /etc/debian_version 2>&1 | head -n1 || true
}
audit_tail() {   # the audit interface is a queue: reading consumes it
    [[ "$LKS_DRY_RUN" == 1 ]] && return 0
    # record = header line, domain name line, ACL line
    timeout 2 cat "$TSEC/audit" 2>/dev/null | grep -B1 -A1 -xF "$DOMAIN" \
        | grep -E '^#|^file ' | sed 's/ (global-pid=.*//' | tail -n 6 || true
}
setprof() {
    lks_run tomoyo-setprofile "$1" "$DOMAIN"
    [[ "$LKS_DRY_RUN" == 1 ]] || tomoyo-savepolicy -d | grep -A1 -xF "$DOMAIN"
}

step_inspect() {
    show cat /sys/kernel/security/lsm
    show cat /proc/cmdline
    show sh -c "grep -E '^CONFIG_(LSM|SECURITY_TOMOYO[A-Z_]*|DEFAULT_SECURITY_[A-Z]+)=' /boot/config-\$(uname -r)"
    show sh -c 'dmesg | grep -iE "tomoyo|Mandatory Access Control"'
    show ls "$TSEC"
    show ls -l /sbin/tomoyo-init /usr/lib/tomoyo/init_policy
    show sh -c "head -n 3 $TSEC/profile"
}

step_install() {
    lks_require_lab_vm
    lks_need_root
    lks_detect_distro
    [[ "$LKS_DISTRO_ID" == debian || "$LKS_DRY_RUN" == 1 ]] \
        || lks_warn "written for Debian 13; continuing on $LKS_DISTRO_ID"
    lks_pkg_install gcc make libc6-dev libncurses-dev curl ca-certificates
    lks_run install -d -m 0700 "$WORK"
    lks_run curl -fsSL -o "$WORK/tomoyo-tools.tar.gz" "$TT_URL"
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        echo "[dry-run] check sha256 $TT_SHA256"
    else
        echo "$TT_SHA256  $WORK/tomoyo-tools.tar.gz" | sha256sum -c - \
            || lks_die "checksum mismatch: do not build this tarball"
    fi
    lks_run rm -rf "$WORK/tomoyo-tools" "$WORK/stage"
    lks_run tar -xzf "$WORK/tomoyo-tools.tar.gz" -C "$WORK"
    lks_run make -C "$WORK/tomoyo-tools" -j2
    # Stage the install (SBINDIR=/usr/sbin: Debian is merged-/usr, /sbin -> usr/sbin),
    # record a manifest so cleanup.sh can remove exactly these files.
    lks_run make -C "$WORK/tomoyo-tools" INSTALLDIR="$WORK/stage" SBINDIR=/usr/sbin install
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        echo "[dry-run] record manifest, copy $WORK/stage/usr/. to /usr/"
    else
        (cd "$WORK/stage" && find . ! -type d | sed 's|^\.||' | sort) > "$WORK/manifest"
        cp -a "$WORK/stage/usr/." /usr/
    fi
    lks_run ldconfig
    lks_log "initialize /etc/tomoyo (profiles 0-3, exception policy, manager list)"
    lks_run /usr/lib/tomoyo/init_policy
    [[ "$LKS_DRY_RUN" == 1 ]] || ls -l /etc/tomoyo /sbin/tomoyo-init
    lks_run install -m 0755 /usr/bin/cat "$BIN"
    lks_log "now REBOOT: at exec of /sbin/init the kernel runs /sbin/tomoyo-init, which loads /etc/tomoyo"
}

step_domain() {
    lks_require_lab_vm
    lks_need_root
    need_active
    lks_log "1/2 exception policy: start a fresh domain whenever lab07-cat is executed"
    lks_run sh -c "echo 'initialize_domain $BIN from any' | tomoyo-loadpolicy -e"
    lks_log "2/2 execute it once so the domain is created (inherits profile 0)"
    [[ "$LKS_DRY_RUN" == 1 ]] || "$BIN" /etc/hostname >/dev/null
    [[ "$LKS_DRY_RUN" == 1 ]] || tomoyo-savepolicy -d | grep -A1 -xF "$DOMAIN"
}

step_learning() {
    lks_require_lab_vm
    lks_need_root
    need_active
    setprof 1
    lks_log "only the 'allowed' behavior is exercised while learning"
    [[ "$LKS_DRY_RUN" == 1 ]] || "$BIN" /etc/hostname
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        lks_log "learned ACL entries for the domain:"
        tomoyo-savepolicy -d | sed -n "\|^$DOMAIN\$|,/^<kernel>/p" | grep -vE '^<kernel>|^$' | sed '1i use_profile/ACL:'
    fi
}

step_permissive() {
    lks_require_lab_vm
    lks_need_root
    need_active
    setprof 2
    exercise
    lks_log "audit records (granted=no but not blocked):"
    audit_tail
}

step_enforcing() {
    lks_require_lab_vm
    lks_need_root
    need_active
    setprof 3
    exercise
    lks_log "audit records (granted=no and blocked):"
    audit_tail
}

step_save() {
    lks_require_lab_vm
    lks_need_root
    need_active
    lks_run tomoyo-savepolicy
    [[ "$LKS_DRY_RUN" == 1 ]] || ls -l /etc/tomoyo/policy/
}

case "$STEP" in
    inspect)    step_inspect ;;
    install)    step_install ;;
    domain)     step_domain ;;
    learning)   step_learning ;;
    permissive) step_permissive ;;
    enforcing)  step_enforcing ;;
    save)       step_save ;;
    *)          usage ;;
esac
