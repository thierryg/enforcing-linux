#!/usr/bin/env bash
# Lab 05 - configure AppArmor on Debian 13 / Ubuntu 24.04: status, modes,
# boot parameters, Ubuntu's unprivileged user-namespace restriction.  [LAB ONLY]
#
# Usage: sudo ./run.sh [--dry-run] [--i-am-in-a-lab-vm] <step> [arg]
#   inspect           read-only: aa-enabled, aa-status, LSM list, cmdline, sysctls
#   setup             install tools; install a tiny demo profile (lab05-cat)
#   enforce           aa-enforce the demo profile and exercise it
#   complain          aa-complain the demo profile and exercise it
#   userns            Ubuntu 24.04: show kernel.apparmor_restrict_unprivileged_userns
#                     in action (unshare as the unprivileged lab user)
#   bootparam off|on  add / remove apparmor=0 via a GRUB drop-in (next boot)
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

BIN=/usr/local/bin/lab05-cat
PROFILE=/etc/apparmor.d/usr.local.bin.lab05-cat
GRUB_DROPIN=/etc/default/grub.d/99-lks-lab05.cfg
LAB_USER="${SUDO_USER:-lab}"
STEP="${1:-}"; ARG="${2:-}"

usage() { sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 2; }
[[ -n "$STEP" ]] || usage

show() { printf '\n$ %s\n' "$*"; "$@" 2>&1 || true; }
exercise() {   # allowed read, then a read the profile does not grant
    [[ "$LKS_DRY_RUN" == 1 ]] && { echo "[dry-run] $BIN /etc/hostname; $BIN /etc/debian_version"; return 0; }
    printf '%-28s ' "read /etc/hostname:";      "$BIN" /etc/hostname 2>&1 | head -n1 || true
    printf '%-28s ' "read /etc/debian_version:"; "$BIN" /etc/debian_version 2>&1 | head -n1 || true
    sleep 1
    journalctl -k --since '-1min' --no-pager -o cat 2>/dev/null \
        | grep 'profile="lab05-cat"' | tail -n 2 || true
}

step_inspect() {
    show aa-enabled
    show cat /sys/module/apparmor/parameters/enabled
    show cat /sys/kernel/security/lsm
    show cat /proc/cmdline
    show sh -c "grep -E '^CONFIG_(LSM|DEFAULT_SECURITY_APPARMOR|SECURITY_APPARMOR)=' /boot/config-\$(uname -r)"
    show aa-status
    show cat /proc/self/attr/apparmor/current
    show sh -c 'ps -eo label:40,comm | grep -v "^unconfined" | head -n 15'
    show sysctl kernel.apparmor_restrict_unprivileged_userns kernel.apparmor_restrict_unprivileged_unconfined kernel.unprivileged_userns_clone
}

step_setup() {
    lks_require_lab_vm
    lks_need_root
    lks_detect_distro
    [[ "$LKS_DISTRO_FAMILY" == debian || "$LKS_DRY_RUN" == 1 ]] \
        || lks_die "this lab targets Debian 13 / Ubuntu 24.04 (found $LKS_DISTRO_ID)"
    lks_pkg_install apparmor apparmor-utils apparmor-profiles util-linux
    lks_run install -m 0755 /usr/bin/cat "$BIN"
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        printf '[dry-run] write %s\n' "$PROFILE"
    else
        cat > "$PROFILE" <<'PROF'
# LKS lab 05 demo profile - removed by cleanup.sh
abi <abi/4.0>,
include <tunables/global>

profile lab05-cat /usr/local/bin/lab05-cat {
  include <abstractions/base>

  /usr/local/bin/lab05-cat mr,
  /etc/hostname r,
}
PROF
    fi
    lks_run apparmor_parser -Q -K "$PROFILE"     # syntax and semantic check only
    lks_run apparmor_parser -r "$PROFILE"        # load (replace) into the kernel
    [[ "$LKS_DRY_RUN" == 1 ]] || aa-status | grep -A1 -E 'profiles are in (enforce|complain) mode' | head -n 4
}

step_mode() {   # step_mode enforce|complain
    lks_require_lab_vm
    lks_need_root
    lks_run "aa-$1" "$PROFILE"
    [[ "$LKS_DRY_RUN" == 1 ]] || grep -E 'lab05-cat' /sys/kernel/security/apparmor/profiles
    exercise
}

step_userns() {
    lks_detect_distro
    show sysctl kernel.apparmor_restrict_unprivileged_userns
    show sh -c 'cat /usr/lib/sysctl.d/10-apparmor.conf 2>/dev/null || echo "(no 10-apparmor.conf: not Ubuntu)"'
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        echo "[dry-run] runuser -u $LAB_USER -- unshare --user --map-root-user id"; return 0
    fi
    lks_log "as $LAB_USER: unshare --user --map-root-user (expected: refused on Ubuntu 24.04)"
    runuser -u "$LAB_USER" -- unshare --user --map-root-user id 2>&1 || true
    lks_log "kernel log (the denial names the fallback profile unprivileged_userns)"
    journalctl -k --since '-1min' --no-pager -o cat 2>/dev/null | grep -E 'userns|unprivileged_userns' | tail -n 3 || true
}

step_bootparam() {
    lks_require_lab_vm
    lks_need_root
    case "$ARG" in
        off)
            if [[ "$LKS_DRY_RUN" == 1 ]]; then
                printf '[dry-run] write %s with apparmor=0\n' "$GRUB_DROPIN"
            else
                install -d -m 0755 /etc/default/grub.d
                # shellcheck disable=SC2016  # $GRUB_CMDLINE_LINUX_DEFAULT is expanded by grub-mkconfig
                printf '# LKS lab 05 - removed by cleanup.sh\nGRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT apparmor=0"\n' > "$GRUB_DROPIN"
            fi ;;
        on)  lks_run rm -f "$GRUB_DROPIN" ;;
        *)   usage ;;
    esac
    lks_run update-grub
    lks_log "reboot, then: sudo $0 inspect   (expect aa-enabled: No / disabled at boot)"
}

case "$STEP" in
    inspect)   step_inspect ;;
    setup)     step_setup ;;
    enforce)   step_mode enforce ;;
    complain)  step_mode complain ;;
    userns)    step_userns ;;
    bootparam) step_bootparam ;;
    *)         usage ;;
esac
