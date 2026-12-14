#!/usr/bin/env bash
# Lab 06 - write an AppArmor profile: learn it with aa-autodep/aa-logprof
# (the aa-genprof flow), then replace it with a hand-written profile using
# abstractions, deny rules and network rules; check it with apparmor_parser -Q.  [LAB ONLY]
#
# Usage: sudo ./run.sh [--dry-run] [--i-am-in-a-lab-vm] <step>
#   build        install tools, compile and install lab06-fetch + its config
#   learn        aa-autodep + complain mode, run the program, show the log;
#                then run 'sudo aa-logprof' yourself (interactive)
#   handwritten  save the learned profile, syntax-check (-Q -K) and load (-r)
#                the hand-written profile from src/
#   exercise     run the program under the loaded profile and show the log
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
BIN=/usr/local/bin/lab06-fetch
PROFILE=/etc/apparmor.d/usr.local.bin.lab06-fetch
WORK=/root/lks-lab06
STEP="${1:-}"

usage() { sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 2; }
[[ -n "$STEP" ]] || usage

kernel_log() {   # AppArmor records for our profile from the last minute
    sleep 1
    journalctl -k --since '-1min' --no-pager -o cat 2>/dev/null \
        | grep -E 'apparmor="(DENIED|ALLOWED|AUDIT)".*lab06-fetch' | tail -n "${1:-10}" || true
}

step_build() {
    lks_require_lab_vm
    lks_need_root
    lks_detect_distro
    [[ "$LKS_DISTRO_FAMILY" == debian || "$LKS_DRY_RUN" == 1 ]] \
        || lks_die "this lab targets Debian 13 / Ubuntu 24.04 (found $LKS_DISTRO_ID)"
    lks_pkg_install apparmor apparmor-utils build-essential
    lks_run make -C "$SRC" clean
    lks_run make -C "$SRC"
    lks_run install -m 0755 "$SRC/lab06-fetch" "$BIN"
    lks_run install -d -m 0755 /etc/lab06 /var/lib/lab06
    lks_run install -m 0644 "$SRC/lab06.conf" /etc/lab06/lab06.conf
    lks_log "unconfined run (everything that DAC allows succeeds):"
    [[ "$LKS_DRY_RUN" == 1 ]] || "$BIN"
}

step_learn() {
    lks_require_lab_vm
    lks_need_root
    lks_log "1/3 aa-autodep: minimal profile from the binary's ELF dependencies"
    lks_run aa-autodep "$BIN"
    lks_run aa-complain "$BIN"
    lks_log "2/3 exercise the program in complain mode (allowed, but logged)"
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        "$BIN"
        kernel_log 12
    fi
    lks_log "3/3 now run, interactively:  sudo aa-logprof"
    lks_log "    answer (A)llow / (D)eny / (G)lob per event; then (S)ave."
    lks_log "    Deny the /etc/shadow and /root/.ssh probes. Then: sudo $0 handwritten"
}

step_handwritten() {
    lks_require_lab_vm
    lks_need_root
    lks_run install -d -m 0700 "$WORK"
    if [[ "$LKS_DRY_RUN" == 1 || -f "$PROFILE" ]]; then
        lks_run cp -f "$PROFILE" "$WORK/learned.profile"
        lks_log "learned profile saved to $WORK/learned.profile (compare with diff -u)"
        # unload it first: two loaded profiles attaching the same path conflict
        lks_run apparmor_parser -R "$PROFILE"
    fi
    lks_log "syntax and semantic check, nothing loaded:"
    lks_run apparmor_parser -Q -K "$SRC/usr.local.bin.lab06-fetch"
    lks_run install -m 0644 "$SRC/usr.local.bin.lab06-fetch" "$PROFILE"
    lks_run apparmor_parser -r "$PROFILE"
    lks_run aa-enforce "$PROFILE"
    [[ "$LKS_DRY_RUN" == 1 ]] || grep lab06-fetch /sys/kernel/security/apparmor/profiles
}

step_exercise() {
    [[ "$LKS_DRY_RUN" == 1 ]] && { echo "[dry-run] $BIN"; return 0; }
    lks_need_root
    grep lab06-fetch /sys/kernel/security/apparmor/profiles || lks_die "profile not loaded"
    "$BIN"
    lks_log "kernel log:"
    kernel_log 10
}

case "$STEP" in
    build)       step_build ;;
    learn)       step_learn ;;
    handwritten) step_handwritten ;;
    exercise)    step_exercise ;;
    *)           usage ;;
esac
