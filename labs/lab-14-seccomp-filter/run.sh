#!/usr/bin/env bash
# Lab 14 - restrictive seccomp filters: raw classic BPF vs libseccomp,
# ERRNO vs KILL_PROCESS, SECCOMP audit records, and the systemd equivalent.
# [LAB ONLY]
#
# Usage: sudo ./run.sh [--dry-run] [--i-am-in-a-lab-vm] <step>
#   build    compile both variants (libseccomp variant only if libseccomp is found)
#   demo     run both self-tests as an UNPRIVILEGED user (nobody), with --log
#   pfc      print the libseccomp filter as pseudo filter code
#   audit    show the SECCOMP records (audit type 1326) the demo produced
#   systemd  the same idea with SystemCallFilter= in transient units
#   all      build, demo, pfc, audit, systemd
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
STEP="${1:-}"
DEMO_USER="${LKS_LAB14_USER:-nobody}"

usage() { sed -n '6,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ -n "$STEP" ]] || usage

lks_require_lab_vm      # before ANY state change
lks_need_root           # only for runuser, the audit log and systemd-run

have_libseccomp() { pkg-config --exists libseccomp 2>/dev/null || [[ -e /usr/include/seccomp.h ]]; }

step_build() {
    lks_need_cmd make cc
    lks_run make -C "$SRC" raw
    if have_libseccomp; then
        lks_run make -C "$SRC" libseccomp
    else
        lks_warn "libseccomp headers not found: skipping seccomp_libseccomp (see README 3)"
    fi
}

# The filters are installed by the demo itself, after PR_SET_NO_NEW_PRIVS:
# no privilege is needed, so run it as an unprivileged user to prove it.
as_user() {
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        lks_run runuser -u "$DEMO_USER" -- "$@"; return 0
    fi
    runuser -u "$DEMO_USER" -- "$@"
}

step_demo() {
    [[ "$LKS_DRY_RUN" == 1 || -x "$SRC/seccomp_raw" ]] || lks_die "run '$0 build' first"
    # The demo binaries must be readable by the unprivileged user.
    lks_log "raw classic BPF variant, SECCOMP_FILTER_FLAG_LOG, as $DEMO_USER"
    as_user "$SRC/seccomp_raw" --log
    if [[ "$LKS_DRY_RUN" == 1 || -x "$SRC/seccomp_libseccomp" ]]; then
        lks_log "libseccomp variant, SCMP_FLTATR_CTL_LOG, as $DEMO_USER"
        as_user "$SRC/seccomp_libseccomp" --log
    fi
}

step_pfc() {
    if [[ "$LKS_DRY_RUN" == 1 || -x "$SRC/seccomp_libseccomp" ]]; then
        lks_run "$SRC/seccomp_libseccomp" --pfc
    else
        lks_warn "seccomp_libseccomp not built"
    fi
}

step_audit() {
    lks_log "seccomp actions the kernel can log, and those it logs:"
    lks_run cat /proc/sys/kernel/seccomp/actions_avail /proc/sys/kernel/seccomp/actions_logged
    if command -v ausearch >/dev/null 2>&1 && systemctl is-active --quiet auditd 2>/dev/null; then
        lks_log "auditd: ausearch -m SECCOMP -ts recent -i (interpreted)"
        lks_run ausearch -m SECCOMP -ts recent -i || lks_warn "no SECCOMP records in the last 10 minutes"
    else
        lks_log "auditd not running: records go to the kernel log as 'audit: type=1326'"
        if [[ "$LKS_DRY_RUN" == 1 ]]; then
            lks_run journalctl -k --since -10min --grep 'type=1326'
        else
            journalctl -k --since -10min --no-pager --grep 'type=1326' | tail -n 8 || \
                lks_warn "no type=1326 lines in the kernel log"
        fi
    fi
}

# Transient units: nothing is written to /etc, nothing survives the step.
step_systemd() {
    lks_need_cmd systemd-run systemd-analyze
    lks_log "what @system-service contains (first lines)"
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        lks_run systemd-analyze syscall-filter @system-service
    else
        systemd-analyze syscall-filter @system-service | head -n 12
    fi
    lks_log "1) deny uname(2) with EPERM: the program sees an error and continues"
    lks_run systemd-run --quiet --wait --pipe -p DynamicUser=yes \
        -p SystemCallFilter=~uname -p SystemCallErrorNumber=EPERM /usr/bin/uname -r || true
    lks_log "2) same filter without SystemCallErrorNumber: the process is killed (SIGSYS)"
    lks_run systemd-run --quiet --wait --pipe -p DynamicUser=yes -p SystemCallLog=uname \
        -p SystemCallFilter=~uname /usr/bin/uname -r || true
    lks_log "3) allowlist + native ABI only, as in a hardened unit"
    lks_run systemd-run --quiet --wait --pipe -p DynamicUser=yes -p NoNewPrivileges=yes \
        -p SystemCallArchitectures=native -p SystemCallFilter=@system-service \
        -p 'SystemCallFilter=~@privileged @resources' -p SystemCallErrorNumber=EPERM \
        /bin/sh -c 'grep -E "^(Seccomp|Seccomp_filters|NoNewPrivs):" /proc/self/status'
}

case "$STEP" in
    build)   step_build ;;
    demo)    step_demo ;;
    pfc)     step_pfc ;;
    audit)   step_audit ;;
    systemd) step_systemd ;;
    all)     step_build; step_demo; step_pfc; step_audit; step_systemd
             lks_log "done; ./verify.sh then ./cleanup.sh" ;;
    *)       usage ;;
esac
