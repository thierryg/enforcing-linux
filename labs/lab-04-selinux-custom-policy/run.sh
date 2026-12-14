#!/usr/bin/env bash
# Lab 04 - write, build and load a custom SELinux policy module for a tiny
# daemon; provoke and read denials; review (do not blindly load) audit2allow.  [LAB ONLY]
#
# Usage: sudo ./run.sh [--dry-run] [--i-am-in-a-lab-vm] <step>
#   build    install the toolchain, compile lab04d and lab04d.pp (version 1.0.0)
#   install  semodule -i, label the port, install binary/config/unit, start
#   test     show the domain transition and talk to the daemon
#   denials  read the denials (missing log rules + the /etc/shadow probe),
#            then print audit2allow -w / plain / -R output FOR REVIEW ONLY
#   fix      grant only the log rules (version 1.0.1), reload, restart
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

LAB_DIR="$(dirname "$(readlink -f "$0")")"
SRC="$LAB_DIR/src"
WORK=/root/lks-lab04           # audit2allow review files land here
PORT=9404
STEP="${1:-}"

usage() { sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 2; }
[[ -n "$STEP" ]] || usage

show() { printf '\n$ %s\n' "$*"; "$@" 2>&1 || true; }
talk() {   # one request over bash's /dev/tcp; prints the reply or the error
    if exec 3<>"/dev/tcp/127.0.0.1/$PORT"; then
        head -n1 <&3; exec 3<&- 3>&-
    else
        echo "connect to 127.0.0.1:$PORT failed"
    fi
}

step_build() {
    lks_require_lab_vm
    lks_need_root
    lks_detect_distro
    [[ "$LKS_DISTRO_FAMILY" == rhel || "$LKS_DRY_RUN" == 1 ]] \
        || lks_die "this lab targets Fedora / Rocky (found $LKS_DISTRO_ID)"
    lks_pkg_install gcc make selinux-policy-devel policycoreutils-devel \
        policycoreutils-python-utils setools-console setroubleshoot-server audit
    lks_run systemctl enable --now auditd
    lks_run make -C "$SRC" clean
    lks_run make -C "$SRC"
    [[ "$LKS_DRY_RUN" == 1 ]] || ls -l "$SRC/lab04d" "$SRC/lab04d.pp"
}

step_install() {
    lks_require_lab_vm
    lks_need_root
    [[ "$LKS_DRY_RUN" == 1 || -f "$SRC/lab04d.pp" ]] || lks_die "run '$0 build' first"
    lks_log "1/4 load the module (priority 400 = local modules)"
    lks_run semodule -X 400 -i "$SRC/lab04d.pp"
    lks_log "2/4 bind tcp/$PORT to lab04d_port_t"
    lks_run sh -c "semanage port -a -t lab04d_port_t -p tcp $PORT 2>/dev/null || semanage port -m -t lab04d_port_t -p tcp $PORT"
    lks_log "3/4 install files, then label them from lab04d.fc"
    lks_run install -m 0755 "$SRC/lab04d" /usr/local/sbin/lab04d
    lks_run install -d -m 0755 /etc/lab04d /var/lib/lab04d /var/log/lab04d
    lks_run install -m 0644 "$SRC/lab04d.conf" /etc/lab04d/lab04d.conf
    lks_run install -m 0644 "$SRC/lab04d.service" /etc/systemd/system/lab04d.service
    lks_run restorecon -Rv /usr/local/sbin/lab04d /etc/lab04d /var/lib/lab04d \
        /var/log/lab04d /etc/systemd/system/lab04d.service
    lks_log "4/4 start the service"
    lks_run systemctl daemon-reload
    lks_run systemctl enable --now lab04d.service
}

step_test() {
    show sh -c 'semodule -lfull | grep lab04d'
    show ls -Z /usr/local/sbin/lab04d /etc/lab04d/lab04d.conf
    show sh -c 'ps -eZ | grep lab04d | grep -v grep'
    show sh -c "semanage port -l | grep lab04d"
    show sesearch -T -s init_t -t lab04d_exec_t -c process
    printf '\n$ talk to 127.0.0.1:%s\n' "$PORT"; talk
    show cat /var/lib/lab04d/heartbeat
    show ls -laZ /var/log/lab04d
}

step_denials() {
    lks_require_lab_vm
    lks_need_root
    lks_log "turn the /etc/shadow probe on and restart"
    lks_run sed -i 's/^probe_shadow=.*/probe_shadow=1/' /etc/lab04d/lab04d.conf
    lks_run systemctl restart lab04d.service
    [[ "$LKS_DRY_RUN" == 1 ]] && { lks_log "dry run: skipping the read-only analysis"; return 0; }
    sleep 1; talk >/dev/null
    show journalctl -u lab04d --no-pager -n 6 -o cat
    show ausearch -m AVC -ts recent -c lab04d -i
    install -d -m 0700 "$WORK"
    ausearch -m AVC -ts recent -c lab04d --raw > "$WORK/avc.raw" 2>/dev/null || true
    [[ -s "$WORK/avc.raw" ]] || lks_die "no lab04d AVC found; is the module loaded and enforcing?"
    lks_log "audit2allow -w : WHY each access was denied"
    audit2allow -w -i "$WORK/avc.raw" | tee "$WORK/audit2allow-why.txt"
    lks_log "audit2allow    : raw allow rules it would add (REVIEW, do not load)"
    audit2allow -i "$WORK/avc.raw" | tee "$WORK/audit2allow-raw.te"
    lks_log "audit2allow -R : the same, as reference-policy interfaces"
    [[ -s /var/lib/sepolgen/interface_info ]] || sepolgen-ifgen
    audit2allow -R -i "$WORK/avc.raw" | tee "$WORK/audit2allow-refpolicy.te"
    lks_warn "the shadow_t line is the attack, not a bug in the policy. Next: sudo $0 fix"
}

step_fix() {
    lks_require_lab_vm
    lks_need_root
    lks_log "grant only the log rules (uncomment #LAB04-STEP2), bump to 1.0.1"
    lks_run sed -i -e 's/^#LAB04-STEP2 //' \
        -e 's/^policy_module(lab04d, 1\.0\.0)/policy_module(lab04d, 1.0.1)/' "$SRC/lab04d.te"
    lks_run make -C "$SRC" lab04d.pp
    lks_run semodule -X 400 -i "$SRC/lab04d.pp"
    lks_run systemctl restart lab04d.service
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        sleep 1; talk >/dev/null
        show tail -n 4 /var/log/lab04d/lab04d.log
        show sh -c 'semodule -lfull | grep lab04d'
        show sesearch -A -s lab04d_t -t shadow_t
    fi
}

case "$STEP" in
    build)   step_build ;;
    install) step_install ;;
    test)    step_test ;;
    denials) step_denials ;;
    fix)     step_fix ;;
    *)       usage ;;
esac
