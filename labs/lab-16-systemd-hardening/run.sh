#!/usr/bin/env bash
# Lab 16 - harden a systemd service and measure it with systemd-analyze
# security, before and after.  [LAB ONLY] Installs a unit in /etc/systemd.
#
# Usage: sudo ./run.sh [--dry-run] [--i-am-in-a-lab-vm] <step>
#   baseline  install the deliberately unhardened lks-demo.service, start it, score it
#   harden    add the 50-lks-hardening.conf drop-in, restart, score again
#   probe     look at the running service from outside (status, caps, seccomp, mounts)
#   all       baseline, harden, probe
# And, without root and on any host with systemd >= 250 (changes nothing):
#   ./run.sh offline   score both versions with --offline=true in a staging root
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
UNIT=lks-demo.service
UNIT_DIR=/etc/systemd/system
DROPIN_DIR="$UNIT_DIR/$UNIT.d"
DOCROOT=/srv/lks-demo
STATE="${LKS_LAB16_DIR:-/root/lks-lab16}"
STEP="${1:-}"

usage() { sed -n '5,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ -n "$STEP" ]] || usage

systemd_version() { systemctl --version 2>/dev/null | awk 'NR==1 {print $2}'; }

# offline: read-only for the system; the staging root is a private temp dir.
step_offline() {
    lks_need_cmd systemd-analyze
    local v; v="$(systemd_version)"
    [[ "${v:-0}" -ge 250 ]] || lks_die "systemd $v: --offline/--root/--threshold need systemd >= 250"
    local root; root="$(mktemp -d)"
    # shellcheck disable=SC2064  # expand now: the trap must remove THIS dir
    trap "rm -rf -- '$root'" EXIT
    mkdir -p "$root$DROPIN_DIR"
    cp "$SRC/lks-demo.service" "$root$UNIT_DIR/"
    echo "== baseline (unit file only)"
    systemd-analyze security --offline=true --root="$root" "$UNIT" | tail -n 1
    cp "$SRC/50-lks-hardening.conf" "$root$DROPIN_DIR/"
    echo "== hardened (unit + drop-in)"
    systemd-analyze security --offline=true --root="$root" "$UNIT" | tail -n 1
    echo "== remaining exposure items"
    systemd-analyze security --offline=true --root="$root" "$UNIT" | grep '^✗' | cut -c1-60 || true
    # --threshold=N: exit status != 0 when exposure x 10 exceeds N (CI gate).
    if systemd-analyze security --offline=true --root="$root" --threshold=20 "$UNIT" >/dev/null; then
        echo "== CI gate --threshold=20: PASS"
    else
        echo "== CI gate --threshold=20: FAIL"
    fi
}
if [[ "$STEP" == offline ]]; then step_offline; exit 0; fi

lks_require_lab_vm      # before ANY state change
lks_need_root

score() {   # score LABEL -> prints and records the overall exposure line
    if [[ "$LKS_DRY_RUN" == 1 ]]; then lks_run systemd-analyze security "$UNIT"; return 0; fi
    local line; line="$(systemd-analyze security --no-pager "$UNIT" | tail -n 1)"
    echo "$line"
    echo "$1: $line" >> "$STATE/scores.txt"
}

fetch() {
    if [[ "$LKS_DRY_RUN" == 1 ]]; then lks_run curl -fsS http://127.0.0.1:8016/; return 0; fi
    local i
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if curl -fsS --max-time 2 http://127.0.0.1:8016/ 2>/dev/null; then return 0; fi
        sleep 0.3
    done
    lks_warn "no answer on 127.0.0.1:8016 after $i tries: journalctl -u $UNIT -n 30"
    return 1
}

step_baseline() {
    lks_need_cmd systemctl systemd-analyze python3 curl
    lks_run install -d -m 0700 "$STATE"
    lks_run install -d -m 0755 "$DOCROOT"
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        lks_run tee "$DOCROOT/index.html" <<<"lab 16 OK"
    else
        echo "lab 16 OK" > "$DOCROOT/index.html"; chmod 0644 "$DOCROOT/index.html"
        : > "$STATE/scores.txt"
    fi
    lks_run install -m 0644 "$SRC/lks-demo.service" "$UNIT_DIR/$UNIT"
    lks_run rm -f "$DROPIN_DIR/50-lks-hardening.conf"
    lks_run systemctl daemon-reload
    lks_run systemctl restart "$UNIT"
    lks_log "baseline service answers:"
    fetch
    lks_log "baseline exposure (root, all capabilities, full filesystem view):"
    score baseline
}

step_harden() {
    lks_run install -d -m 0755 "$DROPIN_DIR"
    lks_run install -m 0644 "$SRC/50-lks-hardening.conf" "$DROPIN_DIR/"
    lks_run systemctl daemon-reload
    lks_run systemctl restart "$UNIT"
    if [[ "$LKS_DRY_RUN" != 1 ]] && ! systemctl is-active --quiet "$UNIT"; then
        journalctl -u "$UNIT" -n 20 --no-pager || true
        lks_die "$UNIT failed under the hardening drop-in (see README 10)"
    fi
    lks_log "hardened service still answers:"
    fetch
    lks_log "hardened exposure:"
    score hardened
    [[ "$LKS_DRY_RUN" == 1 ]] || cat "$STATE/scores.txt"
}

step_probe() {
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        lks_run systemctl show -p MainPID --value "$UNIT"
        lks_run nsenter -t '<MainPID>' -m -- ls -A /root
        return 0
    fi
    local pid; pid="$(systemctl show -p MainPID --value "$UNIT")"
    [[ "$pid" -gt 0 ]] || lks_die "$UNIT is not running"
    echo "== identity:   $(ps -o user=,uid=,gid= -p "$pid")"
    echo "== /proc/$pid/status:"
    grep -E '^(NoNewPrivs|Seccomp|Seccomp_filters|CapInh|CapPrm|CapEff|CapBnd|CapAmb):' "/proc/$pid/status"
    echo "== namespaces differing from PID 1:"
    local ns
    for ns in mnt user pid net uts ipc cgroup; do
        [[ "$(readlink "/proc/$pid/ns/$ns")" != "$(readlink "/proc/1/ns/$ns")" ]] && echo "   $ns"
    done
    echo "== inside its mount namespace (as root, so only mounts can stop us):"
    printf '   ls -A /root      -> %s\n' "$(nsenter -t "$pid" -m -- ls -A /root 2>&1 | head -n1 || true)"
    printf '   ls /etc/ssh      -> %s\n' "$(nsenter -t "$pid" -m -- ls /etc/ssh 2>&1 | head -n1 || true)"
    printf '   touch /usr/x     -> %s\n' "$(nsenter -t "$pid" -m -- touch /usr/lks-x 2>&1 || true)"
    printf '   ls /dev | wc -l  -> %s\n' "$(nsenter -t "$pid" -m -- ls /dev | wc -l)"
    printf '   mounts of /tmp   -> %s\n' "$(nsenter -t "$pid" -m -- findmnt -no SOURCE,FSTYPE /tmp 2>&1 || true)"
}

case "$STEP" in
    baseline) step_baseline ;;
    harden)   step_harden ;;
    probe)    step_probe ;;
    all)      step_baseline; step_harden; step_probe
              lks_log "done; ./verify.sh then ./cleanup.sh" ;;
    *)        usage ;;
esac
