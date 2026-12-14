#!/usr/bin/env bash
# scripts/hardening/remediate.sh — generate (and optionally apply) remediation actions
# from an lks-audit JSON report.  [LAB ONLY for --apply]
#
# DRY-RUN BY DEFAULT: without --apply nothing is changed; the script prints a reviewable
# shell plan (or writes it with --plan FILE). With --apply it additionally requires:
#   * root (the actions edit /etc and run sysctl/systemctl/package managers)
#     [ROOT REQUIRED: writes /etc/sysctl.d, /etc/ssh/sshd_config.d, installs packages];
#   * an interactive terminal and typing the exact confirmation phrase;
#   * a report generated on this host (hostname and kernel must match) unless --force-host.
# Risky items (firewall enablement, IP forwarding, one-way sysctls, mount options, PAM,
# MAC policy) are NEVER automated; they are listed as manual steps.
#
# Usage: remediate.sh [--plan FILE] [--only IDS] [--family F] [--apply] [--force-host] REPORT.json
# Exit:  0 ok (plan generated / applied), 3 usage error, 4 input error, 5 refused.
set -euo pipefail

here=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)
scripts=$(cd "$here/.." && pwd)
catalog=$scripts/audit/catalog.psv
DROPIN_SYSCTL=/etc/sysctl.d/99-lks-remediation.conf
DROPIN_SSHD=/etc/ssh/sshd_config.d/99-lks-remediation.conf

usage() { sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; }

APPLY=0 PLAN="" ONLY="" FAMILY="" FORCE_HOST=0 REPORT=""
while (( $# )); do
    case $1 in
        --apply) APPLY=1 ;;
        --plan) PLAN=${2:?}; shift ;;
        --only) ONLY=${2:?}; shift ;;
        --family) FAMILY=${2:?}; shift ;;
        --force-host) FORCE_HOST=1 ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "remediate: unknown option $1" >&2; exit 3 ;;
        *) [[ -z $REPORT ]] || { echo "remediate: one report only" >&2; exit 3; }; REPORT=$1 ;;
    esac
    shift
done
[[ -n $REPORT ]] || { usage >&2; exit 3; }
[[ -r $REPORT ]] || { echo "remediate: cannot read $REPORT" >&2; exit 4; }

# ------------------------------------------------------------- parse report --
# Emits: "HOST\t<hostname>\t<kernel>\t<family>" then one "FAIL\t<id>" / "WARN\t<id>" per line.
parse_report() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -I - "$1" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if d.get("schema_version") != "1.0" or d.get("tool", {}).get("name") != "lks-audit":
    sys.exit("not an lks-audit 1.0 report")
h = d["host"]
print("HOST\t%s\t%s\t%s" % (h.get("hostname", ""), h.get("kernel_release", ""), h.get("family", "unknown")))
for r in d["results"]:
    if r["status"] in ("FAIL", "WARN"):
        print("%s\t%s" % (r["status"], r["id"]))
PY
    elif command -v jq >/dev/null 2>&1; then
        jq -r '"HOST\t\(.host.hostname)\t\(.host.kernel_release)\t\(.host.family)",
               (.results[] | select(.status=="FAIL" or .status=="WARN") | "\(.status)\t\(.id)")' "$1"
    else
        echo "remediate: needs python3 or jq to read JSON" >&2; return 4
    fi
}
parsed=$(parse_report "$REPORT") || { echo "remediate: invalid report" >&2; exit 4; }
IFS=$'\t' read -r _ R_HOST R_KERNEL R_FAMILY <<<"$(head -n1 <<<"$parsed")"
mapfile -t FINDINGS < <(tail -n +2 <<<"$parsed")
FAMILY=${FAMILY:-$R_FAMILY}

declare -A PARAM=() TITLE=() REM=()
while IFS='|' read -r id _mod _sev _root _kind param title _rat rem _refs; do
    [[ -z $id || $id == \#* ]] && continue
    PARAM[$id]=$param; TITLE[$id]=$title; REM[$id]=$rem
done <"$catalog"

selected() { [[ -z $ONLY ]] && return 0; local p; local IFS=','; for p in $ONLY; do
    # shellcheck disable=SC2053
    [[ $1 == $p ]] && return 0; done; return 1; }

# ------------------------------------------------------------- build plan ----
# Never automated (risk of lock-out, breaking workloads or one-way switches):
declare -A MANUAL_ONLY=([KSC-008]=1 [KSC-021]=1 [KSC-018]=1 [KSC-019]=1 [KSC-020]=1 [NSC-001]=1 [NSC-002]=1
                        [NSC-016]=1 [NSC-017]=1 [SYS-021]=1 [SYS-070]=1 [SYS-071]=1 [SYS-072]=1 [SYS-073]=1
                        [SYS-074]=1 [SYS-040]=1 [SYS-041]=1 [SYS-042]=1 [KRN-014]=1 [KRN-012]=1 [KRN-013]=1)
sysctl_lines=() sshd_lines=() actions=() manual=()

pkg_install() { # family pkg-per-family...  -> command string
    case $FAMILY in
        debian) echo "apt-get install -y $1" ;;
        rhel)   echo "dnf install -y $2" ;;
        suse)   echo "zypper --non-interactive install $3" ;;
        arch)   echo "pacman -S --needed --noconfirm $4" ;;
        alpine) echo "apk add $5" ;;
        *)      echo "" ;;
    esac
}
svc_enable() {
    if [[ $FAMILY == alpine ]]; then echo "rc-update add $1 default && rc-service $1 start"
    else echo "systemctl enable --now $1"; fi
}

for f in "${FINDINGS[@]}"; do
    st=${f%%$'\t'*}; id=${f#*$'\t'}
    selected "$id" || continue
    if [[ -n ${MANUAL_ONLY[$id]:-} ]]; then manual+=("$id [$st] ${TITLE[$id]}: ${REM[$id]}"); continue; fi
    case $id in
        KSC-*|NSC-*)
            read -r key op val <<<"${PARAM[$id]%%;*}"
            case $op in '=='|'>=') ;; *) manual+=("$id: ${REM[$id]}"); continue ;; esac
            sysctl_lines+=("$key = $val  # $id ${TITLE[$id]}") ;;
        SYS-030) sshd_lines+=("PermitRootLogin no  # SYS-030") ;;
        SYS-031) sshd_lines+=("PasswordAuthentication no  # SYS-031 (ensure key access first!)"
                              "KbdInteractiveAuthentication no  # SYS-031") ;;
        SYS-032) sshd_lines+=("PermitEmptyPasswords no  # SYS-032") ;;
        SYS-033) sshd_lines+=("X11Forwarding no  # SYS-033") ;;
        SYS-034) sshd_lines+=("MaxAuthTries 4  # SYS-034") ;;
        SYS-009) actions+=("# SYS-009 account database permissions"
                           "chmod 0644 /etc/passwd /etc/group"
                           "chmod o-rwx,g-w /etc/shadow /etc/gshadow 2>/dev/null || true") ;;
        SYS-022)
            c=$(pkg_install auditd audit audit audit audit)
            if [[ -n $c ]]; then actions+=("# SYS-022 install and enable auditd" "$c" "$(svc_enable auditd)")
            else manual+=("$id: ${REM[$id]} (no package mapping for family $FAMILY)"); fi ;;
        SYS-093)
            case $FAMILY in
                debian) actions+=("# SYS-093 automatic security updates" "apt-get install -y unattended-upgrades"
                                  "dpkg-reconfigure -f noninteractive unattended-upgrades") ;;
                rhel)   actions+=("# SYS-093 automatic security updates" "dnf install -y dnf-automatic"
                                  "systemctl enable --now dnf-automatic-install.timer  # review /etc/dnf/automatic.conf upgrade_type") ;;
                *)      manual+=("$id: ${REM[$id]}") ;;
            esac ;;
        SYS-092)
            case $FAMILY in
                debian) actions+=("# SYS-092 install pending updates" "apt-get update" "apt-get -y upgrade") ;;
                rhel)   actions+=("# SYS-092 install pending security updates" "dnf -y upgrade --security") ;;
                suse)   actions+=("# SYS-092 install security patches" "zypper --non-interactive patch --category security") ;;
                arch)   actions+=("# SYS-092 full upgrade (Arch has no partial upgrades)" "pacman -Syu --noconfirm") ;;
                alpine) actions+=("# SYS-092 upgrade" "apk upgrade --update-cache") ;;
                *)      manual+=("$id: ${REM[$id]}") ;;
            esac ;;
        SYS-080) actions+=("# SYS-080 cron permissions"
                           "chown root:root /etc/crontab && chmod 0600 /etc/crontab"
                           "for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do [ -d \"\$d\" ] && chown root:root \"\$d\" && chmod 0700 \"\$d\"; done") ;;
        SYS-096) actions+=("# SYS-096 default umask" "sed -i.lks.bak -E 's/^(UMASK[[:space:]]+).*/\\1027/' /etc/login.defs") ;;
        *) manual+=("$id [$st] ${TITLE[$id]:-?}: ${REM[$id]:-see docs/21-audit}") ;;
    esac
done

render_plan() {
    printf '#!/bin/sh\n# lks-audit remediation plan — generated %s from %s\n' "$(date -u +%FT%TZ)" "$REPORT"
    printf '# report host: %s, kernel %s, family %s\n' "$R_HOST" "$R_KERNEL" "$FAMILY"
    printf '# REVIEW EVERY LINE. Test in a disposable VM first. [LAB ONLY]\nset -eu\n\n'
    if (( ${#sysctl_lines[@]} )); then
        printf '# --- sysctl drop-in (%d settings)\n' "${#sysctl_lines[@]}"
        printf '[ -f %s ] && cp -p %s %s.lks.bak\n' "$DROPIN_SYSCTL" "$DROPIN_SYSCTL" "$DROPIN_SYSCTL"
        printf "cat > %s <<'EOF'\n# Generated by scripts/hardening/remediate.sh\n" "$DROPIN_SYSCTL"
        printf '%s\n' "${sysctl_lines[@]}"
        printf 'EOF\nsysctl -p %s\n\n' "$DROPIN_SYSCTL"
    fi
    if (( ${#sshd_lines[@]} )); then
        printf '# --- sshd drop-in (needs "Include /etc/ssh/sshd_config.d/*.conf" at the top of sshd_config)\n'
        printf 'grep -qi "^Include /etc/ssh/sshd_config.d/" /etc/ssh/sshd_config || { echo "sshd_config lacks Include; edit manually" >&2; exit 1; }\n'
        printf "cat > %s <<'EOF'\n" "$DROPIN_SSHD"
        printf '%s\n' "${sshd_lines[@]}"
        printf 'EOF\nchmod 0600 %s\nsshd -t && (systemctl reload ssh 2>/dev/null || systemctl reload sshd)\n\n' "$DROPIN_SSHD"
    fi
    if (( ${#actions[@]} )); then printf '# --- other actions\n'; printf '%s\n' "${actions[@]}"; printf '\n'; fi
    if (( ${#manual[@]} )); then
        printf '# --- MANUAL (not automated: risk of lock-out, workload breakage or one-way switches)\n'
        printf '#   %s\n' "${manual[@]}"
    fi
    printf '# end of plan: %d sysctl, %d sshd, %d other lines, %d manual items\n' \
        "${#sysctl_lines[@]}" "${#sshd_lines[@]}" "${#actions[@]}" "${#manual[@]}"
}

plan_text=$(render_plan)
if [[ -n $PLAN ]]; then
    printf '%s\n' "$plan_text" >"$PLAN" || { echo "remediate: cannot write $PLAN" >&2; exit 4; }
    echo "remediate: plan written to $PLAN (dry-run, nothing changed)" >&2
else
    printf '%s\n' "$plan_text"
fi

(( APPLY )) || { echo "remediate: DRY-RUN — no change made. Re-run with --apply to execute (root, interactive)." >&2; exit 0; }

# ------------------------------------------------------------------ apply ----
refuse() { echo "remediate: REFUSED: $*" >&2; exit 5; }
[[ $(id -u) -eq 0 ]] || refuse "--apply needs root"
[[ -t 0 && -t 1 ]] || refuse "--apply needs an interactive terminal (no pipes, no CI)"
if (( ! FORCE_HOST )); then
    [[ $R_HOST == "$(uname -n)" ]] || refuse "report host '$R_HOST' is not this host '$(uname -n)'"
    [[ $R_KERNEL == "$(uname -r)" ]] || refuse "report kernel '$R_KERNEL' differs from running '$(uname -r)'; re-audit first"
fi
phrase="APPLY $(uname -n)"
printf '\nAbout to modify this system. Type exactly "%s" to continue: ' "$phrase"
read -r answer
[[ $answer == "$phrase" ]] || refuse "confirmation phrase not entered"
tmp=$(mktemp)
trap 'rm -f -- "$tmp"' EXIT
printf '%s\n' "$plan_text" >"$tmp"
logger -t lks-remediate "applying plan from $REPORT" 2>/dev/null || true
sh "$tmp"
echo "remediate: applied. Re-run scripts/audit/lks-audit to verify." >&2
