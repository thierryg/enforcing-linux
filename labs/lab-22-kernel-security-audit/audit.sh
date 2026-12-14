#!/usr/bin/env bash
# labs/lab-22-kernel-security-audit/audit.sh — minimal, READ-ONLY kernel security audit.
#
# Fallback for the full toolkit (scripts/audit/lks-audit). It never writes anything
# except the optional report file named with --output. Safe on any host, as any user;
# a few checks report SKIP when they need root (for example net.core.bpf_jit_harden).
#
# Usage: audit.sh [--json] [--output FILE] [--quiet] [--help]
# Exit:  0 no FAIL, 1 at least one FAIL, 2 usage error.
#
# JSON schema "lks-lab22-audit/1" is consumed by labs/lab-24-remediation-pipeline.
set -euo pipefail

FORMAT=text
OUTPUT=""
QUIET=0
ROOT="${LKS_AUDIT_ROOT:-}"     # prefix for /proc and /sys (fixture trees in tests)

usage() {
    sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --json)     FORMAT=json ;;
        --output|-o) OUTPUT="${2:?--output needs a file}"; shift ;;
        --quiet|-q) QUIET=1 ;;
        --help|-h)  usage; exit 0 ;;
        *) printf 'audit.sh: unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

# ----------------------------------------------------------------- helpers ----
json_str() {
    local s=$1
    s=${s//\\/\\\\}; s=${s//\"/\\\"}
    s=${s//$'\n'/\\n}; s=${s//$'\t'/\\t}; s=${s//$'\r'/\\r}
    printf '"%s"' "$s"
}

# read_first FILE -> first line, or returns 1 (missing) / 2 (unreadable)
read_first() {
    local f="$ROOT$1"
    [[ -e "$f" ]] || return 1
    [[ -r "$f" ]] || return 2
    local line=""
    IFS= read -r line <"$f" 2>/dev/null || [[ -n "$line" ]] || return 2
    printf '%s' "$line"
}

declare -a R_ID=() R_CAT=() R_SEV=() R_TITLE=() R_STATUS=() R_ACTUAL=() R_EXPECTED=() R_REMED=() R_ONEWAY=()
N_PASS=0 N_WARN=0 N_FAIL=0 N_INFO=0 N_SKIP=0

# add ID CATEGORY SEVERITY TITLE STATUS ACTUAL EXPECTED REMEDIATION_JSON ONE_WAY
add() {
    R_ID+=("$1"); R_CAT+=("$2"); R_SEV+=("$3"); R_TITLE+=("$4"); R_STATUS+=("$5")
    R_ACTUAL+=("$6"); R_EXPECTED+=("$7"); R_REMED+=("${8:-null}"); R_ONEWAY+=("${9:-false}")
    case "$5" in
        PASS) N_PASS=$((N_PASS + 1)) ;;  WARN) N_WARN=$((N_WARN + 1)) ;;
        FAIL) N_FAIL=$((N_FAIL + 1)) ;;  INFO) N_INFO=$((N_INFO + 1)) ;;
        *)    N_SKIP=$((N_SKIP + 1)) ;;
    esac
}

# ------------------------------------------------------------ host facts ----
KREL="$(uname -r)"; KVER="$(uname -v)"; ARCH="$(uname -m)"
DISTRO="unknown"
if [[ -r /etc/os-release ]]; then
    DISTRO="$(. /etc/os-release && printf '%s' "${PRETTY_NAME:-${ID:-unknown}}")"
fi
VIRT="unknown"
command -v systemd-detect-virt >/dev/null 2>&1 && VIRT="$(systemd-detect-virt 2>/dev/null || true)"
[[ -n "$VIRT" ]] || VIRT=none

add KRN-001 kernel info "Running kernel release" INFO "$KREL" "supported LTS/stable or vendor kernel"

# --------------------------------------------------------------- LSMs -------
if lsm="$(read_first /sys/kernel/security/lsm)"; then
    if [[ ",$lsm," =~ ,(selinux|apparmor|smack|tomoyo), ]]; then
        add LSM-001 lsm medium "A major MAC LSM is active" PASS "$lsm" "selinux|apparmor|smack|tomoyo in the list"
    else
        add LSM-001 lsm medium "A major MAC LSM is active" WARN "$lsm" "selinux|apparmor|smack|tomoyo in the list"
    fi
    [[ ",$lsm," == *,landlock,* ]] && st=PASS || st=WARN
    add LSM-002 lsm low "Landlock is in the LSM list" "$st" "$lsm" "landlock present"
    [[ ",$lsm," == *,yama,* ]] && st=PASS || st=WARN
    add LSM-003 lsm low "Yama is in the LSM list" "$st" "$lsm" "yama present"
else
    add LSM-001 lsm medium "A major MAC LSM is active" SKIP "securityfs not readable" "/sys/kernel/security/lsm"
fi

# ------------------------------------------------------------ lockdown ------
if ld="$(read_first /sys/kernel/security/lockdown)"; then
    cur="$(sed -n 's/.*\[\([a-z]*\)\].*/\1/p' <<<"$ld")"
    case "$cur" in
        integrity|confidentiality) st=PASS ;;
        *) st=WARN ;;
    esac
    add LCK-001 lockdown medium "Kernel lockdown mode" "$st" "${cur:-unknown} ($ld)" "integrity or confidentiality"
else
    add LCK-001 lockdown medium "Kernel lockdown mode" SKIP "lockdown LSM not present" "integrity or confidentiality"
fi

# --------------------------------------------------------------- taint ------
TAINT_LETTERS=(P F S R M B U D A W C I O E L K X T N)
if t="$(read_first /proc/sys/kernel/tainted)"; then
    flags=""
    for i in "${!TAINT_LETTERS[@]}"; do
        (( (t >> i) & 1 )) && flags+="${TAINT_LETTERS[$i]}"
    done
    if [[ "$t" == 0 ]]; then st=PASS
    elif (( t & (8192 | 4096 | 2 | 8 | 1) )); then st=FAIL     # E O F R P
    else st=WARN; fi
    add TNT-001 kernel high "Kernel taint flags" "$st" "$t${flags:+ ($flags)}" "0"
fi

# ------------------------------------------------- modules and signing ------
if se="$(read_first /sys/module/module/parameters/sig_enforce)"; then
    [[ "$se" == Y ]] && st=PASS || st=WARN
    add MOD-001 modules medium "Module signature enforcement (sig_enforce)" "$st" "$se" "Y"
fi
unsigned="" oot=""
for tf in "$ROOT"/sys/module/*/taint; do
    [[ -r "$tf" ]] || continue
    v="$(<"$tf")"
    m="${tf%/taint}"; m="${m##*/}"
    [[ "$v" == *E* ]] && unsigned+="$m "
    [[ "$v" == *O* ]] && oot+="$m "
done
if [[ -n "$unsigned" ]]; then
    add MOD-002 modules high "No unsigned modules loaded" FAIL "${unsigned% }" "none"
else
    add MOD-002 modules high "No unsigned modules loaded" PASS "none" "none"
fi
if [[ -n "$oot" ]]; then
    add MOD-003 modules medium "No out-of-tree modules loaded" WARN "${oot% }" "none"
else
    add MOD-003 modules medium "No out-of-tree modules loaded" PASS "none" "none"
fi

# ------------------------------------------------------------ cmdline -------
if cl="$(read_first /proc/cmdline)"; then
    bad=""
    for w in $cl; do
        case "$w" in
            mitigations=off|nokaslr|nopti|nosmap|nosmep|noexec=off|selinux=0|apparmor=0|enforcing=0|\
            module.sig_enforce=0|lockdown=none|spectre_v2=off|spec_store_bypass_disable=off|init_on_alloc=0|\
            slab_nomerge=0|page_poison=0|ima_appraise=off|efi=disable_early_pci_dma)
                bad+="$w " ;;
        esac
    done
    add CMD-001 cmdline info "Kernel command line" INFO "$cl" "-"
    if [[ -n "$bad" ]]; then
        add CMD-002 cmdline high "No security-weakening boot parameters" FAIL "${bad% }" "none of mitigations=off, nokaslr, nopti, selinux=0, ..."
    else
        add CMD-002 cmdline high "No security-weakening boot parameters" PASS "none" "none"
    fi
fi

# ------------------------------------------------------------- sysctls ------
# key|op|threshold|recommended|severity|one_way(true/false)
SYSCTLS=(
    "kernel.kptr_restrict|ge|1|2|medium|false"
    "kernel.dmesg_restrict|eq|1|1|medium|false"
    "kernel.unprivileged_bpf_disabled|ge|1|2|high|false"
    "kernel.perf_event_paranoid|ge|2|2|medium|false"
    "kernel.yama.ptrace_scope|ge|1|1|medium|false"
    "kernel.kexec_load_disabled|eq|1|1|low|true"
    "kernel.randomize_va_space|eq|2|2|high|false"
    "fs.protected_symlinks|eq|1|1|medium|false"
    "fs.protected_hardlinks|eq|1|1|medium|false"
    "fs.protected_fifos|ge|1|2|low|false"
    "fs.protected_regular|ge|1|2|low|false"
    "fs.suid_dumpable|eq|0|0|medium|false"
    "dev.tty.ldisc_autoload|eq|0|0|low|false"
    "vm.unprivileged_userfaultfd|eq|0|0|low|false"
    "net.core.bpf_jit_harden|ge|1|2|medium|false"
    "net.ipv4.tcp_syncookies|eq|1|1|low|false"
    "net.ipv4.conf.all.rp_filter|ge|1|1|low|false"
    "net.ipv4.conf.all.accept_redirects|eq|0|0|low|false"
    "net.ipv4.conf.all.send_redirects|eq|0|0|low|false"
    "net.ipv4.conf.all.accept_source_route|eq|0|0|low|false"
    "net.ipv6.conf.all.accept_redirects|eq|0|0|low|false"
)
n=0
for row in "${SYSCTLS[@]}"; do
    IFS='|' read -r key op thr rec sev oneway <<<"$row"
    n=$((n + 1)); id="$(printf 'SYS-%03d' "$n")"
    path="/proc/sys/${key//.//}"
    exp="$op $thr (recommended $rec)"
    remed="{\"type\":\"sysctl\",\"key\":$(json_str "$key"),\"value\":$(json_str "$rec")}"
    if val="$(read_first "$path")"; then
        ok=1
        case "$op" in
            eq) [[ "$val" == "$thr" ]] || ok=0 ;;
            ge) [[ "$val" =~ ^-?[0-9]+$ ]] && (( val >= thr )) || ok=0 ;;
        esac
        if [[ $ok == 1 ]]; then
            add "$id" sysctl "$sev" "sysctl $key" PASS "$val" "$exp" "$remed" "$oneway"
        elif [[ "$sev" == high ]]; then
            add "$id" sysctl "$sev" "sysctl $key" FAIL "$val" "$exp" "$remed" "$oneway"
        else
            add "$id" sysctl "$sev" "sysctl $key" WARN "$val" "$exp" "$remed" "$oneway"
        fi
    else
        rc=$?
        [[ $rc == 1 ]] && why="not present on this kernel" || why="not readable (needs root)"
        add "$id" sysctl "$sev" "sysctl $key" SKIP "$why" "$exp" "$remed" "$oneway"
    fi
done

# --------------------------------------------- CPU vulnerability files -----
n=0
for vf in "$ROOT"/sys/devices/system/cpu/vulnerabilities/*; do
    [[ -r "$vf" ]] || continue
    n=$((n + 1)); name="${vf##*/}"; v="$(<"$vf")"
    case "$v" in
        "Not affected"*|Mitigation*) st=PASS ;;
        Vulnerable*) st=FAIL ;;
        *) st=INFO ;;
    esac
    add "$(printf 'VUL-%03d' "$n")" cpu-vuln high "CPU vulnerability: $name" "$st" "$v" "Not affected | Mitigation: ..."
done

# ------------------------------------------------------------- output -------
emit_text() {
    printf 'Kernel security audit (lab 22, read-only) — %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'Kernel: %s  Arch: %s  Distro: %s  Virt: %s  UID: %s\n\n' "$KREL" "$ARCH" "$DISTRO" "$VIRT" "$(id -u)"
    local i
    for i in "${!R_ID[@]}"; do
        if [[ $QUIET == 1 && "${R_STATUS[$i]}" =~ ^(PASS|INFO)$ ]]; then continue; fi
        printf '[%-4s] %-8s %-46s %s\n' "${R_STATUS[$i]}" "${R_ID[$i]}" "${R_TITLE[$i]}" "${R_ACTUAL[$i]}"
    done
    printf '\nSummary: %d PASS, %d WARN, %d FAIL, %d INFO, %d SKIP\n' \
        "$N_PASS" "$N_WARN" "$N_FAIL" "$N_INFO" "$N_SKIP"
}

emit_json() {
    local i sep=""
    printf '{\n  "schema": "lks-lab22-audit/1",\n'
    printf '  "generated": %s,\n' "$(json_str "$(date -u +%Y-%m-%dT%H:%M:%SZ)")"
    printf '  "kernel": {"release": %s, "version": %s, "arch": %s},\n' \
        "$(json_str "$KREL")" "$(json_str "$KVER")" "$(json_str "$ARCH")"
    printf '  "distro": %s, "virt": %s, "uid": %s,\n' "$(json_str "$DISTRO")" "$(json_str "$VIRT")" "$(id -u)"
    printf '  "checks": [\n'
    for i in "${!R_ID[@]}"; do
        printf '%s    {"id": %s, "category": %s, "severity": %s, "title": %s, "status": %s, "actual": %s, "expected": %s, "remediation": %s, "one_way": %s}' \
            "$sep" "$(json_str "${R_ID[$i]}")" "$(json_str "${R_CAT[$i]}")" "$(json_str "${R_SEV[$i]}")" \
            "$(json_str "${R_TITLE[$i]}")" "$(json_str "${R_STATUS[$i]}")" "$(json_str "${R_ACTUAL[$i]}")" \
            "$(json_str "${R_EXPECTED[$i]}")" "${R_REMED[$i]}" "${R_ONEWAY[$i]}"
        sep=$',\n'
    done
    printf '\n  ],\n  "summary": {"pass": %d, "warn": %d, "fail": %d, "info": %d, "skip": %d}\n}\n' \
        "$N_PASS" "$N_WARN" "$N_FAIL" "$N_INFO" "$N_SKIP"
}

if [[ -n "$OUTPUT" ]]; then
    if [[ "$FORMAT" == json ]]; then emit_json >"$OUTPUT"; else emit_text >"$OUTPUT"; fi
else
    if [[ "$FORMAT" == json ]]; then emit_json; else emit_text; fi
fi

[[ $N_FAIL -eq 0 ]]
