# shellcheck shell=bash
# scripts/reporting/render.sh — report rendering for lks-audit (text, JSON, CSV).
#
# Library sourced by scripts/audit/lks-audit after the checks have run. Input: the
# record file ($LKS_RECORDS: id<US>status<US>detail per line) joined with the catalog
# arrays loaded by lib.sh. Output formats share one data model; the JSON layout is
# described by scripts/audit/python/lksaudit/schema/report.schema.json.
#
# Score (operational indicator, NOT a certification): severity weights
#   critical 10, high 6, medium 3, low 1, info 0
#   score = 100 * sum(w * credit) / sum(w) over checks with status PASS, WARN or FAIL,
#   credit = 1 for PASS, 0.5 for WARN, 0 for FAIL. SKIPPED/NA/INFO/ERROR are excluded
#   and reported through "coverage" = scored weight / (scored + skipped + error weight).

declare -gA LKS_W=([critical]=10 [high]=6 [medium]=3 [low]=1 [info]=0)
declare -gA LKS_CNT=()
LKS_SCORE="" LKS_COVERAGE="" LKS_WORST_FAIL=none

lks_json_escape() {
    local s=$1 out="" c i
    s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\t'/\\t}; s=${s//$'\n'/\\n}; s=${s//$'\r'/\\r}
    # Remaining control characters -> \u00XX
    if [[ $s =~ [[:cntrl:]] ]]; then
        for (( i=0; i<${#s}; i++ )); do
            c=${s:i:1}
            if [[ $c =~ [[:cntrl:]] ]]; then printf -v c '\\u%04x' "'$c"; fi
            out+=$c
        done
        s=$out
    fi
    printf '%s' "$s"
}
lks_csv_escape() { local s=${1//\"/\"\"}; printf '"%s"' "$s"; }

# Compute counts, score, coverage and worst failing severity.
lks_compute_summary() {
    local id st det w earned=0 possible=0 lost=0 total=0
    LKS_CNT=([PASS]=0 [FAIL]=0 [WARN]=0 [INFO]=0 [SKIPPED]=0 [NA]=0 [ERROR]=0)
    local rank_worst=0
    declare -A rank=([info]=0 [low]=1 [medium]=2 [high]=3 [critical]=4)
    while IFS=$LKS_SEP read -r id st det; do
        total=$((total+1))
        LKS_CNT[$st]=$(( ${LKS_CNT[$st]:-0} + 1 ))
        w=${LKS_W[${LKS_C_SEV[$id]:-info}]:-0}
        case $st in
            PASS) earned=$((earned + 2*w)); possible=$((possible + 2*w)) ;;
            WARN) earned=$((earned + w));   possible=$((possible + 2*w)) ;;
            FAIL) possible=$((possible + 2*w))
                  local r=${rank[${LKS_C_SEV[$id]:-info}]:-0}
                  (( r > rank_worst )) && { rank_worst=$r; LKS_WORST_FAIL=${LKS_C_SEV[$id]}; }
                  [[ $LKS_WORST_FAIL == none && $r -eq 0 ]] && LKS_WORST_FAIL=info ;;
            SKIPPED|ERROR) lost=$((lost + 2*w)) ;;
        esac
    done <"$LKS_RECORDS"
    LKS_CNT[TOTAL]=$total
    if (( possible > 0 )); then
        LKS_SCORE=$(awk -v e="$earned" -v p="$possible" 'BEGIN{printf "%.1f", 100*e/p}')
        LKS_COVERAGE=$(awk -v p="$possible" -v l="$lost" 'BEGIN{printf "%.1f", 100*p/(p+l)}')
    else
        LKS_SCORE=null LKS_COVERAGE=0.0
    fi
}

# ------------------------------------------------------------------ text -----
lks_render_text() {
    local id st det sev mod last="" c_reset="" color
    declare -A col=()
    if [[ $LKS_COLOR -eq 1 ]]; then
        col=([PASS]=$'\e[32m' [FAIL]=$'\e[31m' [WARN]=$'\e[33m' [INFO]=$'\e[36m' [SKIPPED]=$'\e[90m' [NA]=$'\e[90m' [ERROR]=$'\e[35m')
        c_reset=$'\e[0m'
    fi
    printf 'Linux Kernel Security audit (lks-audit %s, %s implementation)\n' "$LKS_VERSION" bash
    printf 'Host: %s | %s | kernel %s %s | LSM: %s | privileged: %s\n' \
        "$LKS_HOSTNAME" "${LKS_DISTRO_NAME:-unknown}" "$(lks_kernel_release)" "$(lks_arch)" "${LKS_LSM_LIST:-?}" "${LKS_PRIVILEGED:-false}"
    printf 'Generated: %s\n' "$LKS_STARTED"
    while IFS=$LKS_SEP read -r id st det; do
        sev=${LKS_C_SEV[$id]:-info}; mod=${LKS_C_MODULE[$id]:-?}
        if [[ $LKS_QUIET -eq 1 && $st != FAIL && $st != WARN && $st != ERROR ]]; then continue; fi
        if [[ $mod != "$last" ]]; then printf '\n== %s ==\n' "$mod"; last=$mod; fi
        color=${col[$st]:-}
        printf '%s%-8s%s %-8s %-7s %s\n' "$color" "$st" "$c_reset" "$id" "$sev" "${LKS_C_TITLE[$id]:-}"
        if [[ $LKS_QUIET -eq 0 || $st != PASS ]]; then printf '                          %s\n' "$det"; fi
        if [[ $st == FAIL || $st == WARN ]] && [[ $LKS_VERBOSE -ge 1 || $st == FAIL ]]; then
            printf '                          fix: %s\n' "${LKS_C_REMEDIATION[$id]:-}"
            [[ $LKS_VERBOSE -ge 1 ]] && printf '                          why: %s\n                          ref: %s\n' "${LKS_C_RATIONALE[$id]:-}" "${LKS_C_REFS[$id]:-}"
        fi
    done <"$LKS_RECORDS"
    printf '\n== summary ==\n'
    printf 'checks %d: PASS %d, FAIL %d, WARN %d, INFO %d, SKIPPED %d, N/A %d, ERROR %d\n' \
        "${LKS_CNT[TOTAL]}" "${LKS_CNT[PASS]}" "${LKS_CNT[FAIL]}" "${LKS_CNT[WARN]}" "${LKS_CNT[INFO]}" \
        "${LKS_CNT[SKIPPED]}" "${LKS_CNT[NA]}" "${LKS_CNT[ERROR]}"
    printf 'security score: %s/100 (coverage %s%% of weighted checks)\n' "$LKS_SCORE" "$LKS_COVERAGE"
    printf 'The score is an operational indicator for trend tracking, not a certification or a compliance result.\n'
    if [[ ${LKS_CNT[SKIPPED]} -gt 0 && ${LKS_PRIVILEGED:-false} != true ]]; then
        printf 'Some checks were SKIPPED because they need root; re-run as root for full coverage.\n'
    fi
}

# ------------------------------------------------------------------ json -----
lks_refs_json() {
    local refs=$1 r first=1 out="["
    local IFS=';'
    for r in $refs; do
        [[ -z $r ]] && continue
        (( first )) || out+=","
        first=0
        out+="\"$(lks_json_escape "$r")\""
    done
    printf '%s]' "$out"
}

lks_render_json() {
    local id st det first=1 nr
    local e; e=lks_json_escape
    printf '{\n  "schema_version": "1.0",\n'
    printf '  "tool": {"name": "lks-audit", "implementation": "bash", "version": "%s"},\n' "$LKS_VERSION"
    printf '  "generated_at": "%s",\n' "$LKS_STARTED"
    printf '  "host": {"hostname": "%s", "distro_id": "%s", "distro_name": "%s", "distro_version": "%s", "family": "%s", "pkg_manager": "%s", "init": "%s", "virt": "%s", "kernel_release": "%s", "arch": "%s", "lsm": "%s", "privileged": %s},\n' \
        "$($e "$LKS_HOSTNAME")" "$($e "${LKS_DISTRO_ID:-unknown}")" "$($e "${LKS_DISTRO_NAME:-unknown}")" \
        "$($e "${LKS_DISTRO_VERSION:-}")" "$($e "${LKS_DISTRO_FAMILY:-unknown}")" "$($e "${LKS_PKG_MANAGER:-unknown}")" \
        "$($e "${LKS_INIT:-unknown}")" "$($e "${LKS_VIRT:-unknown}")" "$($e "$(lks_kernel_release)")" "$($e "$(lks_arch)")" \
        "$($e "${LKS_LSM_LIST:-}")" "${LKS_PRIVILEGED:-false}"
    printf '  "summary": {"total": %d, "pass": %d, "fail": %d, "warn": %d, "info": %d, "skipped": %d, "na": %d, "error": %d, "score": %s, "coverage": %s, "worst_failed_severity": "%s"},\n' \
        "${LKS_CNT[TOTAL]}" "${LKS_CNT[PASS]}" "${LKS_CNT[FAIL]}" "${LKS_CNT[WARN]}" "${LKS_CNT[INFO]}" \
        "${LKS_CNT[SKIPPED]}" "${LKS_CNT[NA]}" "${LKS_CNT[ERROR]}" "$LKS_SCORE" "$LKS_COVERAGE" "$LKS_WORST_FAIL"
    printf '  "results": ['
    while IFS=$LKS_SEP read -r id st det; do
        (( first )) || printf ','
        first=0
        nr=false; [[ ${LKS_C_ROOT[$id]:-0} != 0 ]] && nr=true
        printf '\n    {"id": "%s", "module": "%s", "severity": "%s", "status": "%s", "title": "%s", "detail": "%s", "rationale": "%s", "remediation": "%s", "references": %s, "needs_root": %s}' \
            "$($e "$id")" "$($e "${LKS_C_MODULE[$id]:-}")" "$($e "${LKS_C_SEV[$id]:-info}")" "$st" \
            "$($e "${LKS_C_TITLE[$id]:-}")" "$($e "$det")" "$($e "${LKS_C_RATIONALE[$id]:-}")" \
            "$($e "${LKS_C_REMEDIATION[$id]:-}")" "$(lks_refs_json "${LKS_C_REFS[$id]:-}")" "$nr"
    done <"$LKS_RECORDS"
    printf '\n  ]\n}\n'
}

# ------------------------------------------------------------------- csv -----
lks_render_csv() {
    local id st det
    printf 'id,module,severity,status,title,detail,remediation,references\n'
    while IFS=$LKS_SEP read -r id st det; do
        printf '%s,%s,%s,%s,%s,%s,%s,%s\n' "$id" "${LKS_C_MODULE[$id]:-}" "${LKS_C_SEV[$id]:-}" "$st" \
            "$(lks_csv_escape "${LKS_C_TITLE[$id]:-}")" "$(lks_csv_escape "$det")" \
            "$(lks_csv_escape "${LKS_C_REMEDIATION[$id]:-}")" "$(lks_csv_escape "${LKS_C_REFS[$id]:-}")"
    done <"$LKS_RECORDS"
}

# ------------------------------------------------------------ catalog list ---
lks_render_catalog() {
    local fmt=$1 id
    if [[ $fmt == csv ]]; then
        printf 'id,module,severity,needs_root,kind,param,title,references\n'
        for id in "${LKS_C_ORDER[@]}"; do
            printf '%s,%s,%s,%s,%s,%s,%s,%s\n' "$id" "${LKS_C_MODULE[$id]}" "${LKS_C_SEV[$id]}" "${LKS_C_ROOT[$id]}" \
                "${LKS_C_KIND[$id]}" "$(lks_csv_escape "${LKS_C_PARAM[$id]}")" "$(lks_csv_escape "${LKS_C_TITLE[$id]}")" \
                "$(lks_csv_escape "${LKS_C_REFS[$id]}")"
        done
    else
        printf '%-8s %-8s %-8s %-4s %s\n' ID MODULE SEVERITY ROOT TITLE
        for id in "${LKS_C_ORDER[@]}"; do
            printf '%-8s %-8s %-8s %-4s %s\n' "$id" "${LKS_C_MODULE[$id]}" "${LKS_C_SEV[$id]}" "${LKS_C_ROOT[$id]}" "${LKS_C_TITLE[$id]}"
        done
        printf '\n%d checks\n' "${#LKS_C_ORDER[@]}"
    fi
}
