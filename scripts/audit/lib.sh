# shellcheck shell=bash
# shellcheck disable=SC2034  # catalog arrays are consumed by modules and the reporter
# scripts/audit/lib.sh — shared library for the lks-audit toolkit.
#
# Sourced by scripts/audit/lks-audit and by every module. It provides:
#   * logging (lks_log, lks_debug, lks_warn) honouring -v / -q / --log;
#   * result emission (lks_emit) into a record file read by the reporter;
#   * the check catalog loader (scripts/audit/catalog.psv, single source of truth);
#   * generic data-driven evaluators for sysctl and kernel-config checks;
#   * small helpers: version comparison, privilege detection, safe file reads.
#
# READ-ONLY CONTRACT: nothing in this file writes outside $LKS_WORKDIR (a private
# mktemp directory) or the optional log/report files the user names explicitly.

# ---------------------------------------------------------------- globals ----
: "${LKS_ROOT:=}"              # path prefix for /proc, /sys, /etc (tests use a fixture tree)
: "${LKS_VERBOSE:=0}"          # 0 normal, 1 verbose (-v), 2 debug (-vv)
: "${LKS_QUIET:=0}"            # 1 = only the report / errors
: "${LKS_LOGFILE:=}"           # optional log file (--log)
: "${LKS_RECORDS:=}"           # result record file (set by the launcher)
: "${LKS_DEEP:=0}"             # 1 = run slow checks (package verification, full fs scans)
: "${LKS_SCAN_PATHS:=/bin /sbin /usr /lib /lib64 /opt /etc /var /srv /boot}"

LKS_SEP=$'\x1f'                # field separator in record/catalog-derived streams

# Catalog arrays, keyed by check id.
declare -gA LKS_C_MODULE=() LKS_C_SEV=() LKS_C_ROOT=() LKS_C_KIND=() LKS_C_PARAM=()
declare -gA LKS_C_TITLE=() LKS_C_RATIONALE=() LKS_C_REMEDIATION=() LKS_C_REFS=()
declare -ga LKS_C_ORDER=()

# Kernel config cache.
declare -gA LKS_KCONFIG=()
LKS_KCONFIG_SOURCE=""

# ---------------------------------------------------------------- logging ----
lks__ts() { date '+%Y-%m-%dT%H:%M:%S%z'; }

lks__logline() {
    # $1 level, rest message. Always goes to the log file if one is set.
    local level=$1; shift
    if [[ -n $LKS_LOGFILE ]]; then
        printf '%s [%s] %s\n' "$(lks__ts)" "$level" "$*" >>"$LKS_LOGFILE" 2>/dev/null || true
    fi
}

lks_log()   { lks__logline INFO "$*";  [[ $LKS_QUIET -eq 1 ]] || printf '[*] %s\n' "$*" >&2; }
lks_vlog()  { lks__logline INFO "$*";  [[ $LKS_VERBOSE -ge 1 && $LKS_QUIET -eq 0 ]] && printf '[v] %s\n' "$*" >&2; return 0; }
lks_debug() { lks__logline DEBUG "$*"; [[ $LKS_VERBOSE -ge 2 && $LKS_QUIET -eq 0 ]] && printf '[d] %s\n' "$*" >&2; return 0; }
lks_warn()  { lks__logline WARN "$*";  printf '[!] %s\n' "$*" >&2; }
lks_die()   { lks__logline ERROR "$*"; printf '[x] %s\n' "$*" >&2; exit "${2:-4}"; }

# ---------------------------------------------------------------- helpers ----
lks_is_root() { [[ ${LKS_FORCE_UNPRIV:-0} -eq 0 && $(id -u) -eq 0 ]]; }
lks_have()    { command -v "$1" >/dev/null 2>&1; }

# lks_path /proc/x -> "$LKS_ROOT/proc/x"
lks_path() { printf '%s%s' "$LKS_ROOT" "$1"; }

# lks_read FILE -> prints first line; returns 1 if missing, 2 if unreadable.
lks_read() {
    local f; f=$(lks_path "$1")
    [[ -e $f ]] || return 1
    [[ -r $f ]] || return 2
    head -n1 -- "$f" 2>/dev/null || return 2
}

# Kernel release, overridable for tests.
lks_kernel_release() { printf '%s' "${LKS_KERNEL_RELEASE:-$(uname -r)}"; }
lks_arch()           { printf '%s' "${LKS_ARCH:-$(uname -m)}"; }

# Strip distro suffixes: 6.8.0-149-generic -> 6.8.0
lks_kernel_version() { local r; r=$(lks_kernel_release); r=${r%%[-+_~]*}; printf '%s' "$r"; }

# lks_ver_ge A B : true if version A >= B (dotted numeric).
lks_ver_ge() {
    [[ $1 == "$2" ]] && return 0
    local first; first=$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)
    [[ $first == "$2" ]]
}

# One-line sanitisation for record fields.
lks__clean() {
    local s=$*
    s=${s//$'\n'/; }; s=${s//$'\r'/}; s=${s//$'\t'/ }; s=${s//$LKS_SEP/ }
    printf '%s' "$s"
}

# ----------------------------------------------------------------- emit ------
# lks_emit ID STATUS DETAIL
# STATUS: PASS FAIL WARN INFO SKIPPED NA ERROR
lks_emit() {
    local id=$1 status=$2; shift 2
    local detail; detail=$(lks__clean "$*")
    case $status in PASS|FAIL|WARN|INFO|SKIPPED|NA|ERROR) ;; *) status=ERROR detail="bad status '$status': $detail";; esac
    printf '%s%s%s%s%s\n' "$id" "$LKS_SEP" "$status" "$LKS_SEP" "$detail" >>"$LKS_RECORDS"
    lks_debug "$id $status $detail"
}
lks_skip_root() { lks_emit "$1" SKIPPED "needs root${2:+: $2}"; }

# -------------------------------------------------------------- catalog ------
# catalog.psv columns (pipe separated, '#' comments):
#   id|module|severity|needs_root|kind|param|title|rationale|remediation|references
lks_load_catalog() {
    local file=$1 id module sev root kind param title rat rem refs
    [[ -r $file ]] || lks_die "catalog not readable: $file"
    while IFS="|" read -r id module sev root kind param title rat rem refs; do
        [[ -z $id || $id == \#* ]] && continue
        LKS_C_ORDER+=("$id")
        LKS_C_MODULE[$id]=$module; LKS_C_SEV[$id]=$sev;   LKS_C_ROOT[$id]=$root
        LKS_C_KIND[$id]=$kind;     LKS_C_PARAM[$id]=$param
        LKS_C_TITLE[$id]=$title;   LKS_C_RATIONALE[$id]=$rat
        LKS_C_REMEDIATION[$id]=$rem; LKS_C_REFS[$id]=$refs
    done <"$file"
}

# Parse "expr;key=val;key=val" constraints. Sets globals EXPR, C_ARCH, C_MINVER, C_MAXVER, C_FAMILY.
lks__parse_param() {
    local p=$1 part
    EXPR=${p%%;*}; C_ARCH="" C_MINVER="" C_MAXVER="" C_FAMILY="" C_ALT=""
    [[ $p == *";"* ]] || return 0
    local rest=${p#*;}
    local IFS=';'
    for part in $rest; do
        case $part in
            arch=*)   C_ARCH=${part#arch=} ;;
            minver=*) C_MINVER=${part#minver=} ;;
            maxver=*) C_MAXVER=${part#maxver=} ;;
            family=*) C_FAMILY=${part#family=} ;;
            alt=*)    C_ALT=${part#alt=} ;;
        esac
    done
}

# Returns 0 if constraints apply to this host; else prints reason, returns 1.
lks__constraints_ok() {
    local arch kv
    arch=$(lks_arch); kv=$(lks_kernel_version)
    if [[ -n $C_ARCH ]] && [[ ",$C_ARCH," != *",$arch,"* ]]; then
        printf 'not applicable on %s (only %s)' "$arch" "$C_ARCH"; return 1; fi
    if [[ -n $C_MINVER ]] && ! lks_ver_ge "$kv" "$C_MINVER"; then
        printf 'not applicable: kernel %s < %s' "$kv" "$C_MINVER"; return 1; fi
    if [[ -n $C_MAXVER ]] && lks_ver_ge "$kv" "$C_MAXVER"; then
        printf 'not applicable: kernel %s >= %s (option removed/superseded)' "$kv" "$C_MAXVER"; return 1; fi
    if [[ -n $C_FAMILY ]] && [[ ",$C_FAMILY," != *",${LKS_DISTRO_FAMILY:-unknown},"* ]]; then
        printf 'not applicable on family %s (only %s)' "${LKS_DISTRO_FAMILY:-unknown}" "$C_FAMILY"; return 1; fi
    return 0
}

# lks__compare VALUE OP EXPECTED  (OP: == != >= <= in unset)
lks__compare() {
    local v=$1 op=$2 e=$3 x
    case $op in
        '==') [[ $v == "$e" ]] ;;
        '!=') [[ $v != "$e" ]] ;;
        '>=') [[ $v =~ ^-?[0-9]+$ ]] && (( v >= e )) ;;
        '<=') [[ $v =~ ^-?[0-9]+$ ]] && (( v <= e )) ;;
        in)   local IFS=','; for x in $e; do [[ $v == "$x" ]] && return 0; done; return 1 ;;
        *)    return 1 ;;
    esac
}

# --------------------------------------------------------------- sysctl ------
# lks_sysctl_get KEY -> value; rc 1 missing, 2 permission denied
lks_sysctl_get() {
    local key=$1 f v
    f=$(lks_path "/proc/sys/${key//.//}")
    [[ -e $f ]] || return 1
    [[ -r $f ]] || return 2
    v=$(tr -s ' \t' ' ' <"$f" 2>/dev/null) || return 2
    printf '%s' "$v"
}

lks_eval_sysctl() {
    local id=$1 EXPR C_ARCH C_MINVER C_MAXVER C_FAMILY C_ALT reason key op exp val rc
    lks__parse_param "${LKS_C_PARAM[$id]}"
    if ! reason=$(lks__constraints_ok); then lks_emit "$id" NA "$reason"; return 0; fi
    read -r key op exp <<<"$EXPR"
    rc=0; val=$(lks_sysctl_get "$key") || rc=$?
    case $rc in
        1) lks_emit "$id" NA "$key not present on this kernel"; return 0 ;;
        2) lks_skip_root "$id" "$key is mode 0600"; return 0 ;;
    esac
    if lks__compare "$val" "$op" "$exp"; then
        lks_emit "$id" PASS "$key = $val (expected $op $exp)"
    elif [[ -n $C_ALT ]] && lks__compare "$val" in "$C_ALT"; then
        lks_emit "$id" WARN "$key = $val (acceptable, but $op $exp preferred)"
    else
        lks_emit "$id" FAIL "$key = $val (expected $op $exp)"
    fi
}

# --------------------------------------------------------------- kconfig -----
# Loads the running kernel's config from /proc/config.gz or /boot/config-$(uname -r).
lks_load_kconfig() {
    [[ -n $LKS_KCONFIG_SOURCE ]] && return 0
    local rel f line k v
    rel=$(lks_kernel_release)
    local candidates=("$(lks_path /proc/config.gz)" "$(lks_path "/boot/config-$rel")" \
                      "$(lks_path "/lib/modules/$rel/build/.config")" "$(lks_path "/usr/lib/modules/$rel/config")")
    for f in "${candidates[@]}"; do
        [[ -r $f ]] || continue
        LKS_KCONFIG_SOURCE=$f
        while IFS= read -r line; do
            case $line in
                CONFIG_*=*) k=${line%%=*}; v=${line#*=}; v=${v#\"}; v=${v%\"}; LKS_KCONFIG[$k]=$v ;;
                "# CONFIG_"*" is not set") k=${line#\# }; k=${k%% *}; LKS_KCONFIG[$k]=n ;;
            esac
        done < <(if [[ $f == *.gz ]]; then zcat "$f" 2>/dev/null; else cat "$f"; fi)
        lks_debug "kernel config loaded from $f (${#LKS_KCONFIG[@]} symbols)"
        return 0
    done
    LKS_KCONFIG_SOURCE=none
    return 1
}

lks_eval_kconfig() {
    local id=$1 EXPR C_ARCH C_MINVER C_MAXVER C_FAMILY C_ALT reason sym op exp val
    lks__parse_param "${LKS_C_PARAM[$id]}"
    if ! reason=$(lks__constraints_ok); then lks_emit "$id" NA "$reason"; return 0; fi
    lks_load_kconfig || true
    if [[ $LKS_KCONFIG_SOURCE == none ]]; then
        lks_emit "$id" SKIPPED "kernel config not available (/proc/config.gz, /boot/config-*)"; return 0
    fi
    read -r sym op exp <<<"$EXPR"
    # "CONFIG_OLD/CONFIG_NEW": symbol renamed across versions; use the first one defined.
    if [[ $sym == */* ]]; then
        local s cand=${sym%%/*}
        local IFS='/'
        for s in $sym; do [[ -n ${LKS_KCONFIG[$s]:-} ]] && { cand=$s; break; }; done
        unset IFS
        sym=$cand
    fi
    val=${LKS_KCONFIG[$sym]:-n}
    if [[ $op == unset ]]; then
        if [[ $val == n ]]; then lks_emit "$id" PASS "$sym is not set"
        else lks_emit "$id" FAIL "$sym=$val (should not be set in production)"; fi
        return 0
    fi
    if lks__compare "$val" "$op" "$exp"; then
        lks_emit "$id" PASS "$sym=$val"
    elif [[ -n $C_ALT ]] && lks__compare "$val" in "$C_ALT"; then
        lks_emit "$id" WARN "$sym=$val (acceptable; $exp preferred)"
    else
        lks_emit "$id" FAIL "$sym=$val (expected $op $exp)"
    fi
}

# ------------------------------------------------------------ dispatch -------
# lks_run_check ID : runs one check in an isolated subshell with errexit.
lks_run_check() {
    local id=$1 kind=${LKS_C_KIND[$1]} fn rc before after
    before=$(wc -l <"$LKS_RECORDS")
    case $kind in
        sysctl)  fn=lks_eval_sysctl ;;
        kconfig) fn=lks_eval_kconfig ;;
        custom)  fn="check_${id//-/_}" ;;
        *)       lks_emit "$id" ERROR "unknown kind '$kind'"; return 0 ;;
    esac
    if ! declare -F "$fn" >/dev/null; then
        lks_emit "$id" ERROR "no implementation ($fn)"; return 0
    fi
    lks_vlog "running $id (${LKS_C_TITLE[$id]})"
    set +e
    ( set -euo pipefail; "$fn" "$id" )
    rc=$?
    set -e
    after=$(wc -l <"$LKS_RECORDS")
    if (( rc != 0 )); then
        lks_emit "$id" ERROR "check aborted (rc=$rc)"
    elif (( after == before )); then
        lks_emit "$id" ERROR "check produced no result"
    fi
    return 0
}
