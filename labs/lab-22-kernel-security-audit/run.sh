#!/usr/bin/env bash
# Lab 22 - run the READ-ONLY kernel security audit.
# Prefers the full toolkit (scripts/audit/lks-audit, workstream G) when present,
# otherwise falls back to the self-contained ./audit.sh. Neither changes the host,
# so there is no VM guard and no cleanup.sh: the only file written is --output.
#
# Usage: ./run.sh [--engine auto|lks-audit|audit.sh] [--json] [--output FILE] [--quiet]
# Exit:  the engine's exit code (audit.sh: 0 no FAIL, 1 FAIL; lks-audit: 0/1/2, see --help)
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

HERE="$(dirname "$(readlink -f "$0")")"
LKS_AUDIT="$HERE/../../scripts/audit/lks-audit"
ENGINE=auto JSON=0 OUTPUT="" QUIET=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --engine)    ENGINE="${2:?--engine needs a value}"; shift ;;
        --json)      JSON=1 ;;
        --output|-o) OUTPUT="${2:?--output needs a file}"; shift ;;
        --quiet|-q)  QUIET=1 ;;
        --help|-h)   sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) lks_die "unknown option: $1" ;;
    esac
    shift
done

if [[ "$ENGINE" == auto ]]; then
    if [[ -f "$LKS_AUDIT" ]]; then ENGINE=lks-audit; else ENGINE=audit.sh; fi
fi

cmd=()
case "$ENGINE" in
    lks-audit)
        [[ -f "$LKS_AUDIT" ]] || lks_die "scripts/audit/lks-audit not found (use --engine audit.sh)"
        cmd=(bash "$LKS_AUDIT" -m "kernel,system,network")
        if [[ "$JSON" == 1 ]]; then cmd+=(-f json); fi
        if [[ "$QUIET" == 1 ]]; then cmd+=(-q); fi
        if [[ -n "$OUTPUT" ]]; then cmd+=(-o "$OUTPUT"); fi
        ;;
    audit.sh)
        cmd=(bash "$HERE/audit.sh")
        if [[ "$JSON" == 1 ]]; then cmd+=(--json); fi
        if [[ "$QUIET" == 1 ]]; then cmd+=(--quiet); fi
        if [[ -n "$OUTPUT" ]]; then cmd+=(--output "$OUTPUT"); fi
        ;;
    *) lks_die "unknown engine: $ENGINE (auto, lks-audit, audit.sh)" ;;
esac

lks_log "engine: $ENGINE (read-only), uid $(id -u)$([[ $(id -u) -ne 0 ]] && echo ': some checks are SKIPPED without root')"
if [[ "$LKS_DRY_RUN" == 1 ]]; then
    printf '[dry-run] %s\n' "${cmd[*]}"
    exit 0
fi
exec "${cmd[@]}"
