#!/usr/bin/env bash
# Lab 20 - read-only checks of the assessment artifacts written by run.sh.
# Usage: sudo ./verify.sh [--profile SHORT_ID]   (default: the newest results file)
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

WORK="${LKS_LAB20_DIR:-/root/lks-lab20}"
SHORT=""
[[ "${1:-}" == --profile ]] && SHORT="${2:-}"
if [[ -z "$SHORT" ]]; then
    newest=""
    for f in "$WORK"/results-*.xml; do
        [[ -e "$f" ]] || continue
        case "$f" in *-remediated.xml|*-after.xml) continue ;; esac
        [[ -z "$newest" || "$f" -nt "$newest" ]] && newest="$f"
    done
    SHORT="$(basename "${newest:-results-none.xml}" .xml)"; SHORT="${SHORT#results-}"
fi
RES="$WORK/results-$SHORT.xml"
lks_log "profile: $SHORT"

count()       { grep -c "<result>$1</result>" "$RES" 2>/dev/null || true; }
results_ok()  { oscap info "$RES" | grep -q 'XCCDF Checklist\|Document type'; }
has_score()   { grep -qE '<score [^>]*>[0-9.]+' "$RES"; }
some_rules()  { [[ $(( $(count pass) + $(count fail) )) -gt 0 ]]; }
not_all_na()  { [[ "$(count pass)" -gt 0 ]]; }
html_ok()     { grep -q 'OpenSCAP Evaluation Report' "$WORK/report-$SHORT.html"; }
arf_ok()      { grep -q 'asset-report-collection' "$WORK/arf-$SHORT.xml"; }
fix_sh_ok()   { bash -n "$WORK/fix-$SHORT.sh"; }
fix_yml_ok()  { grep -q 'hosts: all' "$WORK/fix-$SHORT.yml"; }

lks_check "XCCDF results file exists and parses"         results_ok
lks_check "results contain a score"                      has_score
lks_check "rules were evaluated (pass + fail > 0)"       some_rules
lks_check "content matches the OS (not every rule notapplicable)" not_all_na
lks_check "HTML report written"                          html_ok
lks_check "ARF result written"                           arf_ok
lks_check "bash remediation is syntactically valid"      fix_sh_ok
lks_check "Ansible remediation playbook generated"       fix_yml_ok
printf 'pass=%s fail=%s notapplicable=%s notchecked=%s error=%s\n' \
    "$(count pass)" "$(count fail)" "$(count notapplicable)" "$(count notchecked)" "$(count error)"
lks_summary
