#!/usr/bin/env bash
# Lab 22 - verify the audit tooling itself (read-only): audit.sh produces valid
# text and JSON, the JSON follows schema lks-lab22-audit/1, exit codes match the
# FAIL count, and the run did not modify the files it inspects.
# Usage: ./verify.sh      (any host, any user; root gives fewer SKIP results)
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

HERE="$(dirname "$(readlink -f "$0")")"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

stamp() { stat -c '%n %Y' /etc/sysctl.conf /etc/sysctl.d /etc/modprobe.d 2>/dev/null || true; }
stamp >"$TMP/before"
rc_text=0; bash "$HERE/audit.sh" >"$TMP/out.txt" || rc_text=$?
rc_json=0; bash "$HERE/audit.sh" --json >"$TMP/out.json" || rc_json=$?
stamp >"$TMP/after"

json_valid()   { python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$TMP/out.json"; }
json_schema()  { python3 - "$TMP/out.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["schema"] == "lks-lab22-audit/1"
keys = {"id", "category", "severity", "title", "status", "actual", "expected", "remediation", "one_way"}
assert all(keys <= set(c) for c in d["checks"])
assert all(c["status"] in {"PASS", "WARN", "FAIL", "INFO", "SKIP"} for c in d["checks"])
s = d["summary"]
assert sum(s.values()) == len(d["checks"])
for c in d["checks"]:
    r = c["remediation"]
    if r is not None:
        assert r["type"] == "sysctl" and r["key"] and r["value"] != ""
PY
}
rc_matches()   { python3 - "$TMP/out.json" "$rc_json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert (d["summary"]["fail"] > 0) == (int(sys.argv[2]) == 1)
PY
}
text_summary() { grep -qE '^Summary: [0-9]+ PASS, [0-9]+ WARN, [0-9]+ FAIL, [0-9]+ INFO, [0-9]+ SKIP$' "$TMP/out.txt"; }
same_rc()      { [[ "$rc_text" == "$rc_json" ]]; }
enough()       { [[ "$(grep -c '^\[' "$TMP/out.txt")" -ge 30 ]]; }
unchanged()    { cmp -s "$TMP/before" "$TMP/after"; }
usage_rc()     { local r=0; bash "$HERE/audit.sh" --bogus >/dev/null 2>&1 || r=$?; [[ "$r" == 2 ]]; }

lks_check "text report has the summary line"           text_summary
lks_check "at least 30 checks reported"                enough
lks_check "JSON report parses"                         json_valid
lks_check "JSON follows lks-lab22-audit/1"             json_schema
lks_check "exit code 1 iff at least one FAIL"          rc_matches
lks_check "text and JSON runs agree on exit code"      same_rc
lks_check "unknown option exits 2"                     usage_rc
lks_check "sysctl/modprobe config untouched by audit"  unchanged
lks_summary
