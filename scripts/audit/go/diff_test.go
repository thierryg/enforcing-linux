package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const tmpl = `{"schema_version":"1.0","tool":{"name":"lks-audit","implementation":"bash","version":"1.0.0"},
"generated_at":"2026-01-01T00:00:00Z","host":{"hostname":"h","kernel_release":"KREL","privileged":false},
"summary":{"total":3,"pass":1,"fail":1,"warn":0,"info":0,"skipped":1,"na":0,"error":0,"score":SCORE,"coverage":90.0,"worst_failed_severity":"high"},
"results":[RESULTS]}`

func res(id, sev, st string) string {
	return `{"id":"` + id + `","module":"kernel","severity":"` + sev + `","status":"` + st +
		`","title":"t","detail":"","rationale":"","remediation":"","references":[],"needs_root":false}`
}

func mk(t *testing.T, krel, score string, results ...string) *Report {
	t.Helper()
	s := strings.NewReplacer("KREL", krel, "SCORE", score, "RESULTS", strings.Join(results, ",")).Replace(tmpl)
	r, err := Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCompare(t *testing.T) {
	a := mk(t, "6.1", "80.0", res("KSC-001", "high", "PASS"), res("KSC-002", "medium", "FAIL"), res("NET-004", "high", "SKIPPED"), res("OLD-001", "low", "PASS"))
	b := mk(t, "6.8", "70.0", res("KSC-001", "high", "FAIL"), res("KSC-002", "medium", "PASS"), res("NET-004", "high", "PASS"), res("NEW-001", "low", "FAIL"))
	d := Compare(a, b)
	if d.Regressions != 2 || d.Improved != 1 {
		t.Fatalf("regressions=%d improvements=%d", d.Regressions, d.Improved)
	}
	if d.ScoreDelta == nil || *d.ScoreDelta != -10.0 {
		t.Fatalf("delta %v", d.ScoreDelta)
	}
	if d.Changes[0].ID != "KSC-001" || d.Changes[0].Kind != "regression" {
		t.Fatalf("first change %+v", d.Changes[0])
	}
	kinds := map[string]string{}
	for _, c := range d.Changes {
		kinds[c.ID] = c.Kind
	}
	if kinds["NET-004"] != "coverage" || kinds["OLD-001"] != "removed" || kinds["NEW-001"] != "added" {
		t.Fatalf("kinds %v", kinds)
	}
	if len(d.HostChanged) != 1 {
		t.Fatalf("host changes %v", d.HostChanged)
	}
}

func TestParseRejects(t *testing.T) {
	bad := []string{`{"schema_version":"2.0","tool":{"name":"lks-audit"}}`,
		`{"schema_version":"1.0","tool":{"name":"other"}}`,
		strings.NewReplacer("KREL", "x", "SCORE", "1", "RESULTS", res("A-1", "low", "MAYBE")).Replace(tmpl),
		strings.NewReplacer("KREL", "x", "SCORE", "1", "RESULTS", res("A-1", "low", "PASS")+","+res("A-1", "low", "PASS")).Replace(tmpl),
		`not json`}
	for _, s := range bad {
		if _, err := Parse(strings.NewReader(s)); err == nil {
			t.Errorf("accepted: %.60s", s)
		}
	}
}

func TestRunExitCodes(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	r := func(st, sc string) string {
		return strings.NewReplacer("KREL", "6.8", "SCORE", sc, "RESULTS", res("KSC-001", "high", st)).Replace(tmpl)
	}
	same := write("a.json", r("PASS", "90.0"))
	worse := write("b.json", r("FAIL", "60.0"))
	var out, errb bytes.Buffer
	if rc := run([]string{"diff", same, same}, &out, &errb); rc != 0 {
		t.Fatalf("identical rc=%d", rc)
	}
	if rc := run([]string{"diff", same, worse}, &out, &errb); rc != 1 {
		t.Fatalf("regression rc=%d", rc)
	}
	if rc := run([]string{"diff", "-json", worse, same}, &out, &errb); rc != 0 {
		t.Fatalf("improvement rc=%d", rc)
	}
	if rc := run([]string{"diff", same}, &out, &errb); rc != 3 {
		t.Fatalf("usage rc=%d", rc)
	}
	if rc := run([]string{"summary", filepath.Join(dir, "missing.json")}, &out, &errb); rc != 4 {
		t.Fatalf("missing rc=%d", rc)
	}
	out.Reset()
	if rc := run([]string{"summary", worse}, &out, &errb); rc != 0 || !strings.Contains(out.String(), "FAIL high") {
		t.Fatalf("summary rc=%d out=%s", rc, out.String())
	}
}
