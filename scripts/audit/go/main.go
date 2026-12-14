package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

var jsonMarshal = json.Marshal

const usage = `lksdiff — compare lks-audit JSON reports (drift detection). Read-only.

Usage:
  lksdiff summary REPORT.json
  lksdiff diff [-json] [-max-score-drop N] OLD.json NEW.json

diff exit codes: 0 no regression, 1 regression (status got worse, new FAIL, or score
dropped by more than -max-score-drop), 3 usage error, 4 input error.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprint(stderr, usage)
		return 3
	}
	switch args[0] {
	case "summary":
		if len(args) != 2 {
			fmt.Fprint(stderr, usage)
			return 3
		}
		r, err := Load(args[1])
		if err != nil {
			fmt.Fprintln(stderr, "lksdiff:", err)
			return 4
		}
		printSummary(stdout, r)
		return 0
	case "diff":
		fs := flag.NewFlagSet("diff", flag.ContinueOnError)
		fs.SetOutput(stderr)
		asJSON := fs.Bool("json", false, "machine-readable output")
		maxDrop := fs.Float64("max-score-drop", 0, "tolerated score decrease before failing")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 2 {
			fmt.Fprint(stderr, usage)
			return 3
		}
		oldR, err := Load(fs.Arg(0))
		if err != nil {
			fmt.Fprintln(stderr, "lksdiff:", err)
			return 4
		}
		newR, err := Load(fs.Arg(1))
		if err != nil {
			fmt.Fprintln(stderr, "lksdiff:", err)
			return 4
		}
		d := Compare(oldR, newR)
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(d); err != nil {
				fmt.Fprintln(stderr, "lksdiff:", err)
				return 4
			}
		} else {
			printDiff(stdout, d)
		}
		if d.Regressions > 0 || (d.ScoreDelta != nil && -*d.ScoreDelta > *maxDrop) {
			return 1
		}
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprint(stderr, usage)
		return 3
	}
}

func fmtScore(p *float64) string {
	if p == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.1f", *p)
}

func printSummary(w io.Writer, r *Report) {
	s := r.Summary
	fmt.Fprintf(w, "report %s (%s %s) host=%v kernel=%v\n", r.GeneratedAt, r.Tool.Implementation, r.Tool.Version,
		r.Host["hostname"], r.Host["kernel_release"])
	fmt.Fprintf(w, "score %s/100 coverage %.1f%% | PASS %d FAIL %d WARN %d INFO %d SKIPPED %d NA %d ERROR %d\n",
		fmtScore(s.Score), s.Coverage, s.Pass, s.Fail, s.Warn, s.Info, s.Skipped, s.NA, s.Error)
	bySev := map[string][]string{}
	for _, res := range r.Results {
		if res.Status == "FAIL" {
			bySev[res.Severity] = append(bySev[res.Severity], res.ID)
		}
	}
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if len(bySev[sev]) > 0 {
			fmt.Fprintf(w, "  FAIL %-8s %s\n", sev, strings.Join(bySev[sev], " "))
		}
	}
}

func printDiff(w io.Writer, d Diff) {
	delta := "n/a"
	if d.ScoreDelta != nil {
		delta = fmt.Sprintf("%+.1f", *d.ScoreDelta)
	}
	fmt.Fprintf(w, "score %s -> %s (%s), coverage %.1f%% -> %.1f%%\n", fmtScore(d.OldScore), fmtScore(d.NewScore),
		delta, d.OldCoverage, d.NewCoverage)
	for _, h := range d.HostChanged {
		fmt.Fprintf(w, "host  %s\n", h)
	}
	if len(d.Changes) == 0 {
		fmt.Fprintln(w, "no status changes")
	}
	for _, c := range d.Changes {
		fmt.Fprintf(w, "%-11s %-8s %-8s %-7s -> %-7s %s\n", c.Kind, c.ID, c.Severity, c.Old, c.New, c.Title)
	}
	fmt.Fprintf(w, "%d regression(s), %d improvement(s)\n", d.Regressions, d.Improved)
}
