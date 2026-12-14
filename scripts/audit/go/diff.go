package main

import "sort"

// statusRank orders statuses from best to worst for regression detection.
// INFO/NA/SKIPPED are "not evaluated" and never count as regressions by themselves.
var statusRank = map[string]int{"PASS": 0, "WARN": 1, "FAIL": 2}

var sevRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Change describes one check whose status differs between two runs.
type Change struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Old      string `json:"old"`
	New      string `json:"new"`
	Kind     string `json:"kind"` // regression | improvement | coverage | added | removed | changed
}

// Diff is the comparison of two reports.
type Diff struct {
	OldScore    *float64 `json:"old_score"`
	NewScore    *float64 `json:"new_score"`
	ScoreDelta  *float64 `json:"score_delta"`
	OldCoverage float64  `json:"old_coverage"`
	NewCoverage float64  `json:"new_coverage"`
	HostChanged []string `json:"host_changed"`
	Changes     []Change `json:"changes"`
	Regressions int      `json:"regressions"`
	Improved    int      `json:"improvements"`
}

func classify(oldSt, newSt string) string {
	o, okO := statusRank[oldSt]
	n, okN := statusRank[newSt]
	switch {
	case okO && okN && n > o:
		return "regression"
	case okO && okN && n < o:
		return "improvement"
	case okO != okN:
		return "coverage" // evaluated <-> not evaluated (e.g. run as root vs unprivileged)
	default:
		return "changed"
	}
}

// Compare computes the drift between old and new.
func Compare(oldR, newR *Report) Diff {
	d := Diff{OldScore: oldR.Summary.Score, NewScore: newR.Summary.Score,
		OldCoverage: oldR.Summary.Coverage, NewCoverage: newR.Summary.Coverage}
	if d.OldScore != nil && d.NewScore != nil {
		delta := float64(int((*d.NewScore-*d.OldScore)*10+sign(*d.NewScore-*d.OldScore)*0.5)) / 10
		d.ScoreDelta = &delta
	}
	for _, k := range []string{"distro_id", "distro_version", "kernel_release", "arch", "lsm", "privileged"} {
		if toS(oldR.Host[k]) != toS(newR.Host[k]) {
			d.HostChanged = append(d.HostChanged, k+": "+toS(oldR.Host[k])+" -> "+toS(newR.Host[k]))
		}
	}
	ids := map[string]bool{}
	for id := range oldR.byID {
		ids[id] = true
	}
	for id := range newR.byID {
		ids[id] = true
	}
	for id := range ids {
		o, inOld := oldR.byID[id]
		n, inNew := newR.byID[id]
		switch {
		case !inOld:
			d.Changes = append(d.Changes, Change{id, n.Title, n.Severity, "-", n.Status, "added"})
		case !inNew:
			d.Changes = append(d.Changes, Change{id, o.Title, o.Severity, o.Status, "-", "removed"})
		case o.Status != n.Status:
			c := Change{id, n.Title, n.Severity, o.Status, n.Status, classify(o.Status, n.Status)}
			d.Changes = append(d.Changes, c)
		}
	}
	sort.Slice(d.Changes, func(i, j int) bool {
		ci, cj := d.Changes[i], d.Changes[j]
		if ci.Kind != cj.Kind {
			return kindOrder(ci.Kind) < kindOrder(cj.Kind)
		}
		if sevRank[ci.Severity] != sevRank[cj.Severity] {
			return sevRank[ci.Severity] > sevRank[cj.Severity]
		}
		return ci.ID < cj.ID
	})
	for _, c := range d.Changes {
		switch c.Kind {
		case "regression":
			d.Regressions++
		case "improvement":
			d.Improved++
		}
		if c.Kind == "added" && c.New == "FAIL" {
			d.Regressions++
		}
	}
	return d
}

func kindOrder(k string) int {
	return map[string]int{"regression": 0, "added": 1, "removed": 2, "coverage": 3, "changed": 4, "improvement": 5}[k]
}

func sign(f float64) float64 {
	if f < 0 {
		return -1
	}
	return 1
}

func toS(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	default:
		b, _ := jsonMarshal(x)
		return string(b)
	}
}
