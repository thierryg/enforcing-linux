// Package main implements lksdiff, a drift detector for lks-audit JSON reports.
//
// It parses reports produced by scripts/audit/lks-audit (bash) or lksaudit (python),
// both following schema version 1.0 (scripts/audit/python/lksaudit/schema/report.schema.json).
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// Result is one check outcome.
type Result struct {
	ID          string   `json:"id"`
	Module      string   `json:"module"`
	Severity    string   `json:"severity"`
	Status      string   `json:"status"`
	Title       string   `json:"title"`
	Detail      string   `json:"detail"`
	Rationale   string   `json:"rationale"`
	Remediation string   `json:"remediation"`
	References  []string `json:"references"`
	NeedsRoot   bool     `json:"needs_root"`
}

// Summary mirrors the report summary block.
type Summary struct {
	Total    int      `json:"total"`
	Pass     int      `json:"pass"`
	Fail     int      `json:"fail"`
	Warn     int      `json:"warn"`
	Info     int      `json:"info"`
	Skipped  int      `json:"skipped"`
	NA       int      `json:"na"`
	Error    int      `json:"error"`
	Score    *float64 `json:"score"`
	Coverage float64  `json:"coverage"`
	Worst    string   `json:"worst_failed_severity"`
}

// Report is a parsed lks-audit report.
type Report struct {
	SchemaVersion string `json:"schema_version"`
	Tool          struct {
		Name           string `json:"name"`
		Implementation string `json:"implementation"`
		Version        string `json:"version"`
	} `json:"tool"`
	GeneratedAt string            `json:"generated_at"`
	Host        map[string]any    `json:"host"`
	Summary     Summary           `json:"summary"`
	Results     []Result          `json:"results"`
	byID        map[string]Result `json:"-"`
}

var validStatus = map[string]bool{"PASS": true, "FAIL": true, "WARN": true, "INFO": true, "SKIPPED": true, "NA": true, "ERROR": true}

// Parse decodes and sanity-checks a report.
func Parse(r io.Reader) (*Report, error) {
	var rep Report
	dec := json.NewDecoder(r)
	if err := dec.Decode(&rep); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	if rep.SchemaVersion != "1.0" {
		return nil, fmt.Errorf("unsupported schema_version %q", rep.SchemaVersion)
	}
	if rep.Tool.Name != "lks-audit" {
		return nil, fmt.Errorf("not an lks-audit report (tool.name=%q)", rep.Tool.Name)
	}
	rep.byID = make(map[string]Result, len(rep.Results))
	for _, res := range rep.Results {
		if res.ID == "" {
			return nil, fmt.Errorf("result without id")
		}
		if !validStatus[res.Status] {
			return nil, fmt.Errorf("%s: invalid status %q", res.ID, res.Status)
		}
		if _, dup := rep.byID[res.ID]; dup {
			return nil, fmt.Errorf("duplicate result id %s", res.ID)
		}
		rep.byID[res.ID] = res
	}
	return &rep, nil
}

// Load reads a report file ("-" = stdin).
func Load(path string) (*Report, error) {
	if path == "-" {
		return Parse(os.Stdin)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rep, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return rep, nil
}
