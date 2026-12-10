package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

// diffReport is the part of a vulngo JSON report that diff compares.
type diffReport struct {
	SchemaVersion string `json:"schema_version"`
	Tool          struct {
		Name string `json:"name"`
	} `json:"tool"`
	Target    string                `json:"target"`
	Readiness scanner.Readiness     `json:"readiness"`
	Checks    []scanner.CheckResult `json:"checks"`
	Findings  []scanner.Finding     `json:"findings"`
}

// ran reports which checks completed in the report.
func (r *diffReport) ran() map[string]bool {
	m := make(map[string]bool, len(r.Checks))
	for _, c := range r.Checks {
		m[c.ID] = c.Status == scanner.StatusOK
	}
	return m
}

func loadDiffReport(path string) (*diffReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r diffReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if r.Tool.Name != "vulngo" || r.SchemaVersion == "" {
		return nil, fmt.Errorf("%s is not a vulngo JSON report (create one with --output-format json)", path)
	}
	return &r, nil
}

// runDiff compares two JSON reports, typically staging (A) and production
// (B). Fingerprints ignore the host, so the same problem matches across
// environments; what is left over is a configuration difference.
func runDiff(args []string) int {
	fs := flag.NewFlagSet("vulngo diff", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	format := fs.String("format", "text", "Output format: text or markdown")
	failOn := fs.String("fail-on", "", "Exit 1 if a finding at or above this severity exists only in the second report")
	minSev := fs.String("min-severity", "low", "Hide differences below this severity")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printDiffUsage(os.Stdout, fs)
			return exitOK
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n\n", err)
		printDiffUsage(os.Stderr, fs)
		return exitError
	}
	if fs.NArg() != 2 {
		printDiffUsage(os.Stderr, fs)
		return exitError
	}
	if *format != "text" && *format != "markdown" {
		return usageError("--format must be text or markdown")
	}
	min, err := scanner.ParseSeverity(*minSev)
	if err != nil {
		return usageError("--min-severity: " + err.Error())
	}
	gate := scanner.Severity(-1)
	if strings.TrimSpace(*failOn) != "" {
		s, err := scanner.ParseSeverity(*failOn)
		if err != nil {
			return usageError("--fail-on: " + err.Error())
		}
		gate = s
	}
	a, err := loadDiffReport(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return exitError
	}
	b, err := loadDiffReport(fs.Arg(1))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return exitError
	}
	d := diffReports(a, b, min)
	if *format == "markdown" {
		fmt.Print(d.markdown())
	} else {
		fmt.Print(d.text())
	}
	if gate >= 0 {
		for _, f := range d.onlyB {
			if f.Severity >= gate {
				return exitGateFailed
			}
		}
	}
	return exitOK
}

func printDiffUsage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprint(w, `Usage: vulngo diff [flags] <a.json> <b.json>

Compare two vulngo JSON reports, e.g. staging (a) and production (b):
  vulngo https://staging.example.com --output-format json --output-file staging.json
  vulngo https://www.example.com --output-format json --output-file production.json
  vulngo diff staging.json production.json

Findings are matched by fingerprint, which ignores the host, so what remains is
what differs between the two environments (a header one sends and the other
doesn't, a file only one exposes, ...).

Flags:
`)
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(io.Discard)
}

type reportDiff struct {
	a, b         *diffReport
	onlyA, onlyB []scanner.Finding
	same         int
	categories   []categoryDelta
	// ranOnlyA and ranOnlyB are checks that completed in one report only
	// (skipped, failed or absent in the other); their findings are not
	// compared, since a missing finding there says nothing about the site.
	ranOnlyA, ranOnlyB []string
	uncompared         int
}

type categoryDelta struct {
	label  string
	a, b   int
	hasA   bool
	hasB   bool
	change int
}

func diffReports(a, b *diffReport, min scanner.Severity) reportDiff {
	d := reportDiff{a: a, b: b}
	ranA, ranB := a.ran(), b.ran()
	names := map[string]string{}
	for _, c := range append(slices.Clone(a.Checks), b.Checks...) {
		names[c.ID] = c.Name
	}
	for id, ok := range ranA {
		if ok && !ranB[id] {
			d.ranOnlyA = append(d.ranOnlyA, names[id])
		}
	}
	for id, ok := range ranB {
		if ok && !ranA[id] {
			d.ranOnlyB = append(d.ranOnlyB, names[id])
		}
	}
	slices.Sort(d.ranOnlyA)
	slices.Sort(d.ranOnlyB)
	inA, inB := map[string]bool{}, map[string]bool{}
	for _, f := range a.Findings {
		inA[f.Fingerprint] = true
	}
	for _, f := range b.Findings {
		inB[f.Fingerprint] = true
	}
	for _, f := range a.Findings {
		switch {
		case inB[f.Fingerprint]:
			d.same++
		case !ranB[f.Check]:
			d.uncompared++
		case f.Severity >= min:
			d.onlyA = append(d.onlyA, f)
		}
	}
	for _, f := range b.Findings {
		switch {
		case inA[f.Fingerprint]:
		case !ranA[f.Check]:
			d.uncompared++
		case f.Severity >= min:
			d.onlyB = append(d.onlyB, f)
		}
	}
	bySeverity := func(x, y scanner.Finding) int {
		if x.Severity != y.Severity {
			return int(y.Severity - x.Severity)
		}
		return strings.Compare(x.RuleID+x.URL, y.RuleID+y.URL)
	}
	slices.SortStableFunc(d.onlyA, bySeverity)
	slices.SortStableFunc(d.onlyB, bySeverity)

	cats := map[string]*categoryDelta{}
	var order []string
	for _, c := range a.Readiness.Categories {
		cats[string(c.Category)] = &categoryDelta{label: c.Label, a: c.Score, hasA: true}
		order = append(order, string(c.Category))
	}
	for _, c := range b.Readiness.Categories {
		cd, ok := cats[string(c.Category)]
		if !ok {
			cd = &categoryDelta{label: c.Label}
			cats[string(c.Category)] = cd
			order = append(order, string(c.Category))
		}
		cd.b, cd.hasB = c.Score, true
		cd.change = cd.b - cd.a
	}
	for _, k := range order {
		d.categories = append(d.categories, *cats[k])
	}
	return d
}

func findingLine(f scanner.Finding) string {
	return fmt.Sprintf("%-8s %s  (%s, %s)", strings.ToUpper(f.Severity.String()), f.Title, f.RuleID, pathOf(f.URL))
}

func pathOf(raw string) string {
	if i := strings.Index(raw, "://"); i >= 0 {
		rest := raw[i+3:]
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			return rest[j:]
		}
		return "/"
	}
	return raw
}

func (d reportDiff) text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "A: %s  (readiness %d, %s)\nB: %s  (readiness %d, %s)\n\n", d.a.Target, d.a.Readiness.Score, d.a.Readiness.Verdict,
		d.b.Target, d.b.Readiness.Score, d.b.Readiness.Verdict)
	b.WriteString("Category scores (A → B)\n")
	for _, c := range d.categories {
		fmt.Fprintf(&b, "  %-20s %s\n", c.label, c.arrow())
	}
	fmt.Fprintf(&b, "\nOnly in B (%d): problems B has and A doesn't\n", len(d.onlyB))
	for _, f := range d.onlyB {
		fmt.Fprintf(&b, "  %s\n", findingLine(f))
	}
	fmt.Fprintf(&b, "\nOnly in A (%d): problems A has and B doesn't\n", len(d.onlyA))
	for _, f := range d.onlyA {
		fmt.Fprintf(&b, "  %s\n", findingLine(f))
	}
	fmt.Fprintf(&b, "\nIn both: %d finding(s)\n", d.same)
	if note := d.uncomparedNote(); note != "" {
		b.WriteString("\n" + note + "\n")
	}
	return b.String()
}

// uncomparedNote names the checks that ran in one report only.
func (d reportDiff) uncomparedNote() string {
	if len(d.ranOnlyA) == 0 && len(d.ranOnlyB) == 0 {
		return ""
	}
	var parts []string
	if len(d.ranOnlyA) > 0 {
		parts = append(parts, "ran only in A: "+strings.Join(d.ranOnlyA, ", "))
	}
	if len(d.ranOnlyB) > 0 {
		parts = append(parts, "ran only in B: "+strings.Join(d.ranOnlyB, ", "))
	}
	return fmt.Sprintf("Not compared: %d finding(s) of checks that %s. Scan both with the same flags (e.g. --browser) to compare them.",
		d.uncompared, strings.Join(parts, "; "))
}

func (d reportDiff) markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "## vulngo diff\n\n| | Target | Readiness |\n|---|---|---|\n| A | `%s` | %d (%s) |\n| B | `%s` | %d (%s) |\n\n",
		d.a.Target, d.a.Readiness.Score, d.a.Readiness.Verdict, d.b.Target, d.b.Readiness.Score, d.b.Readiness.Verdict)
	b.WriteString("| Category | A → B |\n|---|---|\n")
	for _, c := range d.categories {
		fmt.Fprintf(&b, "| %s | %s |\n", c.label, c.arrow())
	}
	section := func(title string, list []scanner.Finding) {
		fmt.Fprintf(&b, "\n### %s (%d)\n\n", title, len(list))
		for _, f := range list {
			fmt.Fprintf(&b, "- **%s** %s (`%s`, `%s`)\n", strings.ToUpper(f.Severity.String()), f.Title, f.RuleID, pathOf(f.URL))
		}
	}
	section("Only in B", d.onlyB)
	section("Only in A", d.onlyA)
	fmt.Fprintf(&b, "\nIn both: %d finding(s)\n", d.same)
	if note := d.uncomparedNote(); note != "" {
		b.WriteString("\n> " + note + "\n")
	}
	return b.String()
}

func (c categoryDelta) arrow() string {
	switch {
	case !c.hasA:
		return fmt.Sprintf("– → %d", c.b)
	case !c.hasB:
		return fmt.Sprintf("%d → –", c.a)
	case c.change == 0:
		return fmt.Sprintf("%d → %d", c.a, c.b)
	}
	return fmt.Sprintf("%d → %d (%+d)", c.a, c.b, c.change)
}
