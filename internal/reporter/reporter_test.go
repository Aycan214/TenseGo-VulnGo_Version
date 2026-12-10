package reporter

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"github.com/Errtu0/vulngo/internal/codebase"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/theme"
)

func sampleReport() (*scanner.Report, scanner.GateResult) {
	rule := scanner.Rule{
		ID: "headers.csp-missing", Title: "CSP missing", Severity: scanner.SeverityMedium,
		CWE: "CWE-693", OWASP: "A05:2021", Description: "desc", Remediation: "add CSP",
		References: []string{"https://developer.mozilla.org/docs/Web/HTTP/CSP"},
	}
	hostile := scanner.Rule{ID: "disclosure.stack-trace", Title: "Trace", Severity: scanner.SeverityHigh, CWE: "CWE-209", Description: "d", Remediation: "r"}
	f1 := scanner.NewFinding(rule, "https://example.com/", "no header", "")
	f1.Check = "headers"
	f2 := scanner.NewFinding(hostile, "https://example.com/x", `<script>alert(1)</script> | pipe `+"`tick`", "")
	f2.Check = "disclosure"
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	rep := &scanner.Report{
		Target:     "https://example.com/",
		StartedAt:  start,
		FinishedAt: start.Add(1500 * time.Millisecond),
		Checks: []scanner.CheckResult{
			{ID: "headers", Name: "Security headers", Status: scanner.StatusOK, Findings: 1},
			{ID: "disclosure", Name: "Disclosure", Status: scanner.StatusOK, Findings: 1},
			{ID: "cors", Name: "CORS", Status: scanner.StatusError, Error: "timeout"},
		},
		Findings: []scanner.Finding{f2, f1},
		Rules:    []scanner.Rule{rule, hostile},
	}
	return rep, scanner.EvaluateGate(rep, true, scanner.SeverityHigh)
}

func TestSARIFStructure(t *testing.T) {
	rep, _ := sampleReport()
	out, err := RenderSARIF(rep)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID              string            `json:"ruleId"`
				RuleIndex           int               `json:"ruleIndex"`
				Level               string            `json:"level"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
			Invocations []struct {
				ExecutionSuccessful bool `json:"executionSuccessful"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 {
		t.Fatalf("bad SARIF header: %+v", doc)
	}
	run := doc.Runs[0]
	if len(run.Tool.Driver.Rules) != 2 || len(run.Results) != 2 {
		t.Fatalf("expected 2 rules and 2 results, got %d/%d", len(run.Tool.Driver.Rules), len(run.Results))
	}
	for _, r := range run.Results {
		if run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("ruleIndex %d does not point at %s", r.RuleIndex, r.RuleID)
		}
		if r.PartialFingerprints["vulngo/v1"] == "" {
			t.Errorf("missing fingerprint for %s", r.RuleID)
		}
	}
	if run.Results[0].Level != "error" || run.Results[1].Level != "warning" {
		t.Errorf("levels wrong: %s, %s", run.Results[0].Level, run.Results[1].Level)
	}
	if _, ok := run.Tool.Driver.Rules[0].Properties["security-severity"]; !ok {
		t.Error("rules need security-severity for GitHub code scanning")
	}
	if run.Invocations[0].ExecutionSuccessful {
		t.Error("a failed check means the run was not fully successful")
	}
}

func TestJSONBaselineRoundTrip(t *testing.T) {
	rep, gate := sampleReport()
	out, err := RenderJSON(rep, gate)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "base.json")
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
	known, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(known) != 2 {
		t.Fatalf("expected 2 fingerprints, got %d", len(known))
	}

	rep2, _ := sampleReport()
	rep2.ApplyBaseline(known)
	if rep2.NewCount() != 0 {
		t.Fatalf("all findings should be known, %d new", rep2.NewCount())
	}

	other := filepath.Join(t.TempDir(), "other.json")
	_ = os.WriteFile(other, []byte(`{"findings":[]}`), 0o644)
	if _, err := LoadBaseline(other); err == nil {
		t.Fatal("non-vulngo JSON must be rejected as a baseline")
	}
}

func TestMarkdownEscaping(t *testing.T) {
	rep, gate := sampleReport()
	md := RenderMarkdown(rep, gate)
	if strings.Contains(md, "<script>") {
		t.Error("markdown must escape HTML from the target")
	}
	if !strings.Contains(md, "❌ FAIL") {
		t.Error("gate status missing")
	}
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(line, "| 🟧") {
			// 5 columns => 6 unescaped pipes.
			unescaped := strings.Count(line, "|") - strings.Count(line, `\|`)
			if unescaped != 6 {
				t.Errorf("table row broken by unescaped pipes (%d): %s", unescaped, line)
			}
		}
	}
}

func TestHTMLEscapesTargetContent(t *testing.T) {
	rep, gate := sampleReport()
	out, err := RenderHTML(rep, gate)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("<script>alert(1)</script>")) {
		t.Fatal("HTML report must escape evidence from the target")
	}
	if !bytes.Contains(out, []byte("&lt;script&gt;")) {
		t.Fatal("escaped evidence missing")
	}
}

func TestJUnitIsValidXML(t *testing.T) {
	rep, gate := sampleReport()
	out, err := RenderJUnit(rep, gate)
	if err != nil {
		t.Fatal(err)
	}
	var suites junitSuites
	if err := xml.Unmarshal(out, &suites); err != nil {
		t.Fatalf("invalid XML: %v", err)
	}
	if suites.Tests != 3 || suites.Failures != 1 || suites.Errors != 1 {
		t.Fatalf("tests=%d failures=%d errors=%d", suites.Tests, suites.Failures, suites.Errors)
	}
}

func TestParseFormatsAndExport(t *testing.T) {
	f, err := ParseFormats("json, MD,sarif,json")
	if err != nil || strings.Join(f, ",") != "json,markdown,sarif" {
		t.Fatalf("ParseFormats = %v, %v", f, err)
	}
	if _, err := ParseFormats("pdf"); err == nil {
		t.Fatal("unknown format should fail")
	}

	rep, gate := sampleReport()
	if _, err := ExportReports(rep, gate, []string{"json", "sarif"}, "-", "", &bytes.Buffer{}); err == nil {
		t.Fatal("stdout with multiple formats must be rejected")
	}
	var stdout bytes.Buffer
	if _, err := ExportReports(rep, gate, []string{"json"}, "-", "", &stdout); err != nil || !json.Valid(stdout.Bytes()) {
		t.Fatalf("stdout export: %v", err)
	}
	dir := t.TempDir()
	written, err := ExportReports(rep, gate, []string{"json", "sarif", "html"}, "", dir, nil)
	if err != nil || len(written) != 3 {
		t.Fatalf("dir export: %v %v", written, err)
	}
	for _, p := range written {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("missing %s", p)
		}
	}
}

func TestTerminalRender(t *testing.T) {
	rep, gate := sampleReport()
	var buf bytes.Buffer
	RenderTerminal(&buf, theme.New(nil), rep, gate, TerminalOptions{Width: 100, MinSeverity: scanner.SeverityHigh})
	out := buf.String()
	if !strings.Contains(out, "Trace") || strings.Contains(out, "CSP missing") {
		t.Fatalf("min-severity filter not applied:\n%s", out)
	}
	if !strings.Contains(out, "FAIL") || !strings.Contains(out, "authorized") {
		t.Fatalf("gate or disclaimer missing:\n%s", out)
	}
}

func TestReadinessInReports(t *testing.T) {
	rep, gate := sampleReport()
	seoRule := scanner.Rule{ID: "seo.noindex", Title: "noindex", Severity: scanner.SeverityHigh, Category: scanner.CategorySEO, Description: "d", Remediation: "r"}
	f := scanner.NewFinding(seoRule, "https://example.com/", "meta robots", "")
	f.Check, f.Category = "seo", scanner.CategorySEO
	rep.Findings = append(rep.Findings, f)
	rep.Rules = append(rep.Rules, seoRule)
	rep.Checks = append(rep.Checks, scanner.CheckResult{ID: "seo", Name: "SEO", Category: scanner.CategorySEO, Status: scanner.StatusOK, Findings: 1})

	raw, err := RenderJSON(rep, gate)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Readiness scanner.Readiness `json:"readiness"`
		Findings  []struct {
			Category string `json:"category"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	// The sample report has a failed check, so the verdict must not claim anything.
	if doc.Readiness.Verdict != scanner.VerdictIncomplete || doc.Readiness.Score > 69 || len(doc.Readiness.Categories) != 2 {
		t.Errorf("readiness in JSON: %+v", doc.Readiness)
	}
	if doc.Findings[len(doc.Findings)-1].Category != "seo" {
		t.Errorf("finding category missing from JSON: %+v", doc.Findings)
	}

	sarif, err := RenderSARIF(rep)
	if err != nil {
		t.Fatal(err)
	}
	var sdoc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarif, &sdoc); err != nil {
		t.Fatal(err)
	}
	for _, r := range sdoc.Runs[0].Tool.Driver.Rules {
		_, hasSec := r.Properties["security-severity"]
		if isSEO := r.ID == "seo.noindex"; isSEO == hasSec {
			t.Errorf("%s: security-severity present=%v; only security rules may be security alerts", r.ID, hasSec)
		}
	}

	html, err := RenderHTML(rep, gate)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(html, []byte("Launch readiness")) || !bytes.Contains(html, []byte("SEO &amp; sharing")) {
		t.Error("HTML report lacks the readiness card")
	}
	md := RenderMarkdown(rep, gate)
	if !strings.Contains(md, "Launch readiness") || !strings.Contains(md, "| SEO & sharing |") {
		t.Errorf("Markdown lacks readiness:\n%s", md)
	}
	var term bytes.Buffer
	RenderTerminal(&term, theme.New(nil), rep, gate, TerminalOptions{Width: 100})
	if !strings.Contains(term.String(), "Launch readiness") || !strings.Contains(term.String(), "INCOMPLETE") {
		t.Errorf("terminal lacks readiness:\n%s", term.String())
	}
}

func TestRenderBadge(t *testing.T) {
	rep := &scanner.Report{Target: "https://x.com", StartedAt: time.Now(), FinishedAt: time.Now(),
		Checks: []scanner.CheckResult{{ID: "headers", Category: scanner.CategorySecurity, Status: scanner.StatusOK}}}
	svg := string(RenderBadge(rep))
	if !strings.HasPrefix(svg, "<svg") || !strings.Contains(svg, "100 · ready") || !strings.Contains(svg, "#2e9d5b") {
		t.Errorf("badge: %s", svg)
	}
	if err := xml.Unmarshal([]byte(svg), new(struct{})); err != nil {
		t.Errorf("badge is not valid XML: %v", err)
	}
}

func TestLaunchChecklist(t *testing.T) {
	rep := &scanner.Report{Findings: []scanner.Finding{{RuleID: "seo.noindex"}, {RuleID: "indexing.analytics-missing"}}}
	list := strings.Join(LaunchChecklist(rep), "\n")
	for _, want := range []string{"Remove the staging noindex", "Install analytics", "Submit every form once", "Submit the sitemap"} {
		if !strings.Contains(list, want) {
			t.Errorf("checklist lacks %q:\n%s", want, list)
		}
	}
	if md := RenderMarkdown(rep, scanner.GateResult{}); !strings.Contains(md, "<summary>Launch day checklist</summary>") || !strings.Contains(md, "- [ ] Remove the staging noindex") {
		t.Errorf("markdown lacks the checklist:\n%s", md)
	}
	clean := strings.Join(LaunchChecklist(&scanner.Report{}), "\n")
	if strings.Contains(clean, "noindex") || !strings.Contains(clean, "real-time view") {
		t.Errorf("clean checklist:\n%s", clean)
	}
}

func TestLaunchChecklistRepo(t *testing.T) {
	rep := &scanner.Report{Repo: "/src/app", Findings: []scanner.Finding{{RuleID: "history.secret"}, {RuleID: "deps.vulnerable"}}}
	list := strings.Join(LaunchChecklist(rep), "\n")
	for _, want := range []string{"Revoke and replace every key", "Upgrade the vulnerable dependencies", "--repo ."} {
		if !strings.Contains(list, want) {
			t.Errorf("repo checklist lacks %q:\n%s", want, list)
		}
	}
}

func TestNotApplicableAndUnavailable(t *testing.T) {
	note := "no Chrome, Edge or Chromium on this machine. Run `vulngo install-browser` once"
	rep := &scanner.Report{Target: "https://example.com", Checks: []scanner.CheckResult{
		{ID: "tls", Status: scanner.StatusOK},
		{ID: "wordpress", Status: scanner.StatusNotApplicable, Note: "not a WordPress site"},
		{ID: "mobile", Status: scanner.StatusSkipped, Note: note},
		{ID: "vitals", Status: scanner.StatusSkipped, Note: note},
	}}
	var buf bytes.Buffer
	RenderTerminal(&buf, theme.New(nil), rep, scanner.GateResult{}, TerminalOptions{Width: 200})
	out := buf.String()
	for _, want := range []string{"✓ wordpress (not applicable)", "– mobile (could not run)", "mobile, vitals could not run: no Chrome", "install-browser"} {
		if !strings.Contains(out, want) {
			t.Errorf("terminal output lacks %q:\n%s", want, out)
		}
	}
	if md := RenderMarkdown(rep, scanner.GateResult{}); !strings.Contains(md, "### Checks that could not run") || !strings.Contains(md, "`mobile`, `vitals`") {
		t.Errorf("markdown:\n%s", md)
	}
	html, err := RenderHTML(rep, scanner.GateResult{})
	if err != nil || !bytes.Contains(html, []byte("✓ not applicable")) || !bytes.Contains(html, []byte("could not run")) {
		t.Errorf("html statuses missing: %v", err)
	}
}

func TestCycloneDX(t *testing.T) {
	pkgs := []codebase.Package{
		{Ecosystem: "npm", Name: "@babel/core", Version: "7.1.2", License: "MIT"},
		{Ecosystem: "npm", Name: "jest", Version: "29.0.0", Dev: true},
		{Ecosystem: "PyPI", Name: "Flask_Cors", Version: "3.0.10", License: "MIT OR Apache-2.0"},
		{Ecosystem: "Go", Name: "github.com/gin-gonic/gin", Version: "1.9.1"},
		{Ecosystem: "Maven", Name: "com.fasterxml.jackson.core:jackson-databind", Version: "2.9.0"},
		{Ecosystem: "Packagist", Name: "laravel/framework", Version: "8.0.0", License: "Custom license text"},
	}
	data, err := CycloneDX("shop", pkgs, time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		BOMFormat, SpecVersion, SerialNumber string
		Components                           []struct {
			Name, Version, Scope, PURL, Group string
			Licenses                          []struct {
				License    *struct{ ID, Name string }
				Expression string
			}
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.5" || !strings.HasPrefix(doc.SerialNumber, "urn:uuid:") || len(doc.Components) != 6 {
		t.Fatalf("doc: %+v", doc)
	}
	purls := map[string]int{}
	for i, c := range doc.Components {
		purls[c.PURL] = i
	}
	for _, want := range []string{"pkg:npm/%40babel/core@7.1.2", "pkg:npm/jest@29.0.0", "pkg:pypi/flask-cors@3.0.10", "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
		"pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.0", "pkg:composer/laravel/framework@8.0.0"} {
		if _, ok := purls[want]; !ok {
			t.Errorf("missing purl %s in %v", want, purls)
		}
	}
	c := doc.Components[purls["pkg:npm/jest@29.0.0"]]
	if c.Scope != "optional" {
		t.Errorf("dev dependencies are optional: %s", c.Scope)
	}
	if l := doc.Components[purls["pkg:pypi/flask-cors@3.0.10"]].Licenses; len(l) != 1 || l[0].Expression != "MIT OR Apache-2.0" {
		t.Errorf("expression license: %+v", l)
	}
	if l := doc.Components[purls["pkg:composer/laravel/framework@8.0.0"]].Licenses; len(l) != 1 || l[0].License == nil || l[0].License.Name == "" {
		t.Errorf("non-SPDX license goes in name: %+v", l)
	}
	if g := doc.Components[purls["pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.0"]]; g.Group != "com.fasterxml.jackson.core" || g.Name != "jackson-databind" {
		t.Errorf("maven group: %+v", g)
	}
}

func TestImportSARIF(t *testing.T) {
	sarif := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL","rules":[
 {"id":"js/sql-injection","shortDescription":{"text":"Database query built from user-controlled sources"},"help":{"text":"Use parameters."},
  "properties":{"security-severity":"8.8","tags":["security","external/cwe/cwe-089"]}},
 {"id":"js/unused-local-variable","shortDescription":{"text":"Unused variable"},"defaultConfiguration":{"level":"note"}}]}},
 "results":[
 {"ruleId":"js/sql-injection","message":{"text":"This query depends on a user-provided value."},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/db.js","uriBaseId":"%SRCROOT%"},"region":{"startLine":12}}}]},
 {"ruleId":"js/unused-local-variable","level":"note","message":{"text":"Unused variable x."},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/a.js"},"region":{"startLine":3}}}]}]}]}`
	p := filepath.Join(t.TempDir(), "codeql.sarif")
	if err := os.WriteFile(p, []byte(sarif), 0o600); err != nil {
		t.Fatal(err)
	}
	fs, rules, tools, err := ImportSARIF([]string{p})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 || len(rules) != 2 || strings.Join(tools, ",") != "CodeQL" {
		t.Fatalf("import: %d findings %d rules %v", len(fs), len(rules), tools)
	}
	sql := fs[0]
	if sql.RuleID != "import.codeql.js-sql-injection" || sql.Severity != scanner.SeverityHigh || sql.CWE != "CWE-89" || sql.Location() != "src/db.js:12" || sql.Check != "import" || sql.Category != scanner.CategoryCode {
		t.Errorf("sql finding: %+v", sql)
	}
	if fs[1].Severity != scanner.SeverityLow {
		t.Errorf("a note is low: %s", fs[1].Severity)
	}
	if _, _, _, err := ImportSARIF([]string{filepath.Join(t.TempDir(), "missing.sarif")}); err == nil {
		t.Error("a missing file is an error")
	}
}
