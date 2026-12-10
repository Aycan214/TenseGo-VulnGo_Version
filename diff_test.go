package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Errtu0/vulngo/internal/reporter"
	"github.com/Errtu0/vulngo/internal/scanner"
)

// writeReport writes a JSON report in which every check named by a finding,
// plus the given extra checks, ran; checks listed in skipped were skipped.
func writeReport(t *testing.T, name, target string, skipped []string, findings ...scanner.Finding) string {
	t.Helper()
	rep := &scanner.Report{Target: target, StartedAt: time.Now(), FinishedAt: time.Now()}
	seen := map[string]bool{}
	for _, id := range skipped {
		seen[id] = true
		rep.Checks = append(rep.Checks, scanner.CheckResult{ID: id, Name: id + " check", Status: scanner.StatusSkipped})
	}
	for _, id := range []string{"headers", "exposure", "vitals"} {
		if !seen[id] {
			seen[id] = true
			rep.Checks = append(rep.Checks, scanner.CheckResult{ID: id, Name: id + " check", Category: scanner.CategorySecurity, Status: scanner.StatusOK})
		}
	}
	for _, f := range findings {
		f.Check = strings.SplitN(f.RuleID, ".", 2)[0]
		rep.Findings = append(rep.Findings, f)
	}
	data, err := reporter.RenderJSON(rep, scanner.EvaluateGate(rep, false, scanner.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDiff(t *testing.T) {
	hsts := scanner.Rule{ID: "headers.hsts-missing", Title: "HSTS missing", Severity: scanner.SeverityMedium}
	envFile := scanner.Rule{ID: "exposure.env-file", Title: ".env exposed", Severity: scanner.SeverityCritical}
	csp := scanner.Rule{ID: "headers.csp-missing", Title: "CSP missing", Severity: scanner.SeverityLow}
	lcp := scanner.Rule{ID: "vitals.lcp", Title: "Slow LCP", Severity: scanner.SeverityHigh}
	staging := writeReport(t, "staging.json", "https://staging.example.com/", nil,
		scanner.NewFinding(csp, "https://staging.example.com/", "", ""),
		scanner.NewFinding(hsts, "https://staging.example.com/", "", ""),
		scanner.NewFinding(lcp, "https://staging.example.com/", "", ""))
	prod := writeReport(t, "prod.json", "https://www.example.com/", []string{"vitals"},
		scanner.NewFinding(csp, "https://www.example.com/", "", ""),
		scanner.NewFinding(envFile, "https://www.example.com/.env", "", ""))

	a, err := loadDiffReport(staging)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := loadDiffReport(prod)
	d := diffReports(a, b, scanner.SeverityInfo)
	if len(d.onlyB) != 1 || d.onlyB[0].RuleID != "exposure.env-file" || len(d.onlyA) != 1 || d.onlyA[0].RuleID != "headers.hsts-missing" || d.same != 1 {
		t.Fatalf("diff: onlyA=%v onlyB=%v same=%d", d.onlyA, d.onlyB, d.same)
	}
	// vitals was skipped in production: its staging finding is not a difference.
	if d.uncompared != 1 || len(d.ranOnlyA) != 1 || d.ranOnlyA[0] != "vitals check" {
		t.Errorf("uncompared=%d ranOnlyA=%v, want the skipped vitals finding set aside", d.uncompared, d.ranOnlyA)
	}
	text := d.text()
	for _, want := range []string{"Only in B (1)", "CRITICAL", ".env exposed", "(exposure.env-file, /.env)", "Only in A (1)", "In both: 1",
		"Not compared: 1 finding(s) of checks that ran only in A: vitals check"} {
		if !strings.Contains(text, want) {
			t.Errorf("text output lacks %q:\n%s", want, text)
		}
	}
	if md := d.markdown(); !strings.Contains(md, "### Only in B (1)") || !strings.Contains(md, "| A | `https://staging.example.com/`") {
		t.Errorf("markdown:\n%s", md)
	}

	devnull, _ := os.Open(os.DevNull)
	stdout := os.Stdout
	os.Stdout = devnull
	defer func() { os.Stdout = stdout; devnull.Close() }()
	if code := runDiff([]string{"--fail-on", "high", staging, prod}); code != exitGateFailed {
		t.Errorf("a critical finding only in production must fail the gate, got %d", code)
	}
	if code := runDiff([]string{"--fail-on", "high", prod, staging}); code != exitOK {
		t.Errorf("only a medium finding is new in the second report, got %d", code)
	}
	if code := runDiff([]string{staging}); code != exitError {
		t.Errorf("one report is a usage error, got %d", code)
	}
}

func TestDiffBaseAndImport(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	write := func(p, body string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write("old.py", "import hashlib\nh = hashlib.md5(password.encode())\n")
	git("init", "-q", "-b", "main")
	git("add", "-A")
	git("commit", "-q", "-m", "base")
	write("new.py", "import hashlib\nh2 = hashlib.sha1(pwd.encode())\n")
	sarif := filepath.Join(t.TempDir(), "semgrep.sarif")
	if err := os.WriteFile(sarif, []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep","rules":[{"id":"python.flask.debug","shortDescription":{"text":"Flask debug"}}]}},"results":[{"ruleId":"python.flask.debug","level":"error","message":{"text":"debug on"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"new.py"},"region":{"startLine":2}}}]}]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "r.json")
	devnull, _ := os.Open(os.DevNull)
	stdout := os.Stdout
	os.Stdout = devnull
	code := run([]string{"repo", dir, "--only", "passwords", "--offline", "--no-tui", "--diff-base", "main", "--import-sarif", sarif, "--output-format", "json", "--output-file", out})
	os.Stdout = stdout
	devnull.Close()
	if code != exitOK {
		t.Fatalf("exit %d", code)
	}
	r, err := loadDiffReport(out)
	if err != nil {
		t.Fatal(err)
	}
	var locs []string
	for _, f := range r.Findings {
		locs = append(locs, f.RuleID+"@"+f.URL)
	}
	got := strings.Join(locs, " ")
	if !strings.Contains(got, "passwords.weak-hash@new.py") || strings.Contains(got, "@old.py") || !strings.Contains(got, "import.semgrep.python-flask-debug@new.py") {
		t.Errorf("only the new file's findings and the imported one: %s", got)
	}
}
