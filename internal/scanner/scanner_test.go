package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSeverityParseAndJSON(t *testing.T) {
	for _, name := range []string{"info", "LOW", " Medium ", "high", "critical"} {
		if _, err := ParseSeverity(name); err != nil {
			t.Fatalf("ParseSeverity(%q): %v", name, err)
		}
	}
	if _, err := ParseSeverity("severe"); err == nil {
		t.Fatal("expected error for unknown severity")
	}
	b, err := json.Marshal(struct{ S Severity }{SeverityHigh})
	if err != nil || string(b) != `{"S":"high"}` {
		t.Fatalf("marshal = %s, %v", b, err)
	}
	var out struct{ S Severity }
	if err := json.Unmarshal([]byte(`{"S":"critical"}`), &out); err != nil || out.S != SeverityCritical {
		t.Fatalf("unmarshal = %v, %v", out.S, err)
	}
}

func TestFingerprintIgnoresHost(t *testing.T) {
	r := Rule{ID: "x.rule", Severity: SeverityLow}
	a := NewFinding(r, "https://staging.example.com/login?x=1", "", "sid")
	b := NewFinding(r, "http://localhost:8080/login", "", "sid")
	c := NewFinding(r, "https://staging.example.com/login", "", "other")
	if a.Fingerprint != b.Fingerprint {
		t.Fatalf("same rule/path/key should match across hosts: %s vs %s", a.Fingerprint, b.Fingerprint)
	}
	if a.Fingerprint == c.Fingerprint {
		t.Fatal("different keys must produce different fingerprints")
	}
}

func TestSanitizeEvidence(t *testing.T) {
	in := "ok\x1b[31mRED\x1b[0m‮evil\nnext\tline"
	got := SanitizeEvidence(in)
	if strings.ContainsAny(got, "\x1b‮\n\t") {
		t.Fatalf("control characters survived: %q", got)
	}
	if !strings.Contains(got, "RED") || !strings.Contains(got, "next line") {
		t.Fatalf("visible text lost: %q", got)
	}
	long := SanitizeEvidence(strings.Repeat("a", 1000))
	if len([]rune(long)) != maxEvidenceRunes {
		t.Fatalf("evidence not truncated: %d runes", len([]rune(long)))
	}
}

func TestGateFailsClosed(t *testing.T) {
	high := NewFinding(Rule{ID: "a", Severity: SeverityHigh}, "https://x/a", "", "")
	low := NewFinding(Rule{ID: "b", Severity: SeverityLow}, "https://x/b", "", "")

	rep := &Report{Findings: []Finding{high, low}, Checks: []CheckResult{{ID: "c", Status: StatusOK}}}
	if g := EvaluateGate(rep, true, SeverityHigh); g.Passed || g.Blocking != 1 {
		t.Fatalf("high finding should fail the gate: %+v", g)
	}
	if g := EvaluateGate(rep, true, SeverityCritical); !g.Passed {
		t.Fatalf("no critical finding, gate should pass: %+v", g)
	}
	if g := EvaluateGate(rep, false, SeverityHigh); !g.Passed {
		t.Fatalf("disabled gate should pass: %+v", g)
	}

	clean := &Report{Checks: []CheckResult{{ID: "c", Status: StatusError, Error: "boom"}}}
	if g := EvaluateGate(clean, true, SeverityHigh); g.Passed {
		t.Fatal("a failed check must not pass the gate (zero findings is not proof of safety)")
	}

	interrupted := &Report{Interrupted: true}
	if g := EvaluateGate(interrupted, false, SeverityHigh); g.Passed {
		t.Fatal("an interrupted scan must never pass")
	}
}

func TestBaselineOnlyNewFindingsBlock(t *testing.T) {
	old := NewFinding(Rule{ID: "a", Severity: SeverityCritical}, "https://x/a", "", "")
	fresh := NewFinding(Rule{ID: "b", Severity: SeverityLow}, "https://x/b", "", "")
	rep := &Report{Findings: []Finding{old, fresh}}
	rep.ApplyBaseline(map[string]bool{old.Fingerprint: true})

	if rep.Findings[0].New || !rep.Findings[1].New || rep.NewCount() != 1 {
		t.Fatalf("baseline marking wrong: %+v", rep.Findings)
	}
	if g := EvaluateGate(rep, true, SeverityHigh); !g.Passed {
		t.Fatalf("known critical finding should not block when a baseline is applied: %+v", g)
	}
}

type fakeCheck struct {
	id  string
	run func(ctx context.Context) ([]Finding, error)
}

func (f fakeCheck) ID() string          { return f.id }
func (f fakeCheck) Name() string        { return f.id }
func (f fakeCheck) Description() string { return "" }
func (f fakeCheck) Rules() []Rule       { return []Rule{{ID: f.id + ".rule", Severity: SeverityMedium}} }
func (f fakeCheck) Run(ctx context.Context, _ *Target) ([]Finding, error) {
	return f.run(ctx)
}

func TestRunCancellationPanicsAndErrors(t *testing.T) {
	target, err := NewTarget("http://127.0.0.1:1", Options{})
	if err != nil {
		t.Fatal(err)
	}
	finding := NewFinding(Rule{ID: "ok.rule", Severity: SeverityMedium}, "http://127.0.0.1:1/", "", "")
	checks := []Check{
		fakeCheck{id: "ok", run: func(context.Context) ([]Finding, error) { return []Finding{finding, finding}, nil }},
		fakeCheck{id: "boom", run: func(context.Context) ([]Finding, error) { panic("kaboom") }},
		fakeCheck{id: "fail", run: func(context.Context) ([]Finding, error) { return nil, errors.New("network down") }},
		fakeCheck{id: "slow", run: func(ctx context.Context) ([]Finding, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	var events int
	rep := Run(ctx, target, checks, RunOptions{OnEvent: func(Event) { events++ }})

	if !rep.Interrupted {
		t.Fatal("report should be marked interrupted")
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Check != "ok" {
		t.Fatalf("expected one de-duplicated finding from 'ok', got %+v", rep.Findings)
	}
	status := map[string]CheckStatus{}
	for _, c := range rep.Checks {
		status[c.ID] = c.Status
	}
	if status["boom"] != StatusError || status["fail"] != StatusError || status["slow"] != StatusCancelled || status["ok"] != StatusOK {
		t.Fatalf("unexpected statuses: %v", status)
	}
	if events != 2*len(checks) {
		t.Fatalf("expected start+finish events for every check, got %d", events)
	}
	if len(rep.Rules) != len(checks) {
		t.Fatalf("rules not collected: %d", len(rep.Rules))
	}
}

func TestParseTargetURL(t *testing.T) {
	u, err := ParseTargetURL("example.com")
	if err != nil || u.String() != "https://example.com/" {
		t.Fatalf("got %v, %v", u, err)
	}
	for _, bad := range []string{"", "ftp://example.com", "https://"} {
		if _, err := ParseTargetURL(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestReadinessScore(t *testing.T) {
	ok := func(id string, cat Category) CheckResult { return CheckResult{ID: id, Category: cat, Status: StatusOK} }
	finding := func(cat Category, sev Severity) Finding { return Finding{RuleID: "x", Category: cat, Severity: sev} }
	allOK := []CheckResult{ok("tls", CategorySecurity), ok("seo", CategorySEO)}

	clean := ComputeReadiness(&Report{Checks: allOK})
	if clean.Score != 100 || clean.Verdict != VerdictReady || len(clean.Categories) != 2 {
		t.Errorf("clean report: %+v", clean)
	}

	// Security 100, SEO 100-4*8=68: (100*0.40 + 68*0.15) / 0.55 = 91.27.
	seo := ComputeReadiness(&Report{Checks: allOK, Findings: []Finding{
		finding(CategorySEO, SeverityMedium), finding(CategorySEO, SeverityMedium),
		finding(CategorySEO, SeverityMedium), finding(CategorySEO, SeverityMedium),
	}})
	if seo.Score != 91 || seo.Verdict != VerdictReady || seo.Categories[1].Score != 68 || seo.Categories[1].Findings != 4 {
		t.Errorf("weighted score: %+v", seo)
	}

	high := ComputeReadiness(&Report{Checks: allOK, Findings: []Finding{finding(CategorySEO, SeverityHigh)}})
	if high.Score > 69 || high.Verdict != VerdictNeedsWork {
		t.Errorf("a high finding must cap the score at 69: %+v", high)
	}

	crit := ComputeReadiness(&Report{Checks: allOK, Findings: []Finding{finding("", SeverityCritical)}})
	if crit.Score > 39 || crit.Verdict != VerdictNotReady || crit.Categories[0].Category != CategorySecurity {
		t.Errorf("a critical finding (uncategorised = security) must cap the score at 39: %+v", crit)
	}

	failed := ComputeReadiness(&Report{Checks: []CheckResult{ok("tls", CategorySecurity), {ID: "dns", Category: CategoryDomain, Status: StatusError}}})
	if failed.Verdict != VerdictIncomplete {
		t.Errorf("a failed check must make the verdict incomplete: %+v", failed)
	}
	if r := ComputeReadiness(&Report{Checks: allOK, Interrupted: true}); r.Verdict != VerdictIncomplete {
		t.Errorf("an interrupted scan must be incomplete: %+v", r)
	}

	floor := ComputeReadiness(&Report{Checks: allOK, Findings: []Finding{
		finding(CategorySecurity, SeverityMedium), finding(CategorySecurity, SeverityMedium), finding(CategorySecurity, SeverityMedium),
		finding(CategorySecurity, SeverityMedium), finding(CategorySecurity, SeverityMedium), finding(CategorySecurity, SeverityMedium),
		finding(CategorySecurity, SeverityMedium), finding(CategorySecurity, SeverityMedium), finding(CategorySecurity, SeverityMedium),
		finding(CategorySecurity, SeverityMedium), finding(CategorySecurity, SeverityMedium), finding(CategorySecurity, SeverityMedium),
		finding(CategorySecurity, SeverityMedium), finding(CategorySecurity, SeverityMedium),
	}})
	if floor.Categories[0].Score != 0 || floor.Verdict != VerdictNotReady {
		t.Errorf("category scores must floor at 0 and many mediums must block launch: %+v", floor)
	}
}

func TestRunnerAssignsCategories(t *testing.T) {
	target, err := NewTarget("http://127.0.0.1:1", Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	rule := Rule{ID: "fake.rule", Title: "t", Severity: SeverityMedium}
	c := &categorizedCheck{fakeCheck: fakeCheck{id: "fake", run: func(context.Context) ([]Finding, error) {
		return []Finding{NewFinding(rule, "http://x/", "", "")}, nil
	}}, cat: CategoryPerformance}
	rep := Run(context.Background(), target, []Check{c}, RunOptions{})
	if rep.Checks[0].Category != CategoryPerformance || rep.Findings[0].Category != CategoryPerformance || rep.Rules[0].Category != CategoryPerformance {
		t.Errorf("category not propagated: check=%s finding=%s rule=%s", rep.Checks[0].Category, rep.Findings[0].Category, rep.Rules[0].Category)
	}
}

type categorizedCheck struct {
	fakeCheck
	cat Category
}

func (c *categorizedCheck) Category() Category { return c.cat }

func TestMemoRunsOnceAndPagesReachTheReport(t *testing.T) {
	target, err := NewTarget("http://127.0.0.1:1", Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if target.MaxPages() != DefaultMaxPages {
		t.Errorf("default crawl budget = %d", target.MaxPages())
	}
	calls := 0
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, _ := target.Memo("k", func() (any, error) { calls++; return 42, nil })
			if v != 42 {
				t.Errorf("memo value = %v", v)
			}
		}()
	}
	wg.Wait()
	if calls != 1 {
		t.Errorf("memo function ran %d times", calls)
	}

	c := fakeCheck{id: "crawler", run: func(context.Context) ([]Finding, error) {
		target.SetPages([]string{"http://127.0.0.1:1/", "http://127.0.0.1:1/about"})
		return nil, nil
	}}
	rep := Run(context.Background(), target, []Check{c}, RunOptions{})
	if len(rep.Pages) != 2 {
		t.Errorf("report pages = %v", rep.Pages)
	}
}

func TestApplySuppressions(t *testing.T) {
	mk := func(rule, url, check string) Finding {
		f := NewFinding(Rule{ID: rule, Severity: SeverityMedium}, url, "", "")
		f.Check = check
		return f
	}
	rep := &Report{
		Checks: []CheckResult{{ID: "headers", Findings: 2}, {ID: "quality", Findings: 2}},
		Findings: []Finding{
			mk("headers.csp-missing", "https://x.com/", "headers"),
			mk("headers.clickjacking", "https://x.com/", "headers"),
			mk("quality.broken-link", "https://x.com/legacy/old/page", "quality"),
			mk("quality.broken-link", "https://x.com/shop", "quality"),
		},
	}
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	expired := rep.ApplySuppressions([]Suppression{
		{Rule: "headers.*", Reason: "set by the CDN"},
		{Rule: "quality.broken-link", URL: "/legacy/*", Reason: "old pages"},
		{Rule: "quality.broken-link", URL: "/shop", Reason: "expired", Until: now.Add(-time.Hour)},
	}, now)
	if len(expired) != 1 || rep.Suppressed != 3 || len(rep.Findings) != 1 || rep.Findings[0].URL != "https://x.com/shop" {
		t.Fatalf("expired=%d suppressed=%d findings=%+v", len(expired), rep.Suppressed, rep.Findings)
	}
	if rep.Checks[0].Findings != 0 || rep.Checks[1].Findings != 1 {
		t.Errorf("per-check counts not updated: %+v", rep.Checks)
	}
	if !globMatch("/a/*/c", "/a/b/x/c") || globMatch("/a/*", "/b/a") || !globMatch("*", "/anything") {
		t.Error("globMatch")
	}
}
