package scanner

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// CheckStatus is the outcome of running one check.
type CheckStatus string

const (
	StatusOK        CheckStatus = "ok"
	StatusError     CheckStatus = "error"
	StatusCancelled CheckStatus = "cancelled"
	// StatusNotApplicable means the check ran and found nothing to check on
	// this target (WordPress checks on a site that isn't WordPress, DNS checks
	// on localhost). It is complete, and left out of the readiness score.
	StatusNotApplicable CheckStatus = "n/a"
	// StatusSkipped means the check could not run on this machine (no
	// browser, no git); Note says how to enable it. Left out of the score.
	StatusSkipped CheckStatus = "skipped"
)

// CheckResult summarizes one check's execution.
type CheckResult struct {
	ID       string      `json:"id"`
	Name     string      `json:"name"`
	Category Category    `json:"category"`
	Status   CheckStatus `json:"status"`
	Error    string      `json:"error,omitempty"`
	// Note explains a skipped check.
	Note       string `json:"note,omitempty"`
	Findings   int    `json:"findings"`
	DurationMs int64  `json:"duration_ms"`
}

// Report is the result of a scan.
type Report struct {
	Target      string
	StartedAt   time.Time
	FinishedAt  time.Time
	Checks      []CheckResult
	Findings    []Finding
	Rules       []Rule
	Interrupted bool
	// Pages lists the HTML pages that were crawled and analysed.
	Pages []string
	// Suppressed counts findings hidden by the config file's ignore list.
	Suppressed int
	// Screenshots of the start page (phone and desktop) in browser mode.
	Screenshots []Screenshot
	// BaselineApplied is true when findings were compared with a baseline.
	BaselineApplied bool
	// Repo is the scanned repository's path and Files how many of its files
	// were indexed (repo mode).
	Repo  string
	Files int
}

// Duration is the wall-clock time the scan took.
func (r *Report) Duration() time.Duration {
	if r.FinishedAt.IsZero() {
		return 0
	}
	return r.FinishedAt.Sub(r.StartedAt)
}

// SeverityCounts holds the number of findings per severity.
type SeverityCounts [SeverityCritical + 1]int

// Total returns the number of findings.
func (c SeverityCounts) Total() int {
	n := 0
	for _, v := range c {
		n += v
	}
	return n
}

// Counts tallies findings per severity.
func (r *Report) Counts() SeverityCounts {
	var c SeverityCounts
	for _, f := range r.Findings {
		if f.Severity >= SeverityInfo && f.Severity <= SeverityCritical {
			c[f.Severity]++
		}
	}
	return c
}

// NewCount returns how many findings are not present in the baseline.
func (r *Report) NewCount() int {
	n := 0
	for _, f := range r.Findings {
		if f.New {
			n++
		}
	}
	return n
}

// FailedChecks returns the checks that ended with an error.
func (r *Report) FailedChecks() []CheckResult {
	var out []CheckResult
	for _, c := range r.Checks {
		if c.Status == StatusError {
			out = append(out, c)
		}
	}
	return out
}

// ApplyBaseline marks findings whose fingerprint appears in known as not new.
func (r *Report) ApplyBaseline(known map[string]bool) {
	if known == nil {
		return
	}
	r.BaselineApplied = true
	for i := range r.Findings {
		r.Findings[i].New = !known[r.Findings[i].Fingerprint]
	}
}

// GateResult is the CI/CD quality gate verdict.
type GateResult struct {
	Enabled   bool     `json:"enabled"`
	Threshold Severity `json:"threshold"`
	Passed    bool     `json:"passed"`
	// Blocking counts findings at or above the threshold (only new ones when a
	// baseline was applied).
	Blocking int    `json:"blocking"`
	Reason   string `json:"reason"`
}

// EvaluateGate decides whether the scan passes. It fails closed: an interrupted
// scan or a failed check never passes, because missing results are not proof
// that the target is safe.
func EvaluateGate(r *Report, enabled bool, threshold Severity) GateResult {
	g := GateResult{Enabled: enabled, Threshold: threshold, Passed: true}

	for _, f := range r.Findings {
		if f.Severity >= threshold && (!r.BaselineApplied || f.New) {
			g.Blocking++
		}
	}

	switch {
	case r.Interrupted:
		g.Passed = false
		g.Reason = "scan was interrupted; results are incomplete"
	case !enabled:
		g.Reason = "no gate configured (use --fail-on)"
	case len(r.FailedChecks()) > 0:
		g.Passed = false
		g.Reason = fmt.Sprintf("%d check(s) failed to run; results are incomplete", len(r.FailedChecks()))
	case g.Blocking > 0:
		g.Passed = false
		scope := ""
		if r.BaselineApplied {
			scope = "new "
		}
		g.Reason = fmt.Sprintf("%d %sfinding(s) at or above %s", g.Blocking, scope, threshold)
	default:
		g.Reason = fmt.Sprintf("no findings at or above %s", threshold)
	}
	return g
}

// ErrNotApplicable is returned (wrapped, via NotApplicable) by a check that
// does not apply to the target. The runner records it as StatusNotApplicable.
var ErrNotApplicable = errors.New("not applicable")

// ErrUnavailable is returned (wrapped, via Unavailable) by a check that
// applies but cannot run on this machine. The runner records it as
// StatusSkipped.
var ErrUnavailable = errors.New("unavailable")

// NotApplicable returns an ErrNotApplicable carrying a human-readable reason.
func NotApplicable(reason string) error {
	return fmt.Errorf("%w: %s", ErrNotApplicable, reason)
}

// Unavailable returns an ErrUnavailable whose reason says how to enable the
// check.
func Unavailable(reason string) error {
	return fmt.Errorf("%w: %s", ErrUnavailable, reason)
}

// SkipReason returns the reason given to NotApplicable or Unavailable.
func SkipReason(err error) string {
	s := strings.TrimPrefix(err.Error(), ErrNotApplicable.Error()+": ")
	return strings.TrimPrefix(s, ErrUnavailable.Error()+": ")
}

// Unavailable lists the checks that could not run.
func (r *Report) Unavailable() []CheckResult {
	var out []CheckResult
	for _, c := range r.Checks {
		if c.Status == StatusSkipped {
			out = append(out, c)
		}
	}
	return out
}

// Suppression accepts a known finding (from the .vulngo.yml config file) so
// it no longer appears, counts in the score or fails the gate.
type Suppression struct {
	// Rule is a rule ID, or a prefix ending in "*" such as "headers.*".
	Rule string
	// URL optionally limits the suppression to finding URLs whose path
	// matches this glob ("*" matches anything, including "/").
	URL    string
	Reason string
	// Until makes the suppression expire (zero means it never does).
	Until time.Time
}

func (s Suppression) matches(f Finding) bool {
	if strings.HasSuffix(s.Rule, "*") {
		if !strings.HasPrefix(f.RuleID, strings.TrimSuffix(s.Rule, "*")) {
			return false
		}
	} else if f.RuleID != s.Rule {
		return false
	}
	if s.URL == "" {
		return true
	}
	path := f.URL
	if i := strings.Index(path, "://"); i >= 0 {
		path = path[i+3:]
		if j := strings.IndexByte(path, '/'); j >= 0 {
			path = path[j:]
		} else {
			path = "/"
		}
	}
	return globMatch(s.URL, path)
}

// globMatch matches s against a pattern in which "*" stands for any text.
func globMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// ApplySuppressions removes accepted findings. Suppressions past their Until
// date are not applied and are returned, so the caller can warn about them.
func (r *Report) ApplySuppressions(list []Suppression, now time.Time) (expired []Suppression) {
	var active []Suppression
	for _, s := range list {
		if !s.Until.IsZero() && now.After(s.Until) {
			expired = append(expired, s)
			continue
		}
		active = append(active, s)
	}
	if len(active) == 0 {
		return expired
	}
	kept := r.Findings[:0]
	removed := map[string]int{}
	for _, f := range r.Findings {
		suppressed := false
		for _, s := range active {
			if s.matches(f) {
				suppressed = true
				break
			}
		}
		if suppressed {
			removed[f.Check]++
			r.Suppressed++
			continue
		}
		kept = append(kept, f)
	}
	r.Findings = kept
	for i := range r.Checks {
		r.Checks[i].Findings -= removed[r.Checks[i].ID]
	}
	return expired
}
