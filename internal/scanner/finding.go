package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"unicode"
)

// Rule describes one kind of issue a check can report.
type Rule struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	CWE         string   `json:"cwe,omitempty"`
	OWASP       string   `json:"owasp,omitempty"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	References  []string `json:"references,omitempty"`
	// Category is filled in by the runner from the check that owns the rule.
	Category Category `json:"category,omitempty"`
}

// Finding is a single issue observed on the target.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Check    string   `json:"check"`
	Category Category `json:"category"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	// URL is the page or resource, or for code findings the file path
	// relative to the repository root (slash-separated).
	URL string `json:"url"`
	// Line is the 1-based line in the file, for code findings.
	Line        int      `json:"line,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	CWE         string   `json:"cwe,omitempty"`
	OWASP       string   `json:"owasp,omitempty"`
	References  []string `json:"references,omitempty"`
	// Fingerprint identifies the finding across runs and hosts so a baseline
	// report from staging can be compared with a later run.
	Fingerprint string `json:"fingerprint"`
	// New is true unless the same fingerprint was present in the baseline.
	New bool `json:"new"`
}

// NewFinding creates a finding from rule. key distinguishes several findings of
// the same rule on the same URL (for example the cookie name) and is part of
// the fingerprint. Evidence is sanitized because it comes from the target.
func NewFinding(rule Rule, rawURL, evidence, key string) Finding {
	return Finding{
		RuleID:      rule.ID,
		Title:       rule.Title,
		Severity:    rule.Severity,
		URL:         rawURL,
		Evidence:    SanitizeEvidence(evidence),
		Description: rule.Description,
		Remediation: rule.Remediation,
		CWE:         rule.CWE,
		OWASP:       rule.OWASP,
		References:  rule.References,
		Fingerprint: fingerprint(rule.ID, rawURL, key),
		New:         true,
	}
}

// NewCodeFinding creates a finding at a file and line of the scanned
// repository. The line is not part of the fingerprint, so a finding keeps its
// identity when code above it moves.
func NewCodeFinding(rule Rule, file string, line int, evidence, key string) Finding {
	f := NewFinding(rule, file, evidence, key)
	f.Line = line
	return f
}

// Location is the URL, or file:line for code findings.
func (f Finding) Location() string {
	if f.Line > 0 {
		return fmt.Sprintf("%s:%d", f.URL, f.Line)
	}
	return f.URL
}

// IsCode reports whether the finding points into the scanned repository.
func (f Finding) IsCode() bool {
	return f.URL != "" && !strings.Contains(f.URL, "://")
}

// fingerprint ignores scheme and host so the same issue on staging and
// production (or on a new preview URL) keeps the same identity.
func fingerprint(ruleID, rawURL, key string) string {
	loc := rawURL
	if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
		loc = u.EscapedPath()
		if loc == "" {
			loc = "/"
		}
	}
	sum := sha256.Sum256([]byte(ruleID + "\x00" + loc + "\x00" + key))
	return hex.EncodeToString(sum[:8])
}

const maxEvidenceRunes = 240

// SanitizeEvidence makes text taken from a scanned response safe to print in a
// terminal or report: it drops control characters (ANSI escapes could rewrite
// the terminal) and bidi overrides, collapses whitespace and limits length.
func SanitizeEvidence(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r), unicode.Is(unicode.Bidi_Control, r), r == unicode.ReplacementChar:
			// dropped
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if runes := []rune(out); len(runes) > maxEvidenceRunes {
		out = string(runes[:maxEvidenceRunes-3]) + "..."
	}
	return out
}
