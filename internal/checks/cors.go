package checks

import (
	"context"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleCORSCredentials = scanner.Rule{
		ID: "cors.origin-reflected-credentials", Title: "CORS trusts arbitrary origins with credentials", Severity: scanner.SeverityHigh,
		CWE: "CWE-942", OWASP: owaspA01,
		Description: "The server echoes an attacker-controlled Origin in Access-Control-Allow-Origin and allows credentials. Any website a logged-in user visits can read their data from this API.",
		Remediation: "Compare the Origin header against an exact allowlist (not a substring or suffix match) and never reflect it blindly. Express: `cors({ origin: ['https://app.example.com'], credentials: true })`.",
		References:  []string{"https://portswigger.net/web-security/cors"},
	}
	ruleCORSReflected = scanner.Rule{
		ID: "cors.origin-reflected", Title: "CORS reflects arbitrary origins", Severity: scanner.SeverityLow,
		CWE: "CWE-942", OWASP: owaspA05,
		Description: "Any origin is allowed to read responses. Without credentials this is equivalent to `*`, which is fine for public data but risky if the API ever serves user-specific data.",
		Remediation: "Restrict Access-Control-Allow-Origin to the origins that need it, or use `*` explicitly for truly public endpoints.",
	}
)

type corsCheck struct{}

// CORS checks how cross-origin requests are authorized.
func CORS() scanner.Check { return corsCheck{} }

func (corsCheck) ID() string   { return "cors" }
func (corsCheck) Name() string { return "CORS policy" }
func (corsCheck) Description() string {
	return "Origin reflection, null origin and suffix-match bypasses in Access-Control-Allow-Origin"
}
func (corsCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleCORSCredentials, ruleCORSReflected}
}

func (corsCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	host := t.URL.Hostname()
	probes := []struct {
		key    string
		origin string
	}{
		{"arbitrary", "https://vulngo-cors-check.invalid"},
		{"null", "null"},
		// Catches validation such as strings.Contains(origin, "example.com").
		{"suffix", "https://" + host + ".vulngo-cors-check.invalid"},
	}

	// One misconfiguration usually trips several probes; report it once per
	// rule and list the other accepted origins in the evidence.
	type hit struct{ url, evidence, origin string }
	var credHits, plainHits []hit
	var lastErr error
	succeeded := 0
	for _, p := range probes {
		resp, err := t.Do(ctx, scanner.Request{Header: map[string]string{"Origin": p.origin}, MaxBody: 16 << 10})
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			lastErr = err
			continue
		}
		succeeded++
		acao := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
		creds := strings.EqualFold(strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials")), "true")
		if acao != p.origin {
			continue
		}
		evidence := "Origin: " + p.origin + " -> Access-Control-Allow-Origin: " + acao
		if creds {
			credHits = append(credHits, hit{resp.URL, evidence + ", Access-Control-Allow-Credentials: true", p.origin})
		} else if p.key == "arbitrary" {
			plainHits = append(plainHits, hit{resp.URL, evidence, p.origin})
		}
	}
	if succeeded == 0 && lastErr != nil {
		return nil, lastErr
	}

	var findings []scanner.Finding
	for _, group := range []struct {
		rule scanner.Rule
		hits []hit
	}{{ruleCORSCredentials, credHits}, {ruleCORSReflected, plainHits}} {
		if len(group.hits) == 0 {
			continue
		}
		evidence := group.hits[0].evidence
		if len(group.hits) > 1 {
			var others []string
			for _, h := range group.hits[1:] {
				others = append(others, h.origin)
			}
			evidence += " (also accepted: " + strings.Join(others, ", ") + ")"
		}
		findings = append(findings, scanner.NewFinding(group.rule, group.hits[0].url, evidence, ""))
	}
	return findings, nil
}
