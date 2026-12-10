package checks

import (
	"context"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var ruleTrace = scanner.Rule{
	ID: "methods.trace-enabled", Title: "HTTP TRACE method is enabled", Severity: scanner.SeverityLow,
	CWE: "CWE-693", OWASP: owaspA05,
	Description: "TRACE echoes the request back, including headers. Combined with other flaws it can expose cookies or auth headers (cross-site tracing) and it is never needed in production.",
	Remediation: "Disable TRACE. Apache: `TraceEnable off`; Nginx does not support TRACE by default; for app servers reject methods you don't use.",
}

type methodsCheck struct{}

// Methods checks for dangerous HTTP methods.
func Methods() scanner.Check { return methodsCheck{} }

func (methodsCheck) ID() string            { return "methods" }
func (methodsCheck) Name() string          { return "HTTP methods" }
func (methodsCheck) Description() string   { return "TRACE method (cross-site tracing)" }
func (methodsCheck) Rules() []scanner.Rule { return []scanner.Rule{ruleTrace} }

func (methodsCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	marker := "vulngo-" + scanner.RandomToken(6)
	resp, err := t.Do(ctx, scanner.Request{
		Method:     "TRACE",
		Header:     map[string]string{"X-Vulngo-Trace": marker},
		NoRedirect: true,
		MaxBody:    32 << 10,
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, nil // many servers drop TRACE connections; that is the desired behaviour
	}
	if resp.StatusCode == 200 && strings.Contains(string(resp.Body), marker) {
		return []scanner.Finding{scanner.NewFinding(ruleTrace, resp.URL, "TRACE request was echoed back with status 200", "")}, nil
	}
	return nil, nil
}
