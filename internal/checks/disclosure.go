package checks

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleServerVersion = scanner.Rule{
		ID: "disclosure.server-version", Title: "Server header reveals software version", Severity: scanner.SeverityLow,
		CWE: "CWE-200", OWASP: owaspA05,
		Description: "Exact version numbers let attackers look up known vulnerabilities for your stack without any probing.",
		Remediation: "Hide version details. Nginx: `server_tokens off;`  Apache: `ServerTokens Prod` and `ServerSignature Off`.",
	}
	rulePoweredBy = scanner.Rule{
		ID: "disclosure.powered-by", Title: "Framework revealed in response headers", Severity: scanner.SeverityLow,
		CWE: "CWE-200", OWASP: owaspA05,
		Description: "Headers such as X-Powered-By advertise the framework (and often its version), which helps attackers pick exploits.",
		Remediation: "Remove the header. Express: `app.disable('x-powered-by')`  PHP: `expose_php = Off`  ASP.NET: `<httpRuntime enableVersionHeader=\"false\" />`.",
	}
	ruleStackTrace = scanner.Rule{
		ID: "disclosure.stack-trace", Title: "Error page leaks stack traces or internals", Severity: scanner.SeverityMedium,
		CWE: "CWE-209", OWASP: owaspA05,
		Description: "Detailed error output reveals file paths, library versions, SQL queries or code structure, which makes targeted attacks much easier.",
		Remediation: "Return generic error pages in production and log details server-side only. Make sure the framework's production mode is enabled (NODE_ENV=production, APP_DEBUG=false, DEBUG=False...).",
	}
	ruleDebugMode = scanner.Rule{
		ID: "disclosure.debug-mode", Title: "Framework debug mode is enabled", Severity: scanner.SeverityHigh,
		CWE: "CWE-489", OWASP: owaspA05,
		Description: "Debug pages expose configuration, environment variables and source code, and some (like the Werkzeug debugger) allow running code on the server.",
		Remediation: "Disable debug mode in every deployed environment: Django `DEBUG = False`, Flask `debug=False`, Laravel `APP_DEBUG=false`, Rails `config.consider_all_requests_local = false`.",
	}
	ruleSecurityTxt = scanner.Rule{
		ID: "disclosure.security-txt", Title: "No security contact published (security.txt)", Severity: scanner.SeverityInfo,
		CWE:         "CWE-1059",
		Description: "security.txt (RFC 9116) tells researchers who find a vulnerability how to report it to you. Without it, reports get lost or are published instead.",
		Remediation: "Publish /.well-known/security.txt with at least `Contact: mailto:security@your-domain` and `Expires: <date within a year>`. Generator: https://securitytxt.org/",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc9116"},
	}
)

type leakSignature struct {
	name    string
	pattern *regexp.Regexp
	debug   bool
}

var leakSignatures = []leakSignature{
	{"Django debug page", regexp.MustCompile(`You're seeing this error because you have <code>DEBUG = True</code>`), true},
	{"Werkzeug debugger", regexp.MustCompile(`(?i)Werkzeug Debugger|The debugger caught an exception in your WSGI application`), true},
	{"Rails exception page", regexp.MustCompile(`Action Controller: Exception caught`), true},
	{"Laravel Ignition debug page", regexp.MustCompile(`(?i)ignition-|Illuminate\\Foundation\\Bootstrap`), true},
	{"PHP DebugBar (Laravel Debugbar)", regexp.MustCompile(`new PhpDebugBar\.DebugBar|class="phpdebugbar`), true},
	{"Symfony web debug toolbar", regexp.MustCompile(`id="sfwdt[0-9a-f]+"|class="sf-toolbar`), true},
	{"Python traceback", regexp.MustCompile(`Traceback \(most recent call last\):`), false},
	{"Java stack trace", regexp.MustCompile(`\bat [a-zA-Z0-9_$.]+\([A-Za-z0-9_$]+\.java:\d+\)`), false},
	{"Node.js stack trace", regexp.MustCompile(`\bat [^\s()]+ \((?:/|[A-Za-z]:\\)[^)]+\.(?:js|ts|mjs|cjs):\d+:\d+\)`), false},
	{"Go panic trace", regexp.MustCompile(`goroutine \d+ \[running\]:`), false},
	{"PHP error", regexp.MustCompile(`<b>(?:Fatal error|Parse error|Warning)</b>:.{0,200} in <b>`), false},
	{".NET exception", regexp.MustCompile(`(?s)System\.[A-Za-z.]+Exception.{0,400}(?:Stack Trace|:line \d+)`), false},
	{"Ruby backtrace", regexp.MustCompile(`\.rb:\d+:in [` + "`" + `']`), false},
	{"SQL error message", regexp.MustCompile(`You have an error in your SQL syntax|ORA-\d{5}|PG::[A-Za-z]+Error|SQLSTATE\[[0-9A-Z]{5}\]|SQLite3::|unterminated quoted string at or near`), false},
}

var versionPattern = regexp.MustCompile(`\d+\.\d+`)

var poweredByHeaders = []string{"X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator", "X-Drupal-Cache"}

type disclosureCheck struct{}

// Disclosure looks for information leaks in headers and error pages.
func Disclosure() scanner.Check { return disclosureCheck{} }

func (disclosureCheck) ID() string   { return "disclosure" }
func (disclosureCheck) Name() string { return "Information disclosure" }
func (disclosureCheck) Description() string {
	return "Version headers, stack traces, database errors, framework debug pages and debug toolbars, security.txt"
}
func (disclosureCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleServerVersion, rulePoweredBy, ruleStackTrace, ruleDebugMode, ruleSecurityTxt}
}

func (disclosureCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	main, err := t.Main(ctx)
	if err != nil {
		return nil, mainPageError(err)
	}
	var findings []scanner.Finding

	if server := main.Header.Get("Server"); server != "" && versionPattern.MatchString(server) {
		findings = append(findings, scanner.NewFinding(ruleServerVersion, main.URL, "Server: "+server, ""))
	}
	for _, name := range poweredByHeaders {
		if v := main.Header.Get(name); v != "" {
			findings = append(findings, scanner.NewFinding(rulePoweredBy, main.URL, name+": "+v, name))
		}
	}

	// Pages most likely to show error details: the main page, a 404 page and
	// a request with a malformed query string. All are harmless GETs.
	pages := []*scanner.Response{main}
	if nf, err := t.NotFound(ctx); err == nil {
		pages = append(pages, nf)
	}
	if bad, err := t.Do(ctx, scanner.Request{RawQuery: "vulngo=%ZZ&id[]=", NoRedirect: true, MaxBody: 256 << 10}); err == nil {
		pages = append(pages, bad)
	}

	reported := make(map[string]bool)
	for _, page := range pages {
		body := string(page.Body)
		for _, sig := range leakSignatures {
			loc := sig.pattern.FindStringIndex(body)
			if loc == nil || reported[sig.name] {
				continue
			}
			reported[sig.name] = true
			rule := ruleStackTrace
			if sig.debug {
				rule = ruleDebugMode
			}
			snippet := body[loc[0]:min(len(body), loc[0]+160)]
			findings = append(findings, scanner.NewFinding(rule, page.URL, sig.name+": "+strings.TrimSpace(snippet), sig.name))
		}
	}
	if f, ok := securityTxt(ctx, t); ok {
		findings = append(findings, f)
	}
	return findings, ctx.Err()
}

// securityTxt reports a missing or expired /.well-known/security.txt. Local
// development servers are skipped.
func securityTxt(ctx context.Context, t *scanner.Target) (scanner.Finding, bool) {
	if isLocalHost(t.URL.Hostname()) {
		return scanner.Finding{}, false
	}
	for _, path := range []string{"/.well-known/security.txt", "/security.txt"} {
		resp, err := t.Do(ctx, scanner.Request{URL: path, MaxBody: 32 << 10})
		if err != nil || resp.StatusCode != 200 || resp.IsHTML() {
			continue
		}
		body := string(resp.Body)
		if !strings.Contains(strings.ToLower(body), "contact:") {
			continue
		}
		for _, line := range strings.Split(body, "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok || !strings.EqualFold(strings.TrimSpace(k), "expires") {
				continue
			}
			if exp, err := time.Parse(time.RFC3339, strings.TrimSpace(v)); err == nil && exp.Before(now()) {
				f := scanner.NewFinding(ruleSecurityTxt, resp.URL, "Expires: "+strings.TrimSpace(v), "expired")
				f.Title = "security.txt has expired"
				f.Severity = scanner.SeverityLow
				return f, true
			}
		}
		return scanner.Finding{}, false
	}
	if ctx.Err() != nil {
		return scanner.Finding{}, false
	}
	return scanner.NewFinding(ruleSecurityTxt, t.Resolve("/.well-known/security.txt"), "no /.well-known/security.txt with a Contact: field", ""), true
}
