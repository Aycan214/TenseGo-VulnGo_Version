package checks

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleHSTSMissing = scanner.Rule{
		ID: "headers.hsts-missing", Title: "Strict-Transport-Security header missing", Severity: scanner.SeverityMedium,
		CWE: "CWE-319", OWASP: owaspA05,
		Description: "Without HSTS, a user's first request (or any http:// link) can be intercepted and downgraded to plain HTTP (SSL stripping). Rated medium when the site has logins, personal-data forms or session cookies, and low otherwise.",
		Remediation: "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on every HTTPS response. Nginx: `add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;`  Express: `app.use(helmet.hsts())`.",
		References:  []string{"https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"},
	}
	ruleHSTSWeak = scanner.Rule{
		ID: "headers.hsts-weak", Title: "Strict-Transport-Security max-age is too short", Severity: scanner.SeverityLow,
		CWE: "CWE-319", OWASP: owaspA05,
		Description: "A short HSTS max-age (under 180 days) leaves frequent windows in which a downgrade attack is possible again.",
		Remediation: "Use a max-age of at least 15552000 (180 days); 31536000 (1 year) is the common recommendation.",
	}
	ruleCSPMissing = scanner.Rule{
		ID: "headers.csp-missing", Title: "Content-Security-Policy header missing", Severity: scanner.SeverityMedium,
		CWE: "CWE-693", OWASP: owaspA05,
		Description: "A Content-Security-Policy is the main browser-side defence that limits the damage of cross-site scripting (XSS) by restricting where scripts can load from. Rated medium when the site has logins, personal-data forms or session cookies, and low otherwise.",
		Remediation: "Start with `Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'` and relax it as needed. Try it first as Content-Security-Policy-Report-Only. Express: `helmet.contentSecurityPolicy()`.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"},
	}
	ruleCSPUnsafe = scanner.Rule{
		ID: "headers.csp-unsafe", Title: "Content-Security-Policy allows unsafe script sources", Severity: scanner.SeverityLow,
		CWE: "CWE-693", OWASP: owaspA05,
		Description: "The policy permits inline scripts, eval or overly broad sources for scripts, which largely defeats its XSS protection.",
		Remediation: "Remove 'unsafe-inline' and 'unsafe-eval' from script-src; use nonces or hashes for necessary inline scripts and list explicit hosts instead of wildcards.",
	}
	ruleClickjacking = scanner.Rule{
		ID: "headers.clickjacking", Title: "Page can be framed by other sites (clickjacking)", Severity: scanner.SeverityMedium,
		CWE: "CWE-1021", OWASP: owaspA05,
		Description: "Neither X-Frame-Options nor CSP frame-ancestors is set, so an attacker can embed the page in an invisible iframe and trick users into clicking buttons. Rated medium when the site has logins, personal-data forms or session cookies, and low otherwise.",
		Remediation: "Send `Content-Security-Policy: frame-ancestors 'self'` (or 'none'), and `X-Frame-Options: DENY` for older browsers.",
	}
	ruleNoSniff = scanner.Rule{
		ID: "headers.nosniff-missing", Title: "X-Content-Type-Options: nosniff missing", Severity: scanner.SeverityLow,
		CWE: "CWE-693", OWASP: owaspA05,
		Description: "Browsers may MIME-sniff responses and execute user-uploaded or JSON content as script or HTML.",
		Remediation: "Send `X-Content-Type-Options: nosniff` on all responses.",
	}
	ruleReferrer = scanner.Rule{
		ID: "headers.referrer-policy-missing", Title: "Referrer-Policy header missing", Severity: scanner.SeverityInfo,
		CWE: "CWE-200", OWASP: owaspA05,
		Description: "Without an explicit policy, older browsers send the full URL (including tokens in query strings) to third-party sites in the Referer header.",
		Remediation: "Send `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`).",
	}
)

type headersCheck struct{}

// Headers checks browser security headers on the main page.
func Headers() scanner.Check { return headersCheck{} }

func (headersCheck) ID() string   { return "headers" }
func (headersCheck) Name() string { return "Security headers" }
func (headersCheck) Description() string {
	return "HSTS, Content-Security-Policy, clickjacking protection, nosniff, Referrer-Policy"
}
func (headersCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleHSTSMissing, ruleHSTSWeak, ruleHSTSPreload, ruleCSPMissing, ruleCSPUnsafe, ruleClickjacking, ruleNoSniff, ruleReferrer, ruleModernHeaders}
}

func (headersCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	resp, err := t.Main(ctx)
	if err != nil {
		return nil, mainPageError(err)
	}
	h := resp.Header
	profile := profileOf(ctx, t)
	page := resp.URL
	var findings []scanner.Finding

	if strings.HasPrefix(page, "https://") {
		if hsts := h.Get("Strict-Transport-Security"); hsts == "" {
			findings = append(findings, profile.adjust(scanner.NewFinding(ruleHSTSMissing, page, "no Strict-Transport-Security header", "")))
		} else if age, ok := hstsMaxAge(hsts); ok && age < 15552000 {
			findings = append(findings, scanner.NewFinding(ruleHSTSWeak, page, "Strict-Transport-Security: "+hsts, ""))
		} else if f, ok := hstsPreload(page, hsts); ok {
			findings = append(findings, f)
		}
	}

	if !strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff") {
		findings = append(findings, scanner.NewFinding(ruleNoSniff, page, headerEvidence("X-Content-Type-Options", h.Get("X-Content-Type-Options")), ""))
	}

	// Policies below only matter for documents a browser renders. Reporting
	// them on JSON APIs would be noise.
	if !resp.IsHTML() {
		return findings, nil
	}

	csp := parseCSP(h.Values("Content-Security-Policy"))
	if len(csp) == 0 {
		evidence := "no Content-Security-Policy header"
		if h.Get("Content-Security-Policy-Report-Only") != "" {
			evidence = "only Content-Security-Policy-Report-Only is set (not enforced)"
		}
		findings = append(findings, profile.adjust(scanner.NewFinding(ruleCSPMissing, page, evidence, "")))
	} else if problems := unsafeCSP(csp); len(problems) > 0 {
		findings = append(findings, scanner.NewFinding(ruleCSPUnsafe, page, strings.Join(problems, "; "), ""))
	}

	xfo := strings.ToUpper(strings.TrimSpace(h.Get("X-Frame-Options")))
	_, hasFrameAncestors := csp["frame-ancestors"]
	if xfo != "DENY" && xfo != "SAMEORIGIN" && !hasFrameAncestors {
		findings = append(findings, profile.adjust(scanner.NewFinding(ruleClickjacking, page, "no X-Frame-Options and no CSP frame-ancestors", "")))
	}

	var modern []string
	if h.Get("Permissions-Policy") == "" {
		modern = append(modern, "Permissions-Policy")
	}
	if h.Get("Cross-Origin-Opener-Policy") == "" {
		modern = append(modern, "Cross-Origin-Opener-Policy")
	}
	if len(modern) > 0 {
		findings = append(findings, scanner.NewFinding(ruleModernHeaders, page, "no "+strings.Join(modern, " and "), ""))
	}
	if h.Get("Referrer-Policy") == "" {
		findings = append(findings, scanner.NewFinding(ruleReferrer, page, "no Referrer-Policy header", ""))
	}
	return findings, nil
}

func headerEvidence(name, value string) string {
	if value == "" {
		return "no " + name + " header"
	}
	return name + ": " + value
}

var ruleHSTSPreload = scanner.Rule{
	ID: "headers.hsts-preload", Title: "HSTS preload not set up correctly", Severity: scanner.SeverityInfo, CWE: "CWE-319", OWASP: owaspA05,
	Description: "Browsers ship a list of domains that are only ever opened over HTTPS (the HSTS preload list), which protects even the very first visit. The header asks for preload but doesn't meet the requirements, or meets them without asking.",
	Remediation: "Send max-age=31536000; includeSubDomains; preload on the bare domain (after checking every subdomain works over HTTPS), then submit it at hstspreload.org.",
	References:  []string{"https://hstspreload.org/"},
}

// hstsPreload checks the preload requirements: max-age of a year or more,
// includeSubDomains and the preload directive.
func hstsPreload(page, hsts string) (scanner.Finding, bool) {
	low := strings.ToLower(hsts)
	age, _ := hstsMaxAge(hsts)
	sub := strings.Contains(low, "includesubdomains")
	pre := strings.Contains(low, "preload")
	eligible := age >= 31536000 && sub
	switch {
	case pre && !eligible:
		f := scanner.NewFinding(ruleHSTSPreload, page, "Strict-Transport-Security: "+hsts+" asks for preload but needs max-age of at least 31536000 and includeSubDomains", "invalid")
		f.Severity = scanner.SeverityLow
		return f, true
	case eligible && !pre:
		return scanner.NewFinding(ruleHSTSPreload, page, "Strict-Transport-Security: "+hsts+" meets the preload requirements; add preload and submit the domain to protect first visits", "eligible"), true
	}
	return scanner.Finding{}, false
}

func hstsMaxAge(v string) (int, bool) {
	for _, part := range strings.Split(v, ";") {
		k, val, found := strings.Cut(strings.TrimSpace(part), "=")
		if found && strings.EqualFold(strings.TrimSpace(k), "max-age") {
			n, err := strconv.Atoi(strings.Trim(strings.TrimSpace(val), `"`))
			return n, err == nil
		}
	}
	return 0, false
}

// parseCSP merges all enforced Content-Security-Policy headers into
// directive -> sources.
func parseCSP(values []string) map[string][]string {
	out := make(map[string][]string)
	for _, v := range values {
		for _, directive := range strings.Split(v, ";") {
			fields := strings.Fields(directive)
			if len(fields) == 0 {
				continue
			}
			name := strings.ToLower(fields[0])
			if _, exists := out[name]; !exists {
				out[name] = fields[1:]
			}
		}
	}
	return out
}

func unsafeCSP(csp map[string][]string) []string {
	sources, ok := csp["script-src"]
	directive := "script-src"
	if !ok {
		sources, ok = csp["default-src"]
		directive = "default-src"
	}
	if !ok {
		return []string{"no script-src or default-src directive (scripts are unrestricted)"}
	}

	hasNonceOrHash := false
	for _, s := range sources {
		ls := strings.ToLower(s)
		if strings.HasPrefix(ls, "'nonce-") || strings.HasPrefix(ls, "'sha256-") || strings.HasPrefix(ls, "'sha384-") || strings.HasPrefix(ls, "'sha512-") {
			hasNonceOrHash = true
		}
	}

	var problems []string
	for _, s := range sources {
		switch ls := strings.ToLower(s); {
		case ls == "'unsafe-inline'" && !hasNonceOrHash:
			problems = append(problems, fmt.Sprintf("%s allows 'unsafe-inline'", directive))
		case ls == "'unsafe-eval'":
			problems = append(problems, fmt.Sprintf("%s allows 'unsafe-eval'", directive))
		case ls == "*" || ls == "http:" || ls == "https:" || ls == "data:":
			problems = append(problems, fmt.Sprintf("%s allows %s", directive, s))
		}
	}
	return problems
}

// mainPageError explains why content checks could not run.
func mainPageError(err error) error {
	if scanner.IsCertificateError(err) {
		return fmt.Errorf("main page unavailable: certificate verification failed (see the TLS findings; rerun with --insecure to scan the content anyway)")
	}
	return fmt.Errorf("main page unavailable: %w", err)
}

var ruleModernHeaders = scanner.Rule{
	ID: "headers.modern-missing", Title: "Permissions-Policy or Cross-Origin-Opener-Policy missing", Severity: scanner.SeverityInfo,
	CWE: "CWE-693", OWASP: owaspA05,
	Description: "Permissions-Policy limits which browser features (camera, microphone, geolocation, payment…) the page and embedded third-party frames may use; Cross-Origin-Opener-Policy keeps pages you open in a popup (or that open you) from scripting your window. Both cost nothing and limit the damage of a compromised third-party script.",
	Remediation: "Send `Permissions-Policy: camera=(), microphone=(), geolocation=()` (allow what you use) and `Cross-Origin-Opener-Policy: same-origin` (`same-origin-allow-popups` if you use OAuth or payment popups).",
	References:  []string{"https://developer.mozilla.org/docs/Web/HTTP/Headers/Permissions-Policy"},
}
