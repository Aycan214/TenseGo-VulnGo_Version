package checks

import (
	"context"
	"net/http"
	"regexp"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleCookieSecure = scanner.Rule{
		ID: "cookies.secure-missing", Title: "Cookie set without the Secure flag", Severity: scanner.SeverityMedium,
		CWE: "CWE-614", OWASP: owaspA05,
		Description: "The cookie can be sent over plain HTTP, where an attacker on the network can read it (session hijacking).",
		Remediation: "Add the `Secure` attribute. Express: `cookie: { secure: true }`  Django: `SESSION_COOKIE_SECURE = True`  Laravel: `'secure' => true` in config/session.php.",
	}
	ruleCookieHTTPOnly = scanner.Rule{
		ID: "cookies.httponly-missing", Title: "Cookie set without the HttpOnly flag", Severity: scanner.SeverityMedium,
		CWE: "CWE-1004", OWASP: owaspA05,
		Description: "JavaScript can read the cookie, so any XSS bug lets an attacker steal it.",
		Remediation: "Add the `HttpOnly` attribute to session and authentication cookies. Express: `cookie: { httpOnly: true }`  Django: `SESSION_COOKIE_HTTPONLY = True`.",
	}
	ruleCookieSameSite = scanner.Rule{
		ID: "cookies.samesite-missing", Title: "Cookie set without a SameSite attribute", Severity: scanner.SeverityLow,
		CWE: "CWE-1275", OWASP: owaspA01,
		Description: "Without SameSite, behaviour depends on the browser and the cookie may be attached to cross-site requests, which helps CSRF attacks.",
		Remediation: "Set `SameSite=Lax` (or `Strict` for sensitive cookies). Use `SameSite=None; Secure` only for cookies that must work cross-site.",
	}
)

type cookiesCheck struct{}

// Cookies checks Set-Cookie flags on the main page.
func Cookies() scanner.Check { return cookiesCheck{} }

func (cookiesCheck) ID() string   { return "cookies" }
func (cookiesCheck) Name() string { return "Cookie flags" }
func (cookiesCheck) Description() string {
	return "Secure, HttpOnly and SameSite attributes on cookies"
}
func (cookiesCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleCookieSecure, ruleCookieHTTPOnly, ruleCookieSameSite, ruleCookieScriptSession, ruleTokenInStorage}
}

func (cookiesCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	resp, err := t.Main(ctx)
	if err != nil {
		return nil, mainPageError(err)
	}
	cookies := resp.Cookies
	// Cookies set on a redirect (e.g. "/" -> "/login") are not visible on the
	// final response, so also look at the first hop.
	if resp.URL != t.URL.String() {
		if first, err := t.Do(ctx, scanner.Request{NoRedirect: true, MaxBody: 4 << 10}); err == nil {
			cookies = append(cookies, first.Cookies...)
		}
	}

	https := strings.HasPrefix(resp.URL, "https://")
	seen := make(map[string]bool)
	var findings []scanner.Finding
	for _, c := range cookies {
		if c.Name == "" || seen[c.Name] {
			continue
		}
		seen[c.Name] = true
		sensitive := isSensitiveCookie(c.Name)
		evidence := describeCookie(c)

		if https && !c.Secure {
			findings = append(findings, cookieFinding(ruleCookieSecure, resp.URL, evidence, c.Name, sensitive))
		}
		if !c.HttpOnly && !isCSRFCookie(c.Name) {
			findings = append(findings, cookieFinding(ruleCookieHTTPOnly, resp.URL, evidence, c.Name, sensitive))
		}
		if c.SameSite == 0 {
			findings = append(findings, scanner.NewFinding(ruleCookieSameSite, resp.URL, evidence, c.Name))
		}
	}
	findings = append(findings, scriptCookies(ctx, t, cookies)...)
	if f, ok := tokensInStorage(ctx, t); ok {
		findings = append(findings, f)
	}
	return findings, nil
}

var ruleTokenInStorage = scanner.Rule{
	ID: "cookies.token-in-storage", Title: "Session token kept in localStorage", Severity: scanner.SeverityMedium, CWE: "CWE-922", OWASP: "A04:2021",
	Description: "The page keeps a login or API token in localStorage or sessionStorage. Every script on the page can read it, so a single XSS bug or a compromised third-party script steals the session; unlike an HttpOnly cookie, it can't be protected from JavaScript.",
	Remediation: "Keep session tokens in a Secure, HttpOnly, SameSite cookie set by the server; if a client SDK needs storage (Supabase, Firebase), keep a strict Content-Security-Policy and few third-party scripts, and use short-lived tokens.",
}

// sdkStorage recognises auth SDKs that store their session in web storage
// by design.
var sdkStorage = regexp.MustCompile(`(?i)^sb-.*-auth-token|^supabase\.auth|^firebase:authUser|^@@auth0spajs@@|^msal\.|^oidc\.|^CognitoIdentityServiceProvider\.`)

// tokensInStorage reports web storage keys holding tokens on rendered pages.
func tokensInStorage(ctx context.Context, t *scanner.Target) (scanner.Finding, bool) {
	s, err := siteCrawl(ctx, t)
	if err != nil {
		return scanner.Finding{}, false
	}
	var keys, pages []string
	allSDK := true
	for _, sp := range s.pages {
		if sp.rendered == nil {
			continue
		}
		for _, it := range sp.rendered.Storage {
			k := it.Area + "." + it.Key
			if it.JWT {
				k += " (JWT)"
			}
			if !strings.Contains(strings.Join(keys, "|"), k) {
				keys = append(keys, k)
			}
			pages = appendOnce(pages, sp.resp.URL)
			allSDK = allSDK && sdkStorage.MatchString(it.Key)
		}
	}
	if len(keys) == 0 {
		return scanner.Finding{}, false
	}
	f := siteFinding(ruleTokenInStorage, t, pages, joinLimited(keys, 4)+" on "+pageList(pages, len(s.pages)), "")
	if allSDK {
		f.Severity = scanner.SeverityLow
		f.Evidence += " (the auth SDK's default storage: keep a strict CSP and few third-party scripts)"
	}
	return f, true
}

var ruleCookieScriptSession = scanner.Rule{
	ID: "cookies.script-readable-session", Title: "Session or token cookie readable by JavaScript", Severity: scanner.SeverityMedium,
	CWE: "CWE-1004", OWASP: owaspA05,
	Description: "A cookie that looks like a session or auth token is readable by JavaScript: it was set by a script (document.cookie) or without HttpOnly. Any cross-site scripting bug or compromised third-party script can then steal the session.",
	Remediation: "Set session and auth cookies from the server with `HttpOnly; Secure; SameSite=Lax` instead of from frontend code. If the frontend needs a token, prefer a short-lived one in memory.",
	References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"},
}

// scriptCookies reports session-like first-party cookies that a browser
// render saw without HttpOnly and that the server did not set (those are
// reported by cookies.httponly-missing already).
func scriptCookies(ctx context.Context, t *scanner.Target, server []*http.Cookie) []scanner.Finding {
	resp, _ := t.Main(ctx)
	if resp == nil || !resp.IsHTML() || browserFor(t).b == nil {
		return nil
	}
	s, err := siteCrawl(ctx, t)
	if err != nil {
		return nil
	}
	known := map[string]bool{}
	for _, c := range server {
		known[c.Name] = true
	}
	var names []string
	for _, sp := range s.pages {
		if sp.rendered == nil {
			continue
		}
		for _, c := range sp.rendered.Cookies {
			if c.ThirdParty || c.HTTPOnly || known[c.Name] || !isSensitiveCookie(c.Name) || isCSRFCookie(c.Name) {
				continue
			}
			known[c.Name] = true
			names = append(names, c.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	return []scanner.Finding{scanner.NewFinding(ruleCookieScriptSession, resp.URL, "readable by scripts after page load: "+strings.Join(names, ", "), strings.Join(names, ","))}
}

// cookieFinding lowers the severity for cookies that do not look like session
// or authentication cookies (preferences, analytics...).
func cookieFinding(rule scanner.Rule, url, evidence, name string, sensitive bool) scanner.Finding {
	f := scanner.NewFinding(rule, url, evidence, name)
	if !sensitive {
		f.Severity = scanner.SeverityLow
	}
	return f
}

// describeCookie never includes the cookie value: it may be a live session token.
func describeCookie(c *http.Cookie) string {
	flags := []string{}
	if c.Secure {
		flags = append(flags, "Secure")
	}
	if c.HttpOnly {
		flags = append(flags, "HttpOnly")
	}
	switch c.SameSite {
	case http.SameSiteLaxMode:
		flags = append(flags, "SameSite=Lax")
	case http.SameSiteStrictMode:
		flags = append(flags, "SameSite=Strict")
	case http.SameSiteNoneMode:
		flags = append(flags, "SameSite=None")
	}
	if len(flags) == 0 {
		return "cookie \"" + c.Name + "\" has no security attributes"
	}
	return "cookie \"" + c.Name + "\" attributes: " + strings.Join(flags, ", ")
}

var sensitiveCookieHints = []string{"sess", "sid", "auth", "token", "jwt", "login", "remember", "identity", "connect.sid"}

func isSensitiveCookie(name string) bool {
	n := strings.ToLower(name)
	for _, hint := range sensitiveCookieHints {
		if strings.Contains(n, hint) {
			return true
		}
	}
	return false
}

// CSRF double-submit cookies must be readable by JavaScript.
func isCSRFCookie(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "csrf") || strings.Contains(n, "xsrf")
}
