package checks

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"image"
	"image/png"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Errtu0/vulngo/internal/scanner"
)

// Fake secrets are built at runtime so this file never contains a real-looking key.
var testStripeKey = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"

func insecureHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodTrace {
			for k, v := range r.Header {
				fmt.Fprintf(w, "%s: %s\r\n", k, strings.Join(v, ","))
			}
			return
		}
		if r.URL.Path != "/" {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "Traceback (most recent call last):\n  File \"/app/views.py\", line 12, in index\nKeyError: 'x'")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "s3cr3t-session-value", Path: "/"})
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><script src="/static/app.js"></script><script src="https://cdn.example.net/lib.js"></script></body></html>`)
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprintf(w, "var k=%q;\n//# sourceMappingURL=app.js.map\n", testStripeKey)
	})
	mux.HandleFunc("/static/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"version":3,"sources":["a.ts"],"mappings":"AAAA"}`)
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "APP_ENV=prod\nDB_PASSWORD=hunter2-but-longer\n")
	})
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ref: refs/heads/main\n")
	})
	mux.HandleFunc("/uploads/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><title>Index of /uploads/</title><a href="a.pdf">a.pdf</a></html>`)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.41 (Ubuntu)")
		w.Header().Set("X-Powered-By", "PHP/7.4.3")
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		mux.ServeHTTP(w, r)
	})
}

// hardenedSPA behaves like a well-configured single-page app: every unknown
// path returns index.html with 200, which must not cause false positives.
func hardenedSPA() http.Handler {
	index := `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width, initial-scale=1"><title>App</title>` +
		`<meta name="description" content="A hardened single-page app used by the vulngo tests.">` +
		`<meta property="og:title" content="App"><meta property="og:image" content="{{origin}}/og.png">` +
		`<link rel="icon" href="/favicon.ico"></head>` +
		`<body><div id="root"></div><script src="/assets/main.js"></script></body></html>`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Server", "nginx")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case "/assets/main.js":
			h.Set("Content-Type", "application/javascript")
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
			fmt.Fprint(w, "console.log('hello')")
			return
		case "/og.png":
			h.Set("Content-Type", "image/png")
			h.Set("Cache-Control", "public, max-age=86400")
			w.Write(ogImage)
			return
		case "/robots.txt":
			h.Set("Content-Type", "text/plain")
			fmt.Fprintf(w, "User-agent: *\nDisallow:\nSitemap: http://%s/sitemap.xml\n", r.Host)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "x", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		h.Set("Content-Type", "text/html; charset=utf-8")
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		fmt.Fprint(w, strings.ReplaceAll(index, "{{origin}}", scheme+"://"+r.Host))
	})
}

func scan(t *testing.T, url string, opts scanner.Options) *scanner.Report {
	t.Helper()
	target, err := scanner.NewTarget(url, opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return scanner.Run(ctx, target, All(), scanner.RunOptions{})
}

func ruleIDs(rep *scanner.Report) map[string]scanner.Finding {
	out := make(map[string]scanner.Finding)
	for _, f := range rep.Findings {
		out[f.RuleID] = f
	}
	return out
}

func failedChecks(t *testing.T, rep *scanner.Report) {
	t.Helper()
	for _, c := range rep.FailedChecks() {
		t.Errorf("check %s failed: %s", c.ID, c.Error)
	}
}

func TestInsecureServerFindings(t *testing.T) {
	srv := httptest.NewServer(insecureHandler())
	defer srv.Close()

	rep := scan(t, srv.URL, scanner.Options{})
	failedChecks(t, rep)
	got := ruleIDs(rep)

	want := []string{
		"headers.csp-missing", "headers.clickjacking", "headers.nosniff-missing",
		"cookies.httponly-missing", "cookies.samesite-missing",
		"cors.origin-reflected-credentials",
		"disclosure.server-version", "disclosure.powered-by", "disclosure.stack-trace",
		"exposure.env-file", "exposure.git", "exposure.directory-listing",
		"frontend.secret-exposed", "frontend.sourcemap-exposed",
		"methods.trace-enabled",
	}
	for _, id := range want {
		if _, ok := got[id]; !ok {
			t.Errorf("expected finding %s", id)
		}
	}
	// Plain HTTP on localhost is normal during development.
	for _, id := range []string{"tls.no-https", "headers.hsts-missing", "cookies.secure-missing"} {
		if _, ok := got[id]; ok {
			t.Errorf("unexpected %s on a local http target", id)
		}
	}
	if t.Failed() {
		ids := make([]string, 0, len(got))
		for id := range got {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		t.Logf("got: %s", strings.Join(ids, ", "))
	}

	// Secrets and cookie values must never appear in reports.
	for _, f := range rep.Findings {
		for _, secret := range []string{testStripeKey, "s3cr3t-session-value", "hunter2-but-longer"} {
			if strings.Contains(f.Evidence, secret) || strings.Contains(f.Title, secret) {
				t.Errorf("%s leaks a secret in its evidence: %q", f.RuleID, f.Evidence)
			}
		}
	}
	if f := got["frontend.secret-exposed"]; f.Severity != scanner.SeverityCritical || !strings.HasSuffix(f.URL, "/static/app.js") {
		t.Errorf("stripe key finding wrong: %+v", f)
	}
	if f := got["cors.origin-reflected-credentials"]; f.Severity != scanner.SeverityHigh || !strings.Contains(f.Evidence, "also accepted: null") {
		t.Errorf("credentialed CORS reflection should be one high finding listing every accepted origin, got %+v", f)
	}
	perRule := map[string]int{}
	for _, f := range rep.Findings {
		perRule[f.RuleID]++
	}
	if perRule["cors.origin-reflected-credentials"] != 1 {
		t.Errorf("CORS misconfiguration reported %d times, want 1", perRule["cors.origin-reflected-credentials"])
	}
}

func TestHardenedSPAHasNoRealFindings(t *testing.T) {
	srv := httptest.NewServer(hardenedSPA())
	defer srv.Close()

	rep := scan(t, srv.URL, scanner.Options{})
	failedChecks(t, rep)
	for _, f := range rep.Findings {
		if f.Severity >= scanner.SeverityLow {
			t.Errorf("false positive on hardened SPA: %s (%s) at %s: %s", f.RuleID, f.Severity, f.URL, f.Evidence)
		}
	}
}

func TestTLSTrustedAndUntrusted(t *testing.T) {
	srv := httptest.NewTLSServer(hardenedSPA())
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	rep := scan(t, srv.URL, scanner.Options{RootCAs: pool})
	failedChecks(t, rep)
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.RuleID, "tls.") || f.Severity >= scanner.SeverityLow {
			t.Errorf("unexpected finding with a trusted certificate: %s: %s", f.RuleID, f.Evidence)
		}
	}

	// Without the CA the certificate is untrusted; on localhost this is only informational.
	target, err := scanner.NewTarget(srv.URL, scanner.Options{})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := TLS().Run(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].RuleID != "tls.cert-invalid" || findings[0].Severity != scanner.SeverityInfo {
		t.Fatalf("expected one info tls.cert-invalid finding, got %+v", findings)
	}
}

// legacyServer starts an HTTPS test server restricted to the given TLS settings.
func legacyServer(t *testing.T, cfg *tls.Config) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewUnstartedServer(hardenedSPA())
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // rejected probe handshakes are expected
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, pool
}

func runTLS(t *testing.T, url string, pool *x509.CertPool) []scanner.Finding {
	t.Helper()
	target, err := scanner.NewTarget(url, scanner.Options{RootCAs: pool, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := TLS().Run(context.Background(), target)
	if err != nil {
		t.Fatalf("TLS check failed: %v", err)
	}
	return findings
}

func TestLegacyTLSWithRSAOnlySuites(t *testing.T) {
	// Modern clients get TLS 1.3, but TLS 1.0/1.1 is still accepted with an
	// RSA key exchange suite that Go no longer offers by default. This is the
	// typical old IIS / Java configuration that a default probe would miss.
	srv, pool := legacyServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	})

	findings := runTLS(t, srv.URL, pool)
	if len(findings) != 1 || findings[0].RuleID != "tls.legacy-protocol" || findings[0].Severity != scanner.SeverityMedium {
		t.Fatalf("expected one medium tls.legacy-protocol finding, got %+v", findings)
	}
	if !strings.Contains(findings[0].Evidence, "TLS 1.1") || !strings.Contains(findings[0].Evidence, "TLS_RSA_WITH_AES_128_CBC_SHA") {
		t.Errorf("evidence should name the version and cipher: %q", findings[0].Evidence)
	}

	// Show the regression this guards against: Go's default suites can't talk to this server.
	addr := strings.TrimPrefix(srv.URL, "https://")
	target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := handshake(context.Background(), target, addr, &tls.Config{
		InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11,
	}); err == nil {
		t.Log("note: Go's default cipher suites now reach this server too")
	}
}

func TestLegacyTLSOnlyServer(t *testing.T) {
	srv, pool := legacyServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS11,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	})

	findings := runTLS(t, srv.URL, pool)
	if len(findings) != 1 {
		t.Fatalf("a legacy-only server should produce exactly one finding, got %+v", findings)
	}
	f := findings[0]
	if f.RuleID != "tls.legacy-protocol" || f.Severity != scanner.SeverityHigh || !strings.Contains(f.Evidence, "only supports legacy TLS") {
		t.Fatalf("expected a high 'only supports legacy TLS' finding, got %+v", f)
	}
}

func TestHSTSMissingOnHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	target, err := scanner.NewTarget(srv.URL, scanner.Options{RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Headers().Run(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, f := range findings {
		ids[f.RuleID] = true
	}
	if !ids["headers.hsts-missing"] || !ids["headers.nosniff-missing"] {
		t.Fatalf("expected hsts-missing and nosniff-missing, got %v", ids)
	}
	if ids["headers.csp-missing"] || ids["headers.clickjacking"] {
		t.Fatalf("CSP/framing rules should not fire on non-HTML responses: %v", ids)
	}
}

func TestSecretPatternsAndMasking(t *testing.T) {
	cases := map[string]string{
		"Stripe live secret key": testStripeKey,
		"AWS access key ID":      "AKIA" + "IOSFODNN7EXAMPLE",
		"GitHub token":           "ghp_" + strings.Repeat("a1B2", 9),
		"Slack token":            "xoxb-" + "1234567890-abcdefghij",
		"Private key":            "-----BEGIN " + "RSA PRIVATE KEY-----",
	}
	for name, sample := range cases {
		matched := false
		for _, p := range secretPatterns {
			if p.name == name && p.re.MatchString("x = '"+sample+"';") {
				matched = true
			}
		}
		if !matched {
			t.Errorf("%s pattern did not match its sample", name)
		}
	}
	if secretPatterns[0].re.MatchString("pk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc") {
		t.Error("publishable Stripe keys must not be reported as secrets")
	}

	if got := maskSecret(testStripeKey); strings.Contains(got, testStripeKey[8:20]) || !strings.HasPrefix(got, "sk_liv") {
		t.Errorf("maskSecret leaked the key: %q", got)
	}
	if got := maskSecret("short"); got != "*****" {
		t.Errorf("short secrets must be fully masked, got %q", got)
	}
}

func TestSelect(t *testing.T) {
	all, err := Select("", "")
	if err != nil || len(all) != len(All()) {
		t.Fatalf("Select all: %d, %v", len(all), err)
	}
	only, err := Select("tls, Headers", "")
	if err != nil || len(only) != 2 {
		t.Fatalf("Select only: %d, %v", len(only), err)
	}
	skipped, err := Select("", "exposure")
	if err != nil || len(skipped) != len(All())-1 {
		t.Fatalf("Select skip: %d, %v", len(skipped), err)
	}
	if _, err := Select("nope", ""); err == nil {
		t.Fatal("unknown check id should fail")
	}
	if _, err := Select("tls", "tls"); err == nil {
		t.Fatal("selecting nothing should fail")
	}

	seen := map[string]bool{}
	for _, c := range All() {
		for _, r := range c.Rules() {
			if seen[r.ID] {
				t.Errorf("duplicate rule id %s", r.ID)
			}
			seen[r.ID] = true
			if !strings.HasPrefix(r.ID, c.ID()+".") {
				t.Errorf("rule %s should be prefixed with its check id %s", r.ID, c.ID())
			}
			if r.Remediation == "" || r.Description == "" || r.Title == "" {
				t.Errorf("rule %s is missing documentation", r.ID)
			}
			// Security rules map to a CWE; SEO/performance/content rules have none.
			if scanner.CategoryOf(c) == scanner.CategorySecurity && r.CWE == "" {
				t.Errorf("security rule %s has no CWE", r.ID)
			}
			// Code rules are security rules too, except licenses and project
			// hygiene (tests, CI) and informational summaries.
			if scanner.CategoryOf(c) == scanner.CategoryCode && r.CWE == "" && c.ID() != "licenses" && c.ID() != "project" && r.Severity != scanner.SeverityInfo {
				t.Errorf("code rule %s has no CWE", r.ID)
			}
		}
	}
}

// ogImage is a 1200x630 PNG, the recommended link-preview size.
var ogImage = func() []byte {
	var buf bytes.Buffer
	_ = png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 1200, 630)))
	return buf.Bytes()
}()
