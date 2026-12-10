package checks

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Errtu0/vulngo/internal/scanner"
)

func TestEndpointsCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<html><head><title>Listings</title><script src="/static/app.js"></script></head><body>
<form action="/search.php" method="get"><input name="q"></form><form action="/send.php" method="post"><input name="email"></form><form action="/contact" method="post"><input name="msg"></form></body></html>`)
		case r.URL.Path == "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, "fetch(\"/api/listings/42\"); axios.get('/api/users?page=2'); fetch(`/api/orders/${id}/cancel`);")
		case r.URL.Path == "/api/listings/42", r.URL.Path == "/api/users" && r.URL.Query().Get("page") == "2":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":true}`)
		case r.URL.Path == "/api/listings/abc":
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, "Traceback (most recent call last):\n  File \"app.py\", line 12")
		case r.URL.Path == "/api/users":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "<html><body><h1>Bad Request</h1></body></html>")
		case strings.HasPrefix(r.URL.Path, "/api/vulngo-check-"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":true}`)
		case strings.Contains(r.URL.Path, "cancel"):
			t.Errorf("a state-changing endpoint was requested: %s", r.URL)
		default:
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprintf(w, "<pre>Cannot GET %s</pre>", r.URL.Path)
		}
	}))
	defer srv.Close()

	got := ruleIDs(runChecks(t, newTarget(t, srv.URL, 3), Endpoints()))
	want := map[string]struct {
		sev  scanner.Severity
		text string
	}{
		"endpoints.inventory":                {scanner.SeverityInfo, "GET /api/listings/42"},
		"endpoints.server-error":             {scanner.SeverityHigh, "GET /api/listings/abc → 500 (Python traceback)"},
		"endpoints.html-errors":              {scanner.SeverityLow, "/api/users?page=abc → 400 text/html"},
		"endpoints.api-soft-404":             {scanner.SeverityLow, "/api/vulngo-check-"},
		"endpoints.form-action-missing":      {scanner.SeverityMedium, "GET /search.php (404)"},
		"endpoints.default-404":              {scanner.SeverityLow, "Cannot GET"},
		"endpoints.error-monitoring-missing": {scanner.SeverityInfo, "no error monitoring"},
	}
	for id, w := range want {
		f, ok := got[id]
		if !ok || f.Severity != w.sev || !strings.Contains(f.Evidence, w.text) {
			t.Errorf("%s: present=%v %s %q, want %s with %q", id, ok, f.Severity, f.Evidence, w.sev, w.text)
		}
	}
	if ev := got["endpoints.form-action-missing"].Evidence; strings.Contains(ev, "/contact") || strings.Contains(ev, "/send.php") {
		t.Error("extension-less routes and sending handlers (send.php) must not be requested")
	}
}

func TestMalformedAndPrefix(t *testing.T) {
	cases := map[string]string{
		"https://x.com/api/items/42":                                     "https://x.com/api/items/abc",
		"https://x.com/api/u/3f2a1b4c-1d2e-4f5a-9b8c-7d6e5f4a3b2c/posts": "https://x.com/api/u/abc/posts",
		"https://x.com/api/search?q=mug&page=2":                          "https://x.com/api/search?page=abc&q=abc",
	}
	for in, want := range cases {
		if got, ok := malformed(in); !ok || got != want {
			t.Errorf("malformed(%s) = %s, want %s", in, got, want)
		}
	}
	if _, ok := malformed("https://x.com/api/health"); ok {
		t.Error("nothing to malform in /api/health")
	}
	if apiPrefix("https://x.com/api/items/1") != "/api" || apiPrefix("https://x.com/health") != "" {
		t.Error("apiPrefix")
	}
}

// rewriteTransport sends every request to the test server, keeping the path
// and query, so third-party URLs can be tested offline.
type rewriteTransport struct{ to *url.URL }

func (rt rewriteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.URL.Scheme, r2.URL.Host = rt.to.Scheme, rt.to.Host
	r2.Host = rt.to.Host
	r2.Header.Set("X-Original-Host", r.URL.Host)
	return http.DefaultTransport.RoundTrip(r2)
}

func TestLeaksCheck(t *testing.T) {
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Original-Host") == "s3.amazonaws.com" && r.URL.Path == "/listings-uploads/" {
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, `<?xml version="1.0"?><ListBucketResult><Name>listings-uploads</Name><Contents><Key>a.jpg</Key></Contents><Contents><Key>backup.sql</Key></Contents></ListBucketResult>`)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer cloud.Close()
	cloudURL, _ := url.Parse(cloud.URL)
	oldClient := externalClient
	defer func() { externalClient = oldClient }()
	externalClient = &http.Client{Timeout: 5 * time.Second, Transport: rewriteTransport{cloudURL}}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<html><head><title>Shop</title></head><body>
<form action="/login"><input name="u"><input type="password" name="p"></form>
<a href="/account?access_token=abcdef1234567890xyz">Account</a>
<img src="https://listings-uploads.s3.amazonaws.com/a.jpg" alt="Listing"></body></html>`)
		case "/graphql":
			if strings.Contains(r.URL.Query().Get("query"), "__schema") {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`)
				return
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 5 * time.Second, MaxPages: 2, Headers: map[string]string{"Cookie": "sid=test"}})
	if err != nil {
		t.Fatal(err)
	}
	got := ruleIDs(runChecks(t, target, Leaks()))
	want := map[string]struct {
		sev  scanner.Severity
		text string
	}{
		"leaks.password-get-form":      {scanner.SeverityHigh, `method=""`},
		"leaks.token-in-url":           {scanner.SeverityMedium, "access_token=abcdef******0xyz"},
		"leaks.cacheable-private-page": {scanner.SeverityMedium, "fetched with your login"},
		"leaks.public-bucket":          {scanner.SeverityHigh, "S3 listings-uploads (listing returned 2 object(s)"},
		"leaks.graphql-introspection":  {scanner.SeverityMedium, `query type "Query"`},
	}
	for id, w := range want {
		f, ok := got[id]
		if !ok || f.Severity != w.sev || !strings.Contains(f.Evidence, w.text) {
			t.Errorf("%s: present=%v %s %q, want %s with %q", id, ok, f.Severity, f.Evidence, w.sev, w.text)
		}
	}
	if strings.Contains(got["leaks.token-in-url"].Evidence, "abcdef1234567890xyz") {
		t.Error("the token must be masked")
	}
}

func TestWordPressCheck(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/core/version-check/1.7/":
			fmt.Fprint(w, `{"offers":[{"current":"6.7.1"}]}`)
		case r.URL.Query().Get("request[slug]") == "contact-form-7":
			fmt.Fprint(w, `{"version":"6.0.1"}`)
		default:
			fmt.Fprint(w, `{"error":"Plugin not found."}`)
		}
	}))
	defer api.Close()
	oldBase := wpAPIBase
	defer func() { wpAPIBase = oldBase }()
	wpAPIBase = api.URL

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<html><head><title>Blog</title><meta name="generator" content="WordPress 6.4.2">
<link rel="stylesheet" href="/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.8">
<script src="/wp-content/plugins/premium-thing/x.js?ver=1.0"></script>
<link rel="stylesheet" href="/wp-content/themes/astra/style.css?ver=4.1"></head><body>Blog</body></html>`)
		case "/readme.html":
			fmt.Fprint(w, "<h1>WordPress</h1> Version 6.4.2")
		case "/xmlrpc.php":
			w.WriteHeader(http.StatusMethodNotAllowed)
			fmt.Fprint(w, "XML-RPC server accepts POST requests only.")
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	got := ruleIDs(runChecks(t, newTarget(t, site.URL, 1), WordPress()))
	want := map[string]struct {
		sev  scanner.Severity
		text string
	}{
		"wordpress.core-outdated":    {scanner.SeverityMedium, "WordPress 6.4.2, latest is 6.7.1"},
		"wordpress.plugins-outdated": {scanner.SeverityMedium, "contact-form-7 5.8 (latest 6.0.1)"},
		"wordpress.xmlrpc-enabled":   {scanner.SeverityMedium, "405"},
		"wordpress.version-exposed":  {scanner.SeverityLow, "/readme.html is public"},
		"wordpress.inventory":        {scanner.SeverityInfo, "theme: astra"},
	}
	for id, w := range want {
		f, ok := got[id]
		if !ok || f.Severity != w.sev || !strings.Contains(f.Evidence, w.text) {
			t.Errorf("%s: present=%v %s %q, want %s with %q", id, ok, f.Severity, f.Evidence, w.sev, w.text)
		}
	}
	if strings.Contains(got["wordpress.plugins-outdated"].Evidence, "premium-thing") {
		t.Error("plugins not on wordpress.org can't be judged")
	}

	plain := httptest.NewServer(siteHandler(t, map[string]string{"/": "<html><body>Hello</body></html>"}))
	defer plain.Close()
	if _, err := WordPress().Run(t.Context(), newTarget(t, plain.URL, 1)); !errors.Is(err, scanner.ErrNotApplicable) {
		t.Errorf("a non-WordPress site must be skipped: %v", err)
	}
	if branchesBehind("6.4.2", "6.7.1") != 3 || branchesBehind("6.7", "6.7.1") != 0 || branchesBehind("5.9.3", "6.1") != 2 {
		t.Error("branchesBehind")
	}
}

func TestTokenInURLIgnoresAnalytics(t *testing.T) {
	page := `<html><body><a href="/profile?sid=abcdefgh12345678">Me</a>
<img src="https://region1.google-analytics.com/g/collect?v=2&sid=1765432100&tid=G-X">
<script src="https://widget.example.net/w.js?sessionid=zzzzzzzz9999"></script></body></html>`
	srv := httptest.NewServer(siteHandler(t, map[string]string{"/": page}))
	defer srv.Close()
	f := ruleIDs(runChecks(t, newTarget(t, srv.URL, 1), Leaks()))["leaks.token-in-url"]
	if !strings.Contains(f.Evidence, "/profile?sid=") || strings.Contains(f.Evidence, "google-analytics") || strings.Contains(f.Evidence, "widget.example.net") {
		t.Errorf("only the site's own session ID in a URL counts: %q", f.Evidence)
	}
}
