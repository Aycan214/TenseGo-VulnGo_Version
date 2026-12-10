package checks

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Errtu0/vulngo/internal/scanner"
)

func TestHardeningHeadersFollowSiteProfile(t *testing.T) {
	cases := []struct {
		name    string
		page    string
		headers map[string]string
		want    scanner.Severity
		reason  string
	}{
		{"brochure site", `<html><body><h1>Hello</h1></body></html>`, nil, scanner.SeverityLow, "rated low"},
		{"login form", `<html><body><form action="/login" method="post"><input type="email" name="e"><input type="password" name="p"></form></body></html>`,
			nil, scanner.SeverityMedium, "login or sign-up form on /"},
		{"newsletter form", `<html><body><form><input type="email" name="email"></form></body></html>`, nil, scanner.SeverityMedium, "personal data on /"},
		{"authenticated scan", `<html><body>dashboard</body></html>`, map[string]string{"Cookie": "sid=abc"}, scanner.SeverityMedium, "the scan is authenticated"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(siteHandler(t, map[string]string{"/": c.page}))
			defer srv.Close()
			target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 5 * time.Second, Headers: c.headers})
			if err != nil {
				t.Fatal(err)
			}
			got := ruleIDs(runChecks(t, target, Headers()))
			for _, id := range []string{"headers.csp-missing", "headers.clickjacking"} {
				f, ok := got[id]
				if !ok || f.Severity != c.want || !strings.Contains(f.Evidence, c.reason) {
					t.Errorf("%s: severity %s, evidence %q; want %s with %q", id, f.Severity, f.Evidence, c.want, c.reason)
				}
			}
		})
	}
}

type fakeHosts struct {
	cnames map[string]string
	hosts  map[string]bool
}

func (f fakeHosts) LookupCNAME(_ context.Context, host string) (string, error) {
	if c, ok := f.cnames[host]; ok {
		return c + ".", nil
	}
	if f.hosts[host] {
		return host + ".", nil
	}
	return "", &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (f fakeHosts) LookupHost(_ context.Context, host string) ([]string, error) {
	if f.hosts[host] {
		return []string{"192.0.2.10"}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func TestSubdomains(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.Host)
		if host == "" {
			host = r.Host
		}
		switch host {
		case "old.example.com":
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "<h1>404</h1><p>There isn't a GitHub Pages site here.</p>")
		case "blog.example.com":
			fmt.Fprint(w, "<p>Sorry, this shop is currently unavailable.</p>")
		case "staging.example.com":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><head><title>Shop (staging)</title></head><body>ok</body></html>")
		case "dev.example.com":
			w.Header().Set("WWW-Authenticate", `Basic realm="dev"`)
			w.WriteHeader(http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	oldHosts, oldCT, oldClient := hostLookup, ctSource, probeClient
	defer func() { hostLookup, ctSource, probeClient = oldHosts, oldCT, oldClient }()
	probeClient = &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr) // every subdomain is the test server
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctSource = func(context.Context, string) ([]string, error) {
		return []string{"old.example.com", "blog.example.com", "legacy.example.com", "cdn.example.com", "retired.example.com", "www.example.com"}, nil
	}
	hostLookup = fakeHosts{
		cnames: map[string]string{
			"old.example.com":    "gone-user.github.io",
			"blog.example.com":   "shop-x.myshopify.com",
			"legacy.example.com": "app-x.azurewebsites.net",
			"cdn.example.com":    "d123.retired-cdn.net",
		},
		hosts: map[string]bool{
			"gone-user.github.io": true, "shop-x.myshopify.com": true,
			"staging.example.com": true, "dev.example.com": true, "www.example.com": true,
		},
	}

	target, _ := scanner.NewTarget("https://www.example.com/", scanner.Options{})
	findings, err := Subdomains().Run(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]scanner.Finding{}
	for _, f := range findings {
		got[f.RuleID+" "+strings.Fields(f.Evidence)[0]] = f
	}
	want := map[string]scanner.Severity{
		"subdomains.takeover old.example.com":            scanner.SeverityHigh,   // GitHub Pages fingerprint
		"subdomains.takeover blog.example.com":           scanner.SeverityMedium, // Shopify: edge case
		"subdomains.takeover legacy.example.com":         scanner.SeverityHigh,   // Azure NXDOMAIN
		"subdomains.dangling-cname cdn.example.com":      scanner.SeverityMedium,
		"subdomains.staging-exposed staging.example.com": scanner.SeverityMedium,
	}
	for k, sev := range want {
		if f, ok := got[k]; !ok || f.Severity != sev {
			t.Errorf("%s: got %v (present=%v), want %s", k, f.Severity, ok, sev)
		}
	}
	for k, f := range got {
		if strings.Contains(k, "dev.example.com") || strings.Contains(k, "retired.example.com") || strings.Contains(k, "takeover www.") {
			t.Errorf("unexpected finding %s: %s", k, f.Evidence)
		}
	}
	if f := got["subdomains.staging-exposed staging.example.com"]; !strings.Contains(f.Evidence, "can index it") {
		t.Errorf("staging evidence: %q", f.Evidence)
	}
	var inventory string
	for _, f := range findings {
		if f.RuleID == "subdomains.inventory" {
			inventory = f.Evidence
		}
	}
	if !strings.Contains(inventory, "staging.example.com") || strings.Contains(inventory, "www.example.com") || strings.Contains(inventory, "retired.example.com") {
		t.Errorf("inventory must list live subdomains except the target: %q", inventory)
	}

	for _, host := range []string{"https://myapp.vercel.app/", "https://user.github.io/"} {
		target, _ := scanner.NewTarget(host, scanner.Options{})
		if _, err := Subdomains().Run(context.Background(), target); !errors.Is(err, scanner.ErrNotApplicable) {
			t.Errorf("%s: a shared platform domain must be skipped, got %v", host, err)
		}
		if _, err := Domain().Run(context.Background(), target); !errors.Is(err, scanner.ErrNotApplicable) {
			t.Errorf("%s: email records of a shared platform must not be reported, got %v", host, err)
		}
	}
}

func TestNewSecretPatterns(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	jwt := func(role string) string {
		return b64([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + b64([]byte(`{"iss":"supabase","ref":"abcdefgh","role":"`+role+`"}`)) + "." + strings.Repeat("Q", 43)
	}
	page := `<html><body><script>
const supabase = createClient("https://abcdefgh.supabase.co", "` + jwt("anon") + `");
const admin = createClient("https://abcdefgh.supabase.co", "` + jwt("service_"+"role") + `");
const db = "postgres://app:` + "Zk29xQv" + "71LmN" + `@db.acme-prod.net:5432/app";
const sample = "postgres://user:password@localhost:5432/db";
const gl = "glpat-` + "a1B2c3D4" + "e5F6g7H8i9J0" + `";
</script></body></html>`
	srv := httptest.NewServer(siteHandler(t, map[string]string{"/": page}))
	defer srv.Close()
	rep := runChecks(t, newTarget(t, srv.URL, 1), Frontend())
	titles := map[string]scanner.Severity{}
	for _, f := range rep.Findings {
		titles[f.Title] = f.Severity
		if strings.Contains(f.Evidence, "71LmN") || strings.Contains(f.Evidence, "e5F6g7H8") {
			t.Errorf("secret not masked: %q", f.Evidence)
		}
	}
	for _, want := range []string{"Supabase service_role key", "Database URL with password", "GitLab token"} {
		if sev, ok := titles[want+" exposed in frontend code"]; !ok || sev != scanner.SeverityCritical {
			t.Errorf("%s: got %v (present=%v)", want, sev, ok)
		}
	}
	n := 0
	for title := range titles {
		if strings.HasPrefix(title, "Supabase service_role") || strings.HasPrefix(title, "Database URL") {
			n++
		}
	}
	if count := len(rep.Findings); count != 3 || n != 2 {
		t.Errorf("the public anon key and the placeholder URL must not be reported; got %d findings: %v", count, titles)
	}
}

func TestSupplyChain(t *testing.T) {
	page := `<html><head>
<script src="https://polyfill.io/v3/polyfill.min.js?features=default"></script>
<script src="https://cdn.jsdelivr.net/npm/[email protected]/dist/widget.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/other/1.0.0/other.min.js" integrity="sha384-abc" crossorigin="anonymous"></script>
<script async src="https://www.googletagmanager.com/gtag/js?id=G-TEST"></script>
<link rel="stylesheet" href="https://unpkg.com/[email protected]/styles.css">
</head><body></body></html>`
	srv := httptest.NewServer(siteHandler(t, map[string]string{"/": page}))
	defer srv.Close()
	got := ruleIDs(runChecks(t, newTarget(t, srv.URL, 1), Libraries()))
	if f, ok := got["libraries.compromised-cdn"]; !ok || f.Severity != scanner.SeverityCritical || !strings.Contains(f.Evidence, "polyfill.io") {
		t.Errorf("compromised CDN: %+v", f)
	}
	f, ok := got["libraries.sri-missing"]
	if !ok || !strings.HasPrefix(f.Evidence, "2 CDN file(s)") || strings.Contains(f.Evidence, "googletagmanager") {
		t.Errorf("SRI: only fixed-version CDN files without integrity count: %q", f.Evidence)
	}
}

func TestPageHints(t *testing.T) {
	big := strings.Repeat("x", 3<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><script src="/vendor.js"></script><script src="/app.js" defer></script>
<script type="module" src="/m.js"></script></head><body>
<img src="/hero.jpg"><img src="/logo.svg" width="120" height="40"><img src="data:image/png;base64,AAAA"></body></html>`)
		case "/hero.jpg":
			w.Header().Set("Content-Type", "image/jpeg")
			w.Header().Set("Content-Length", fmt.Sprint(len(big)))
			fmt.Fprint(w, big)
		default:
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, "// js")
		}
	}))
	defer srv.Close()
	got := ruleIDs(runChecks(t, newTarget(t, srv.URL, 1), Performance()))
	checks := map[string]struct {
		sev      scanner.Severity
		evidence string
	}{
		"performance.render-blocking":  {scanner.SeverityLow, "1 blocking script(s) in <head> on /, e.g. /vendor.js"},
		"performance.image-dimensions": {scanner.SeverityInfo, "1 image(s) without width/height"},
		"performance.large-images":     {scanner.SeverityMedium, "/hero.jpg (3.0 MB)"},
	}
	for id, w := range checks {
		f, ok := got[id]
		if !ok || f.Severity != w.sev || !strings.Contains(f.Evidence, w.evidence) {
			t.Errorf("%s: %s %q, want %s with %q", id, f.Severity, f.Evidence, w.sev, w.evidence)
		}
	}
}

func TestCTSources(t *testing.T) {
	crt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") != "%.example.com" {
			t.Errorf("crt.sh query: %s", r.URL.RawQuery)
		}
		fmt.Fprint(w, `[{"common_name":"www.example.com","name_value":"www.example.com\nold.example.com"},{"common_name":"*.example.com","name_value":"*.example.com\nexample.com\nevil.com"}]`)
	}))
	defer crt.Close()
	spotter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `[{"id":"1","dns_names":["api.example.com","WWW.example.com."]},{"id":"2","dns_names":["notexample.com"]}]`)
	}))
	defer spotter.Close()
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }))
	defer broken.Close()

	oldCrt, oldSpotter := ctLogURL, certSpotterURL
	defer func() { ctLogURL, certSpotterURL = oldCrt, oldSpotter }()

	ctLogURL, certSpotterURL = crt.URL+"/", spotter.URL
	names, err := ctSubdomains(context.Background(), "example.com")
	if err != nil || strings.Join(names, " ") != "api.example.com old.example.com www.example.com" {
		t.Errorf("merged names = %v, %v", names, err)
	}
	certSpotterURL = broken.URL
	if names, err := ctSubdomains(context.Background(), "example.com"); err != nil || len(names) != 2 {
		t.Errorf("one source failing must not lose the other: %v, %v", names, err)
	}
	ctLogURL = broken.URL + "/"
	if _, err := ctSubdomains(context.Background(), "example.com"); err == nil {
		t.Error("both sources failing must be an error")
	}
}
