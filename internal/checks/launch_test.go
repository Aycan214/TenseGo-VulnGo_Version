package checks

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Errtu0/vulngo/internal/scanner"
)

// launchMistakesHandler is a site with the typical "deployed the staging
// build" problems.
func launchMistakesHandler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><meta name="robots" content="noindex, nofollow"></head><body>
<!-- <a href="/commented-out">old</a> -->
<p>Lorem ipsum dolor sit amet.</p>
<a href="/pricing">Pricing</a> <a href="/about">About</a> <a href="/account/logout">Log out</a>
<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>
<script src="/app.js"></script>
<script>var tpl = '<a href="/from-inline-js">x</a>';</script>
</body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `const api = "http://localhost:3000/api"; new URL(path, "http://localhost");`)
		case "/about":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><title>About</title></html>")
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "User-agent: *\nDisallow: /\n")
		case "/account/logout", "/commented-out", "/from-inline-js":
			t.Errorf("scanner requested %s, which it must not follow", r.URL.Path)
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

// pinnedTarget points a production-looking hostname at a local test server
// (the scanner's --resolve option).
func pinnedTarget(t *testing.T, srv *httptest.Server, hosts ...string) *scanner.Target {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	_, port, _ := net.SplitHostPort(u.Host)
	resolve := map[string]string{}
	for _, h := range hosts {
		resolve[net.JoinHostPort(h, port)] = "127.0.0.1"
	}
	target, err := scanner.NewTarget(u.Scheme+"://"+net.JoinHostPort(hosts[0], port)+"/", scanner.Options{Timeout: 5 * time.Second, Resolve: resolve})
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func runChecks(t *testing.T, target *scanner.Target, cs ...scanner.Check) *scanner.Report {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rep := scanner.Run(ctx, target, cs, scanner.RunOptions{})
	failedChecks(t, rep)
	return rep
}

func TestLaunchMistakesOnProductionHost(t *testing.T) {
	srv := httptest.NewServer(launchMistakesHandler(t))
	defer srv.Close()

	target := pinnedTarget(t, srv, "shop.example.com", "www.shop.example.com")
	rep := runChecks(t, target, SEO(), Quality(), Libraries())
	got := ruleIDs(rep)

	want := map[string]scanner.Severity{
		"seo.noindex":              scanner.SeverityHigh,
		"seo.robots-disallow-all":  scanner.SeverityHigh,
		"seo.title-missing":        scanner.SeverityMedium,
		"seo.viewport-missing":     scanner.SeverityMedium,
		"seo.description-missing":  scanner.SeverityLow,
		"seo.lang-missing":         scanner.SeverityLow,
		"seo.sitemap-missing":      scanner.SeverityLow,
		"seo.duplicate-host":       scanner.SeverityLow,
		"quality.broken-link":      scanner.SeverityLow,
		"quality.placeholder-text": scanner.SeverityLow,
		"quality.dev-reference":    scanner.SeverityMedium,
		"libraries.vulnerable":     scanner.SeverityMedium,
	}
	for id, sev := range want {
		f, ok := got[id]
		if !ok {
			t.Errorf("missing finding %s", id)
			continue
		}
		if f.Severity != sev {
			t.Errorf("%s: severity %s, want %s", id, f.Severity, sev)
		}
	}
	if f := got["quality.broken-link"]; !strings.Contains(f.Evidence, "/pricing (404, linked from /)") || strings.Contains(f.Evidence, "about") {
		t.Errorf("broken-link evidence: %q", f.Evidence)
	}
	if f := got["quality.dev-reference"]; !strings.Contains(f.Evidence, "localhost:3000") || strings.Contains(f.Evidence, "localhost in") {
		t.Errorf("dev-reference should report localhost:3000 but not the bare URL() base: %q", f.Evidence)
	}
	if f := got["libraries.vulnerable"]; !strings.Contains(f.Evidence, "jQuery 1.12.4") || !strings.Contains(f.Evidence, "CVE-2020-11022") ||
		strings.Contains(f.Evidence, "CVE-2012-6708") {
		t.Errorf("library evidence: %q", f.Evidence)
	}
	for _, f := range rep.Findings {
		if f.Category == "" {
			t.Errorf("%s has no category", f.RuleID)
		}
	}

	rd := scanner.ComputeReadiness(rep)
	if rd.Score > 69 || rd.Verdict == scanner.VerdictReady {
		t.Errorf("high findings must cap the score: %+v", rd)
	}
}

func TestStagingDirectivesAreInfoOnPreviewHosts(t *testing.T) {
	srv := httptest.NewServer(launchMistakesHandler(t))
	defer srv.Close()

	for _, host := range []string{"127.0.0.1", "staging.shop.example.com"} {
		target := pinnedTarget(t, srv, host)
		got := ruleIDs(runChecks(t, target, SEO()))
		for _, id := range []string{"seo.noindex", "seo.robots-disallow-all"} {
			if f, ok := got[id]; !ok || f.Severity != scanner.SeverityInfo || !strings.Contains(f.Evidence, "staging") {
				t.Errorf("%s on %s: want an info reminder, got %+v", id, host, f)
			}
		}
	}
}

func TestRobotsDisallowsAll(t *testing.T) {
	cases := map[string]bool{
		"User-agent: *\nDisallow: /\n":                               true,
		"User-agent: *\r\nDisallow: / # staging\r\n":                 true,
		"User-agent: Googlebot\nUser-agent: *\nDisallow: /\n":        true,
		"User-agent: *\nDisallow:\n":                                 false,
		"User-agent: *\nDisallow: /admin\n":                          false,
		"User-agent: BadBot\nDisallow: /\n\nUser-agent: *\nAllow: /": false,
		"": false,
	}
	for body, want := range cases {
		if got := robotsDisallowsAll(body); got != want {
			t.Errorf("robotsDisallowsAll(%q) = %v, want %v", body, got, want)
		}
	}
}

func TestHostClassification(t *testing.T) {
	preview := map[string]bool{
		"localhost": true, "127.0.0.1": true, "staging.example.com": true, "app-staging.example.com": true,
		"dev.example.com": true, "demo.example.com": true, "example.com": false, "www.example.com": false,
		"dev.to": false, "shop.example.com": false, "devices.example.com": false,
	}
	for host, want := range preview {
		if got := isPreviewHost(host); got != want {
			t.Errorf("isPreviewHost(%q) = %v, want %v", host, got, want)
		}
	}
	if isStagingHost("demo.example.com") || !isStagingHost("api.staging.example.com") {
		t.Error("isStagingHost should only match clear staging labels")
	}
	domains := map[string]string{
		"example.com": "example.com", "a.b.example.com": "example.com", "shop.example.com.tr": "example.com.tr",
		"example.co.uk": "example.co.uk", "app.example.co.uk": "example.co.uk",
	}
	for host, want := range domains {
		if got := registrableDomain(host); got != want {
			t.Errorf("registrableDomain(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestParsePage(t *testing.T) {
	p := parsePage("https://example.com/shop/", []byte(`<!doctype html><HTML LANG='tr'><head>
<TITLE> Mağaza &amp; Blog </TITLE>
<meta property="og:title" content="Shop"><meta name=description content=Hello>
<link rel="shortcut icon" href="/favicon.ico"><link rel="stylesheet" href="css/site.css">
</head><body>
<!-- <script src="/hidden.js"></script> -->
<script src="/a.js"></script><script src="https://cdn.example.net/x.js"></script><script src="//static.example.com/b.js"></script>
<script>document.write('<script src="/fake.js"><\/script>')</script>
<a href="mailto:x@example.com">mail</a><a href="#top">top</a><a href="../about">about</a>
</body></html>`))
	if p.title != "Mağaza & Blog" {
		t.Errorf("title = %q", p.title)
	}
	if html := p.find("html"); len(html) != 1 || html[0].attr("lang") != "tr" {
		t.Errorf("lang not parsed: %+v", html)
	}
	if d, _ := p.meta("description"); d != "Hello" {
		t.Errorf("unquoted meta = %q", d)
	}
	if len(p.linkRel("icon")) != 1 {
		t.Error("shortcut icon not recognised")
	}
	scripts := strings.Join(p.scripts(), " ")
	if scripts != "https://example.com/a.js https://static.example.com/b.js" {
		t.Errorf("same-site scripts = %q", scripts)
	}
	var links []string
	for _, u := range p.refs("a", "href") {
		links = append(links, u.String())
	}
	if strings.Join(links, " ") != "https://example.com/shop/ https://example.com/about" {
		t.Errorf("links = %v (mailto must be dropped, fragments stripped)", links)
	}
	if css := p.stylesheets(); len(css) != 1 || css[0].String() != "https://example.com/shop/css/site.css" {
		t.Errorf("stylesheets = %v", css)
	}
}

func TestMixedContent(t *testing.T) {
	target, _ := scanner.NewTarget("https://example.com/", scanner.Options{})
	siteOf := func(rawURL, body string) *site {
		return &site{pages: []sitePage{{url: rawURL, resp: &scanner.Response{URL: rawURL}, page: parsePage(rawURL, []byte(body))}}}
	}
	findings := mixedContent(target, siteOf("https://example.com/", `<script src="http://cdn.example.net/a.js"></script>
<img src="http://img.example.net/a.png"><img src="https://img.example.net/b.png"><a href="http://example.org/">plain links are fine</a>`))
	if len(findings) != 2 {
		t.Fatalf("want active + passive findings, got %+v", findings)
	}
	if findings[0].Severity != scanner.SeverityMedium || findings[1].Severity != scanner.SeverityLow {
		t.Errorf("severities: %s, %s", findings[0].Severity, findings[1].Severity)
	}
	if f := mixedContent(target, siteOf("http://example.com/", `<img src="http://img.example.net/a.png">`)); len(f) != 0 {
		t.Error("an HTTP page cannot have mixed content")
	}
}

func TestPerformanceFindings(t *testing.T) {
	oldSlow, oldVerySlow := slowTTFB, verySlowTTFB
	slowTTFB, verySlowTTFB = 40*time.Millisecond, time.Hour
	defer func() { slowTTFB, verySlowTTFB = oldSlow, oldVerySlow }()

	big := strings.Repeat("<p>content</p>\n", 200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/step", http.StatusMovedPermanently)
		case "/step":
			http.Redirect(w, r, "/", http.StatusFound)
		case "/":
			time.Sleep(60 * time.Millisecond)
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><script src="/app.js"></script></head><body>`+big+`</body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, "console.log(1)")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	target, err := scanner.NewTarget(srv.URL+"/start", scanner.Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got := ruleIDs(runChecks(t, target, Performance()))
	for _, id := range []string{"performance.compression-missing", "performance.slow-response", "performance.redirect-chain", "performance.cache-headers-missing"} {
		if _, ok := got[id]; !ok {
			t.Errorf("missing %s", id)
		}
	}
	if f := got["performance.redirect-chain"]; !strings.Contains(f.Evidence, "2 redirects") {
		t.Errorf("redirect evidence: %q", f.Evidence)
	}
	if _, ok := got["performance.http2-missing"]; ok {
		t.Error("HTTP/2 must not be required on local plain-HTTP targets")
	}
}

func TestCompressedSiteHasNoCompressionFinding(t *testing.T) {
	big := strings.Repeat("<p>content</p>\n", 200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			defer gz.Close()
			fmt.Fprint(gz, "<html><body>"+big+"</body></html>")
			return
		}
		fmt.Fprint(w, "<html><body>"+big+"</body></html>")
	}))
	defer srv.Close()

	target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if f, ok := ruleIDs(runChecks(t, target, Performance()))["performance.compression-missing"]; ok {
		t.Errorf("false positive: %s", f.Evidence)
	}
}

func detectFromURL(raw string) []detection {
	var out []detection
	for i := range jsLibraries {
		if m := jsLibraries[i].urlRe.FindStringSubmatch(raw); m != nil {
			out = append(out, detection{lib: &jsLibraries[i], version: firstGroup(m), source: raw})
		}
	}
	return out
}

func TestLibraryVersions(t *testing.T) {
	cases := []struct {
		url, lib, version, rule string
		sev                     scanner.Severity
	}{
		{"https://code.jquery.com/jquery-1.12.4.min.js", "jQuery", "1.12.4", "libraries.vulnerable", scanner.SeverityMedium},
		{"https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js", "jQuery", "3.7.1", "", 0},
		{"/wp-includes/js/jquery/jquery.min.js?ver=3.4.1", "jQuery", "3.4.1", "libraries.vulnerable", scanner.SeverityMedium},
		{"https://code.jquery.com/ui/1.12.1/jquery-ui.min.js", "jQuery UI", "1.12.1", "libraries.vulnerable", scanner.SeverityMedium},
		{"https://cdn.jsdelivr.net/npm/bootstrap@4.0.0/dist/js/bootstrap.min.js", "Bootstrap", "4.0.0", "libraries.vulnerable", scanner.SeverityMedium},
		{"https://stackpath.bootstrapcdn.com/bootstrap/4.6.2/js/bootstrap.min.js", "Bootstrap", "4.6.2", "libraries.end-of-life", scanner.SeverityMedium},
		{"https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js", "Bootstrap", "5.3.3", "", 0},
		{"https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js", "AngularJS", "1.8.2", "libraries.end-of-life", scanner.SeverityMedium},
		{"https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.15/lodash.min.js", "Lodash", "4.17.15", "libraries.vulnerable", scanner.SeverityMedium},
		{"https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.29.1/moment.min.js", "Moment.js", "2.29.1", "libraries.vulnerable", scanner.SeverityLow},
	}
	for _, c := range cases {
		ds := detectFromURL(c.url)
		if len(ds) != 1 || ds[0].lib.name != c.lib || ds[0].version != c.version {
			t.Errorf("%s: detected %+v, want %s %s", c.url, ds, c.lib, c.version)
			continue
		}
		f, ok := assessLibrary(ds[0])
		switch {
		case c.rule == "" && ok:
			t.Errorf("%s: unexpected finding %s", c.url, f.Evidence)
		case c.rule != "" && (!ok || f.RuleID != c.rule || f.Severity != c.sev):
			t.Errorf("%s: got %s/%s (%v), want %s/%s", c.url, f.RuleID, f.Severity, ok, c.rule, c.sev)
		}
	}

	// Banners inside self-hosted files and bundles.
	banners := map[string]string{
		"/*! jQuery v3.4.1 | (c) JS Foundation and other contributors */":                              "jQuery 3.4.1",
		"/*!\n * Bootstrap v3.3.7 (http://getbootstrap.com)\n */":                                      "Bootstrap 3.3.7",
		`var u,i="4.17.20",o=200,f="Unsupported core-js use. Try https://npms.io/search?q=ponyfill.",`: "Lodash 4.17.20",
		"//! moment.js\n//! version : 2.24.0\n":                                                        "Moment.js 2.24.0",
	}
	for body, want := range banners {
		found := ""
		for i := range jsLibraries {
			if m := jsLibraries[i].bodyRe.FindSubmatch([]byte(body)); m != nil {
				found = jsLibraries[i].name + " " + firstGroupBytes(m)
			}
		}
		if found != want {
			t.Errorf("banner %q: detected %q, want %q", body, found, want)
		}
	}
	if compareVersions("3.10.0", "3.4.1") <= 0 || compareVersions("1.2", "1.2.0") != 0 {
		t.Error("compareVersions must compare numerically")
	}
}

type fakeResolver struct {
	txt map[string][]string
	mx  map[string][]*net.MX
	err error
}

func (f fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	if r, ok := f.txt[name]; ok {
		return r, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f fakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if f.err != nil {
		return nil, f.err
	}
	if r, ok := f.mx[name]; ok {
		return r, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func TestDomainChecks(t *testing.T) {
	fixed := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	rdap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/domain/expiring.com":
			fmt.Fprint(w, `{"events":[{"eventAction":"registration","eventDate":"2020-03-10T00:00:00Z"},{"eventAction":"expiration","eventDate":"2026-03-10T00:00:00Z"}]}`)
		case "/domain/expired.com":
			fmt.Fprint(w, `{"events":[{"eventAction":"expiration","eventDate":"2026-02-01T00:00:00Z"}]}`)
		default:
			fmt.Fprint(w, `{"events":[{"eventAction":"expiration","eventDate":"2030-01-01T00:00:00Z"}]}`)
		}
	}))
	defer rdap.Close()

	oldResolver, oldBase, oldNow, oldDoH := resolver, rdapBaseURL, now, doh
	defer func() { resolver, rdapBaseURL, now, doh = oldResolver, oldBase, oldNow, oldDoH }()
	doh = func(context.Context, string, string) (dohAnswer, error) { return dohAnswer{}, errors.New("offline") }
	rdapBaseURL = rdap.URL + "/domain/"
	now = func() time.Time { return fixed }

	mx := []*net.MX{{Host: "mail.example.net.", Pref: 10}}
	cases := []struct {
		domain string
		res    fakeResolver
		want   map[string]scanner.Severity
	}{
		{"nothing.com", fakeResolver{mx: map[string][]*net.MX{"nothing.com": mx}},
			map[string]scanner.Severity{"domain.spf-missing": scanner.SeverityMedium, "domain.dmarc-missing": scanner.SeverityMedium}},
		{"nomail.com", fakeResolver{},
			map[string]scanner.Severity{"domain.spf-missing": scanner.SeverityLow, "domain.dmarc-missing": scanner.SeverityMedium, "domain.mx-missing": scanner.SeverityInfo}},
		{"open.com", fakeResolver{
			txt: map[string][]string{"open.com": {"google-site-verification=abc", "v=spf1 include:_spf.example.net +all"}, "_dmarc.open.com": {"v=DMARC1; p=none; rua=mailto:d@open.com"}},
			mx:  map[string][]*net.MX{"open.com": mx}},
			map[string]scanner.Severity{"domain.spf-weak": scanner.SeverityHigh, "domain.dmarc-monitor-only": scanner.SeverityLow}},
		{"twice.com", fakeResolver{
			txt: map[string][]string{"twice.com": {"v=spf1 -all", "v=spf1 include:x ~all"}, "_dmarc.twice.com": {"v=DMARC1; p=reject"}},
			mx:  map[string][]*net.MX{"twice.com": mx}},
			map[string]scanner.Severity{"domain.spf-weak": scanner.SeverityMedium}},
		{"good.com", fakeResolver{
			txt: map[string][]string{"good.com": {"v=spf1 include:_spf.example.net ~all"}, "_dmarc.good.com": {"v=DMARC1; p=quarantine; pct=100"}},
			mx:  map[string][]*net.MX{"good.com": mx}},
			map[string]scanner.Severity{}},
		{"expiring.com", fakeResolver{
			txt: map[string][]string{"expiring.com": {"v=spf1 -all"}, "_dmarc.expiring.com": {"v=DMARC1; p=reject"}},
			mx:  map[string][]*net.MX{"expiring.com": mx}},
			map[string]scanner.Severity{"domain.expiring": scanner.SeverityHigh}},
		{"expired.com", fakeResolver{
			txt: map[string][]string{"expired.com": {"v=spf1 -all"}, "_dmarc.expired.com": {"v=DMARC1; p=reject"}},
			mx:  map[string][]*net.MX{"expired.com": mx}},
			map[string]scanner.Severity{"domain.expiring": scanner.SeverityCritical}},
	}
	for _, c := range cases {
		resolver = c.res
		findings, err := analyzeDomain(context.Background(), c.domain)
		if err != nil {
			t.Errorf("%s: %v", c.domain, err)
			continue
		}
		got := map[string]scanner.Severity{}
		for _, f := range findings {
			switch f.RuleID {
			case ruleDKIMMissing.ID, ruleMailTLS.ID, ruleBIMI.ID: // covered by TestDNSHardening and TestMailExtras
			default:
				got[f.RuleID] = f.Severity
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s: got %v, want %v", c.domain, got, c.want)
		}
	}

	resolver = fakeResolver{err: errors.New("i/o timeout")}
	if _, err := analyzeDomain(context.Background(), "down.com"); err == nil {
		t.Error("all DNS lookups failing must be a check error, not a clean result")
	}

	target, _ := scanner.NewTarget("http://127.0.0.1:8080", scanner.Options{})
	if f, err := Domain().Run(context.Background(), target); !errors.Is(err, scanner.ErrNotApplicable) || len(f) != 0 {
		t.Errorf("domain check must skip IP targets: %v %v", f, err)
	}
	rep := scanner.Run(context.Background(), target, []scanner.Check{Domain()}, scanner.RunOptions{})
	if c := rep.Checks[0]; c.Status != scanner.StatusNotApplicable || c.Note == "" || len(rep.FailedChecks()) != 0 || len(rep.Unavailable()) != 0 {
		t.Errorf("a check that doesn't apply is recorded as n/a, not failed or unavailable: %+v", c)
	}
	if rd := scanner.ComputeReadiness(rep); len(rd.Categories) != 0 {
		t.Errorf("a skipped category must not be scored: %+v", rd.Categories)
	}
}

func TestFrameworkLeftovers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/storage/logs/laravel.log":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "[2026-01-05 10:12:01] production.ERROR: SQLSTATE[HY000] Connection refused\n")
		case "/telescope":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><script src="/vendor/telescope/app.js"></script></html>`)
		case "/phpmyadmin/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><head><title>phpMyAdmin</title></head></html>")
		case "/wp-config.php.bak":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "<?php\ndefine('DB_NAME', 'wp');\ndefine('DB_PASSWORD', 'x');\n")
		case "/wp-json/wp/v2/users":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `[{"id":1,"name":"Site Admin","slug":"admin"},{"id":2,"name":"Editor","slug":"editor"}]`)
		case "/.DS_Store":
			w.Header().Set("Content-Type", "application/octet-stream")
			fmt.Fprint(w, "\x00\x00\x00\x01Bud1\x00\x00\x10\x00")
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body>hi<script>var phpdebugbar = new PhpDebugBar.DebugBar();</script></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	target := pinnedTarget(t, srv, "app.example.com")
	got := ruleIDs(runChecks(t, target, Exposure(), Disclosure()))
	want := map[string]scanner.Severity{
		"exposure.log-file":        scanner.SeverityHigh,
		"exposure.debug-endpoint":  scanner.SeverityHigh,
		"exposure.admin-panel":     scanner.SeverityHigh,
		"exposure.credentials":     scanner.SeverityCritical,
		"exposure.wordpress-users": scanner.SeverityLow,
		"exposure.file-index":      scanner.SeverityLow,
		"disclosure.debug-mode":    scanner.SeverityHigh,
		"disclosure.security-txt":  scanner.SeverityInfo,
	}
	for id, sev := range want {
		if f, ok := got[id]; !ok || f.Severity != sev {
			t.Errorf("%s: got %v (present=%v), want %s", id, f.Severity, ok, sev)
		}
	}
	if _, ok := got["exposure.directory-listing"]; ok {
		t.Error("unexpected directory-listing finding")
	}
	if f := got["exposure.wordpress-users"]; strings.Contains(f.Evidence, "admin") || !strings.Contains(f.Evidence, "2 user") {
		t.Errorf("wordpress evidence should count users without naming them: %q", f.Evidence)
	}
}

func TestExpiredSecurityTxt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/security.txt" {
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "Contact: mailto:security@example.com\nExpires: 2020-01-01T00:00:00Z\n")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html></html>")
	}))
	defer srv.Close()

	f, ok := ruleIDs(runChecks(t, pinnedTarget(t, srv, "app.example.com"), Disclosure()))["disclosure.security-txt"]
	if !ok || f.Severity != scanner.SeverityLow || !strings.Contains(f.Title, "expired") {
		t.Errorf("want a low 'expired' finding, got %+v", f)
	}
}

func TestDNSHardening(t *testing.T) {
	oldResolver, oldDoH := resolver, doh
	defer func() { resolver, doh = oldResolver, oldDoH }()
	answers := map[string]dohAnswer{
		"signed.com|SOA":   {AD: true},
		"signed.com|CAA":   {Answer: []dohRecord{{Type: 257, Data: `0 issue "letsencrypt.org"`}}},
		"unsigned.com|SOA": {},
		"unsigned.com|CAA": {},
	}
	doh = func(_ context.Context, name, typ string) (dohAnswer, error) {
		if a, ok := answers[name+"|"+typ]; ok {
			return a, nil
		}
		return dohAnswer{}, errors.New("no answer")
	}
	resolver = fakeResolver{txt: map[string][]string{"selector1._domainkey.signed.com": {"v=DKIM1; k=rsa; p=MIIBIjAN"}}}

	ids := func(fs []scanner.Finding) string {
		var out []string
		for _, f := range fs {
			out = append(out, f.RuleID)
		}
		return strings.Join(out, " ")
	}
	if got := ids(dnsHardening(context.Background(), "signed.com", true)); got != "" {
		t.Errorf("a signed domain with CAA and DKIM got %q", got)
	}
	if got := ids(dnsHardening(context.Background(), "unsigned.com", true)); got != "domain.caa-missing domain.dnssec-missing domain.dkim-not-found" {
		t.Errorf("unsigned.com got %q", got)
	}
	if got := ids(dnsHardening(context.Background(), "unsigned.com", false)); strings.Contains(got, "dkim") {
		t.Error("DKIM is only expected from domains that send mail")
	}
	if got := ids(dnsHardening(context.Background(), "offline.com", false)); got != "" {
		t.Errorf("failed lookups must stay silent, got %q", got)
	}
}

func TestMailExtras(t *testing.T) {
	old := resolver
	defer func() { resolver = old }()
	resolver = fakeResolver{txt: map[string][]string{
		"_mta-sts.ready.com": {"v=STSv1; id=2026"}, "_smtp._tls.ready.com": {"v=TLSRPTv1; rua=mailto:tls@ready.com"},
		"default._bimi.ready.com": {"v=BIMI1; l=https://ready.com/logo.svg"},
	}}
	ids := func(fs []scanner.Finding) string {
		var out []string
		for _, f := range fs {
			out = append(out, f.RuleID+": "+f.Evidence)
		}
		return strings.Join(out, " | ")
	}
	if got := mailExtras(t.Context(), "ready.com", "dns://ready.com/", true, "reject"); len(got) != 0 {
		t.Errorf("all records present: %s", ids(got))
	}
	got := ids(mailExtras(t.Context(), "bare.com", "dns://bare.com/", true, "quarantine"))
	if !strings.Contains(got, "domain.mail-tls: no MTA-STS") || !strings.Contains(got, "TLS-RPT") || !strings.Contains(got, "domain.bimi") {
		t.Errorf("missing records: %s", got)
	}
	if got := mailExtras(t.Context(), "nomail.com", "dns://nomail.com/", false, "none"); len(got) != 0 {
		t.Errorf("no MX and no DMARC enforcement: nothing to suggest: %s", ids(got))
	}
}
