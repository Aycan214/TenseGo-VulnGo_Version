package checks

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Errtu0/vulngo/internal/scanner"
)

// siteHandler serves a small site: pages map path -> HTML body. Unknown paths
// are 404; forbidden paths fail the test when requested.
func siteHandler(t *testing.T, pages map[string]string, forbidden ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slices.Contains(forbidden, r.URL.Path) {
			t.Errorf("crawler requested %s, which it must never follow", r.URL.Path)
		}
		body, ok := pages[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, ".xml"):
			w.Header().Set("Content-Type", "application/xml")
		case strings.HasSuffix(r.URL.Path, ".txt"):
			w.Header().Set("Content-Type", "text/plain")
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		fmt.Fprint(w, body)
	})
}

func newTarget(t *testing.T, rawURL string, maxPages int) *scanner.Target {
	t.Helper()
	target, err := scanner.NewTarget(rawURL, scanner.Options{Timeout: 5 * time.Second, MaxPages: maxPages})
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func crawlSite() map[string]string {
	return map[string]string{
		"/": `<html><body><a href="/a">A</a> <a href="/b#top">B</a> <a href="/account/logout">Log out</a>
<a href="https://other.example.org/x">elsewhere</a> <a href="/files/brochure.pdf">PDF</a> <a href="mailto:x@example.com">mail</a></body></html>`,
		"/a":          `<html><body><a href="/c">C</a> <a href="/">home</a></body></html>`,
		"/b":          `<html><body><a href="/missing">gone</a></body></html>`,
		"/c":          `<html><body>deep</body></html>`,
		"/d":          `<html><body>only in sitemap</body></html>`,
		"/robots.txt": "User-agent: *\nDisallow:\nSitemap: /sitemap-index.xml\n",
		"/sitemap-index.xml": `<?xml version="1.0"?><sitemapindex><sitemap><loc>{{base}}/sitemap-pages.xml</loc></sitemap>` +
			`<sitemap><loc>https://cdn.example.org/sitemap.xml</loc></sitemap></sitemapindex>`,
		"/sitemap-pages.xml": `<?xml version="1.0"?><urlset><url><loc>{{base}}/d</loc></url><url><loc>{{base}}/gone</loc></url>` +
			`<url><loc>https://other.example.org/page</loc></url></urlset>`,
	}
}

func withBase(pages map[string]string, base string) map[string]string {
	out := make(map[string]string, len(pages))
	for k, v := range pages {
		out[k] = strings.ReplaceAll(v, "{{base}}", base)
	}
	return out
}

func TestCrawl(t *testing.T) {
	pages := crawlSite()
	srv := httptest.NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()
	srv.Config.Handler = siteHandler(t, withBase(pages, srv.URL), "/account/logout", "/files/brochure.pdf")

	target := newTarget(t, srv.URL, 10)
	s, err := siteCrawl(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, sp := range s.pages {
		paths = append(paths, shortURL(sp.resp.URL))
	}
	if strings.Join(paths, " ") != "/ /a /b /d /c" {
		t.Errorf("crawled %v; want start page, its links, the sitemap URL, then deeper links", paths)
	}
	if s.status[srv.URL+"/gone"] != 404 || s.status[srv.URL+"/missing"] != 404 {
		t.Errorf("statuses: %v", s.status)
	}
	if !s.sitemapFound || len(s.sitemap) != 2 {
		t.Errorf("sitemap: found=%v urls=%v (the index must be followed, other hosts ignored)", s.sitemapFound, s.sitemap)
	}
	if !slices.Contains(s.unvisited, srv.URL+"/files/brochure.pdf") {
		t.Errorf("linked files must be left for a status check, not crawled: %v", s.unvisited)
	}
	if got := target.Pages(); len(got) != 5 {
		t.Errorf("target pages = %v", got)
	}
	again, _ := siteCrawl(context.Background(), target)
	if again != s {
		t.Error("the crawl must run once per scan and be shared between checks")
	}

	small := newTarget(t, srv.URL, 2)
	s2, err := siteCrawl(context.Background(), small)
	if err != nil {
		t.Fatal(err)
	}
	if len(s2.pages) != 2 || !slices.Contains(s2.unvisited, srv.URL+"/b") {
		t.Errorf("--max-pages 2: pages=%d unvisited=%v", len(s2.pages), s2.unvisited)
	}
}

func TestSiteWideSEOAndLinks(t *testing.T) {
	head := func(title string) string {
		return `<html lang="en"><head><meta name="viewport" content="width=device-width"><title>` + title + `</title>` +
			`<link rel="canonical" href="https://staging.shop.example.com/"></head>`
	}
	pages := map[string]string{
		"/":            head("Shop") + `<body><h1>Shop</h1><a href="/about">About</a> <a href="/contact">Contact</a></body></html>`,
		"/about":       head("Shop") + `<body><a href="/old-offer">Offer</a></body></html>`,
		"/contact":     head("") + `<body><h1>Contact</h1><p>Lorem ipsum dolor</p></body></html>`,
		"/robots.txt":  "User-agent: *\nDisallow:\n",
		"/sitemap.xml": `<urlset><url><loc>{{base}}/</loc></url><url><loc>{{base}}/retired</loc></url></urlset>`,
	}
	srv := httptest.NewServer(nil)
	defer srv.Close()
	target := pinnedTarget(t, srv, "shop.example.com")
	srv.Config.Handler = siteHandler(t, withBase(pages, strings.TrimSuffix(target.URL.String(), "/")))

	rep := runChecks(t, target, SEO(), Quality())
	got := ruleIDs(rep)
	want := map[string]scanner.Severity{
		"seo.duplicate-title":      scanner.SeverityLow,
		"seo.title-missing":        scanner.SeverityMedium,
		"seo.description-missing":  scanner.SeverityLow,
		"seo.h1-missing":           scanner.SeverityInfo,
		"seo.canonical-mismatch":   scanner.SeverityHigh,
		"seo.sitemap-invalid-url":  scanner.SeverityLow,
		"quality.broken-link":      scanner.SeverityLow,
		"quality.placeholder-text": scanner.SeverityLow,
	}
	for id, sev := range want {
		if f, ok := got[id]; !ok || f.Severity != sev {
			t.Errorf("%s: got %v (present=%v), want %s", id, f.Severity, ok, sev)
		}
	}
	if f := got["seo.duplicate-title"]; !strings.Contains(f.Evidence, `"Shop" on /, /about`) {
		t.Errorf("duplicate-title evidence: %q", f.Evidence)
	}
	if f := got["seo.description-missing"]; !strings.Contains(f.Evidence, "3 of 3 pages") {
		t.Errorf("description evidence: %q", f.Evidence)
	}
	if f := got["quality.broken-link"]; !strings.Contains(f.Evidence, "/old-offer (404, linked from /about)") {
		t.Errorf("broken links must be found on inner pages too: %q", f.Evidence)
	}
	if f := got["seo.sitemap-invalid-url"]; !strings.Contains(f.Evidence, "/retired (404)") {
		t.Errorf("sitemap evidence: %q", f.Evidence)
	}
	if len(rep.Pages) != 3 {
		t.Errorf("report pages = %v", rep.Pages)
	}
	// Fingerprints of site-wide findings must not depend on which page is first.
	if f := got["seo.title-missing"]; f.Fingerprint != scanner.NewFinding(ruleTitleMissing, target.Resolve("/"), "", "").Fingerprint {
		t.Error("site-wide findings must be fingerprinted on the site root")
	}
}

func TestAccessibilityAudit(t *testing.T) {
	p := parsePage("https://example.com/", []byte(`<html><head>
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1"></head><body>
<img src="/hero.jpg"><img src="/deco.png" alt=""><img src="/x.png" role="presentation"><img src="/logo.svg" alt="Brand">
<label for="email">Email</label><input id="email" type="email">
<label>Name <input name="name"></label>
<input name="phone" type="tel">
<input type="search" aria-label="Search"><input type="text" placeholder="Coupon code">
<input type="hidden" name="csrf"><input type="submit" value="Send">
<select name="country"></select>
<button class="menu-toggle"><svg viewBox="0 0 10 10"><path d="M0"/></svg></button>
<button>Buy now</button><button aria-label="Close"><i class="icon-x"></i></button>
<a href="https://instagram.com/brand"><i class="fa fa-instagram"></i></a>
<a href="/cart"><span class="sr-only">Cart</span><i class="icon"></i></a>
<a href="/home"><img src="/home.svg" alt="Home"></a>
<a href="/hidden" aria-hidden="true"></a>
<iframe src="https://maps.example.com/embed"></iframe><iframe src="/v" title="Product video"></iframe>
<div tabindex="3">x</div><div tabindex="0">y</div><div tabindex="-1">z</div>
<script>document.write('<img src="/from-js.png">')</script>
</body></html>`))
	var img, label, button, link, zoom, iframe, tabindex a11yIssue
	auditPage(p, "https://example.com/", &img, &label, &button, &link, &zoom, &iframe, &tabindex)

	checks := []struct {
		name     string
		issue    a11yIssue
		count    int
		examples string
	}{
		{"img", img, 1, "/hero.jpg"},
		{"label", label, 2, `input "phone", select "country"`},
		{"button", button, 1, "button.menu-toggle"},
		{"link", link, 1, "https://instagram.com/brand"},
		{"zoom", zoom, 1, ""},
		{"iframe", iframe, 1, "/embed"},
		{"tabindex", tabindex, 1, ""},
	}
	for _, c := range checks {
		if c.issue.count != c.count {
			t.Errorf("%s: %d issue(s), want %d (examples %v)", c.name, c.issue.count, c.count, c.issue.examples)
		}
		if c.examples != "" && strings.Join(c.issue.examples, ", ") != c.examples {
			t.Errorf("%s examples = %q, want %q", c.name, strings.Join(c.issue.examples, ", "), c.examples)
		}
	}
	if blocksZoom("width=device-width, initial-scale=1") || !blocksZoom("width=device-width, user-scalable=no") || blocksZoom("maximum-scale=5") {
		t.Error("blocksZoom misclassifies viewport settings")
	}
}

func TestPrivacyFindings(t *testing.T) {
	gaSnippet := `<script async src="https://www.googletagmanager.com/gtag/js?id=G-ABC123"></script>` +
		`<script>gtag('config', 'G-ABC123');</script><script src="https://connect.facebook.net/en_US/fbevents.js"></script>`
	cases := []struct {
		name  string
		pages map[string]string
		host  string
		want  map[string]scanner.Severity
		not   []string
	}{
		{
			name: "trackers without consent, login over http, no policy",
			host: "shop.example.com",
			pages: map[string]string{"/": `<html><head>` + gaSnippet +
				`<link href="https://fonts.googleapis.com/css2?family=Inter" rel="stylesheet"></head><body>
<form action="/login" method="post"><input type="email" name="email"><input type="password" name="pw"></form></body></html>`},
			want: map[string]scanner.Severity{
				"privacy.trackers": scanner.SeverityInfo, "privacy.consent-missing": scanner.SeverityMedium,
				"privacy.insecure-form": scanner.SeverityHigh, "privacy.policy-missing": scanner.SeverityMedium,
				"privacy.google-fonts": scanner.SeverityLow, "privacy.tracking-cookie": scanner.SeverityMedium,
			},
		},
		{
			name: "consent platform and a Turkish KVKK link",
			host: "shop.example.com",
			pages: map[string]string{"/": `<html><head>` + gaSnippet +
				`<script src="https://consent.cookiebot.com/uc.js" data-cbid="x"></script></head><body>
<footer><a href="/kvkk-aydinlatma-metni">KVKK Aydınlatma Metni</a></footer></body></html>`},
			want: map[string]scanner.Severity{"privacy.trackers": scanner.SeverityInfo, "privacy.tracking-cookie": scanner.SeverityMedium},
			not:  []string{"privacy.consent-missing", "privacy.policy-missing", "privacy.insecure-form"},
		},
		{
			name: "only a tag manager is visible",
			host: "shop.example.com",
			pages: map[string]string{"/": `<html><head><script>(function(w,d,s,l,i){})(window,document,'script','dataLayer','GTM-AB12CD');</script></head>` +
				`<body><a href="/privacy">Privacy</a></body></html>`},
			want: map[string]scanner.Severity{"privacy.trackers": scanner.SeverityInfo, "privacy.consent-missing": scanner.SeverityLow},
		},
		{
			name:  "static brochure site",
			host:  "127.0.0.1",
			pages: map[string]string{"/": `<html><body><h1>Hello</h1></body></html>`},
			want:  map[string]scanner.Severity{"privacy.policy-missing": scanner.SeverityInfo},
			not:   []string{"privacy.trackers", "privacy.consent-missing", "privacy.insecure-form"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			handler := siteHandler(t, c.pages)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" && c.host != "127.0.0.1" {
					http.SetCookie(w, &http.Cookie{Name: "_ga", Value: "GA1.1.1", Path: "/"})
				}
				handler.ServeHTTP(w, r)
			}))
			defer srv.Close()
			got := ruleIDs(runChecks(t, pinnedTarget(t, srv, c.host), Privacy()))
			for id, sev := range c.want {
				if f, ok := got[id]; !ok || f.Severity != sev {
					t.Errorf("%s: got %v (present=%v), want %s", id, f.Severity, ok, sev)
				}
			}
			for _, id := range c.not {
				if f, ok := got[id]; ok {
					t.Errorf("unexpected %s: %s", id, f.Evidence)
				}
			}
		})
	}
}
