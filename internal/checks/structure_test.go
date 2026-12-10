package checks

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Errtu0/vulngo/internal/scanner"
)

// findingsByRule groups a report's findings by rule ID (several findings can
// share a rule, e.g. wcag.violation).
func severities(rep *scanner.Report) map[string]scanner.Finding {
	return ruleIDs(rep)
}

func TestIndexingChecks(t *testing.T) {
	oldResolver := resolver
	defer func() { resolver = oldResolver }()
	resolver = fakeResolver{} // no Search Console TXT record

	pages := map[string]string{
		"/": `<html lang="en"><head><title>Shop home page with a good title</title><script src="/assets/app.js"></script></head><body>
<a href="/about">About</a> <a href="/old-pricing">Pricing</a> <a href="/Blog_Post">Blog</a></body></html>`,
		"/about":       `<html lang="en"><head><title>About the shop and its team</title></head><body>About</body></html>`,
		"/pricing":     `<html lang="en"><head><title>Pricing of the shop products</title></head><body>Pricing</body></html>`,
		"/Blog_Post":   `<html lang="en"><head><title>A blog post about the shop</title><link rel="canonical" href="/gone"></head><body>Blog</body></html>`,
		"/hidden-page": `<html lang="en"><head><title>A forgotten page nobody links to</title></head><body>Hidden</body></html>`,
	}
	srv := httptest.NewServer(nil)
	defer srv.Close()
	target := pinnedTarget(t, srv, "shop.example.com")
	base := strings.TrimSuffix(target.URL.String(), "/")
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/old-pricing":
			http.Redirect(w, r, "/pricing", http.StatusMovedPermanently)
			return
		case "/robots.txt":
			fmt.Fprint(w, "User-agent: *\nDisallow: /assets/\n")
			return
		case "/sitemap.xml":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprintf(w, `<urlset><url><loc>%[1]s/</loc></url><url><loc>%[1]s/about</loc></url><url><loc>%[1]s/hidden-page</loc></url></urlset>`, base)
			return
		case "/assets/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, "console.log(1)")
			return
		}
		path := strings.TrimSuffix(r.URL.Path, "/") // "/about/" answers like "/about"
		if r.URL.Path == "/index.html" || path == "" {
			path = "/"
		}
		body, ok := pages[path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, body)
	})

	got := severities(runChecks(t, target, Indexing()))
	want := map[string]struct {
		sev  scanner.Severity
		text string
	}{
		"indexing.canonical-broken":     {scanner.SeverityMedium, "/Blog_Post → /gone (404)"},
		"indexing.orphan-pages":         {scanner.SeverityLow, "/hidden-page"},
		"indexing.robots-blocks-assets": {scanner.SeverityMedium, "/assets/app.js"},
		"indexing.internal-redirects":   {scanner.SeverityLow, "/old-pricing → /pricing (linked from /)"},
		"indexing.duplicate-variants":   {scanner.SeverityMedium, "/index.html"},
		"indexing.url-structure":        {scanner.SeverityInfo, "/Blog_Post (upper case, underscores)"},
		"indexing.llms-txt":             {scanner.SeverityInfo, "llms.txt"},
		"indexing.search-console":       {scanner.SeverityInfo, "example.com"},
		"indexing.analytics-missing":    {scanner.SeverityInfo, "no analytics"},
	}
	for id, w := range want {
		f, ok := got[id]
		if !ok || f.Severity != w.sev || !strings.Contains(f.Evidence, w.text) {
			t.Errorf("%s: present=%v %s %q, want %s with %q", id, ok, f.Severity, f.Evidence, w.sev, w.text)
		}
	}
	if f := got["indexing.duplicate-variants"]; !strings.Contains(f.Evidence, "/about/ (trailing slash") || strings.Contains(f.Evidence, "/ABOUT") {
		t.Errorf("variants: %q", f.Evidence)
	}
}

func TestRobotsMatching(t *testing.T) {
	rules := robotsGroup("User-agent: *\nDisallow: /\n\nUser-agent: Googlebot\nDisallow: /private/\nAllow: /private/public$\nDisallow: /*.php$\n", "googlebot")
	cases := map[string]bool{"/": true, "/private/x": false, "/private/public": true, "/private/public/more": false, "/index.php": false, "/index.php?x=1": true}
	for path, want := range cases {
		if got := robotsAllowed(rules, path); got != want {
			t.Errorf("%s: allowed=%v, want %v", path, got, want)
		}
	}
	if star := robotsGroup("User-agent: *\nDisallow: /assets/\n", "googlebot"); robotsAllowed(star, "/assets/a.js") {
		t.Error("the * group applies when Googlebot has none")
	}
}

func TestMarkupChecks(t *testing.T) {
	head := func(title, extra string) string {
		return `<html lang="en"><head><title>` + title + `</title>` + extra + `</head>`
	}
	pages := map[string]string{
		"/": head("A home page title that is much too long for the search results page",
			`<meta property="og:title" content="Shop"><meta property="og:image" content="{{base}}/og-missing.png">`+
				`<link rel="manifest" href="/manifest.json">`+
				`<link rel="alternate" hreflang="en-UK" href="/"><link rel="alternate" hreflang="de" href="/de/">`+
				`<script type="application/ld+json">{"@context":"https://schema.org","@type":"Product","name":"Mug"}</script>`) +
			`<body><h1>Shop</h1><h1>Also shop</h1><a href="/de/">Deutsch</a></body></html>`,
		"/de/": head("Startseite des Ladens mit Produkten", `<link rel="alternate" hreflang="de" href="/de/">`+
			`<script type="application/ld+json">{"@type": "Organization", "name": "Shop",}</script>`) + `<body><h1>Laden</h1></body></html>`,
	}
	srv := httptest.NewServer(nil)
	defer srv.Close()
	target := pinnedTarget(t, srv, "shop.example.com")
	base := strings.TrimSuffix(target.URL.String(), "/")
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/manifest.json" {
			w.Header().Set("Content-Type", "application/manifest+json")
			fmt.Fprint(w, `{"short_name":"React App","name":"Create React App Sample","icons":[{"src":"favicon.ico","sizes":"64x64"}]}`)
			return
		}
		body, ok := pages[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, strings.ReplaceAll(body, "{{base}}", base))
	})

	got := severities(runChecks(t, target, Markup()))
	want := map[string]struct {
		sev  scanner.Severity
		text string
	}{
		"markup.jsonld-invalid":       {scanner.SeverityMedium, "/de/"},
		"markup.jsonld-incomplete":    {scanner.SeverityLow, "Product on / lacks offers or review or aggregateRating"},
		"markup.hreflang-invalid":     {scanner.SeverityMedium, `"en-UK"`},
		"markup.hreflang-incomplete":  {scanner.SeverityMedium, "/de/ (de) has no link back"},
		"markup.multiple-h1":          {scanner.SeverityInfo, "/ (2)"},
		"markup.title-length":         {scanner.SeverityLow, "over 60 characters"},
		"markup.twitter-card-missing": {scanner.SeverityInfo, "twitter:card"},
		"markup.og-image-broken":      {scanner.SeverityMedium, "answers 404"},
		"markup.app-icons":            {scanner.SeverityInfo, "apple-touch-icon"},
		"markup.manifest-invalid":     {scanner.SeverityLow, "starter template default"},
	}
	for id, w := range want {
		f, ok := got[id]
		if !ok || f.Severity != w.sev || !strings.Contains(f.Evidence, w.text) {
			t.Errorf("%s: present=%v %s %q, want %s with %q", id, ok, f.Severity, f.Evidence, w.sev, w.text)
		}
	}

	// A shop without Product data, in two languages without hreflang.
	shop := map[string]string{
		"/":    `<html lang="en"><head><title>Handmade mugs online shop</title></head><body><a href="/tr/">Türkçe</a><p>Blue mug $24.90</p><button>Add to cart</button></body></html>`,
		"/tr/": `<html lang="tr"><head><title>El yapımı kupa mağazası</title></head><body><p>Mavi kupa 249,90 TL</p><button>Sepete ekle</button></body></html>`,
	}
	srv2 := httptest.NewServer(siteHandler(t, shop))
	defer srv2.Close()
	got = severities(runChecks(t, pinnedTarget(t, srv2, "shop.example.com"), Markup()))
	if f, ok := got["markup.product-schema-missing"]; !ok || f.Severity != scanner.SeverityLow {
		t.Errorf("product-schema-missing: %+v", f)
	}
	if f, ok := got["markup.hreflang-missing"]; !ok || !strings.Contains(f.Evidence, "en, tr") {
		t.Errorf("hreflang-missing: %+v", f)
	}
}

func TestHreflangCodes(t *testing.T) {
	for code, want := range map[string]bool{"en": true, "en-GB": true, "tr-TR": true, "es-419": true, "zh-Hant-TW": true, "x-default": true,
		"en-UK": false, "jp": false, "turkish": false, "en_GB": false} {
		if got := validHreflang(code); got != want {
			t.Errorf("%s: %v, want %v", code, got, want)
		}
	}
}

func TestContentChecks(t *testing.T) {
	gone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			fmt.Fprint(w, "fine")
		case "/blocked":
			w.WriteHeader(http.StatusForbidden) // bot protection: unknown, not broken
		default:
			http.NotFound(w, r)
		}
	}))
	defer gone.Close()
	pages := map[string]string{
		"/": `<html><head><title>Create Next App</title><meta name="description" content="Generated by create next app"><link rel="icon" href="/vite.svg"></head><body>
<p>Our first test ürünü is here.</p><a href="` + gone.URL + `/dead">Partner</a> <a href="` + gone.URL + `/ok">Docs</a> <a href="` + gone.URL + `/blocked">Social</a>
<footer>© 2019-2021 Shop</footer></body></html>`,
	}
	srv := httptest.NewServer(siteHandler(t, pages))
	defer srv.Close()
	got := severities(runChecks(t, pinnedTarget(t, srv, "shop.example.com"), Content()))
	want := map[string]struct {
		sev  scanner.Severity
		text string
	}{
		"content.default-title":         {scanner.SeverityMedium, `title "Create Next App"`},
		"content.test-content":          {scanner.SeverityLow, `"test ürünü"`},
		"content.copyright-year":        {scanner.SeverityInfo, "2021"},
		"content.contact-missing":       {scanner.SeverityInfo, "no email address"},
		"content.external-broken-links": {scanner.SeverityLow, "/dead (404"},
	}
	for id, w := range want {
		f, ok := got[id]
		if !ok || f.Severity != w.sev || !strings.Contains(f.Evidence, w.text) {
			t.Errorf("%s: present=%v %s %q, want %s with %q", id, ok, f.Severity, f.Evidence, w.sev, w.text)
		}
	}
	if f := got["content.default-title"]; !strings.Contains(f.Evidence, "vite.svg") || !strings.Contains(f.Evidence, "Generated by create next app") {
		t.Errorf("default-title evidence: %q", f.Evidence)
	}
	if f := got["content.external-broken-links"]; strings.Contains(f.Evidence, "/blocked") || strings.Contains(f.Evidence, "/ok") || !strings.HasPrefix(f.Evidence, "1 of 3") {
		t.Errorf("only the 404 link is broken: %q", f.Evidence)
	}
}
