package checks

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/png"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Errtu0/vulngo/internal/browser"
	"github.com/Errtu0/vulngo/internal/scanner"
)

// spaShell is a client-rendered page: the HTML is empty, JavaScript builds
// the content, sets an analytics cookie, calls a missing API and crashes.
const spaShell = `<!doctype html><html lang="en"><head><title>Shop</title><meta name="viewport" content="width=device-width"></head>
<body><div id="root"></div><script>
document.cookie = "_ga=GA1.1.42; path=/";
const words = "Our handmade ceramic mugs are fired twice, glazed by hand and shipped in recycled packaging from our studio. ".repeat(8);
document.getElementById("root").innerHTML = '<h1>Handmade mugs</h1><p>' + words + '</p>' +
  '<p style="color:#c0c0c0">Prices include VAT</p><a href="/pricing">Pricing</a><ul><div>Not a list item</div></ul>';
fetch("/api/stock");
setTimeout(() => { null.price; }, 5);
</script></body></html>`

func TestBrowserChecks(t *testing.T) {
	if testing.Short() {
		t.Skip("browser tests are skipped with -short")
	}
	if _, err := browser.Find(""); err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/pricing":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, spaShell)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 10 * time.Second, MaxPages: 5, Browser: "on"})
	if err != nil {
		t.Fatal(err)
	}
	rep := runChecks(t, target, SEO(), Contrast(), Runtime(), Privacy(), Vitals(), WCAG())
	got := ruleIDs(rep)
	want := map[string]scanner.Severity{
		"seo.client-rendered":     scanner.SeverityMedium,
		"contrast.text":           scanner.SeverityMedium,
		"runtime.js-errors":       scanner.SeverityMedium,
		"runtime.failed-requests": scanner.SeverityMedium,
		"privacy.tracking-cookie": scanner.SeverityMedium,
		"vitals.summary":          scanner.SeverityInfo,
	}
	for id, sev := range want {
		if f, ok := got[id]; !ok || f.Severity != sev {
			t.Errorf("%s: got %v (present=%v) %q, want %s", id, f.Severity, ok, f.Evidence, sev)
		}
	}
	checks := map[string]string{
		"seo.client-rendered":     "after JavaScript runs",
		"contrast.text":           `"Prices include VAT"`,
		"runtime.failed-requests": "/api/stock (404)",
		"privacy.tracking-cookie": "_ga",
	}
	for id, text := range checks {
		if f := got[id]; !strings.Contains(f.Evidence, text) {
			t.Errorf("%s evidence %q lacks %q", id, f.Evidence, text)
		}
	}
	if len(rep.Pages) != 2 {
		t.Errorf("links built by JavaScript must be crawled: pages %v", rep.Pages)
	}
}

func TestBrowserUnavailable(t *testing.T) {
	cases := []struct {
		mode, path string
		skipped    bool
	}{
		{"off", "", true},
		{"auto", `Z:\no\such\browser.exe`, true},
		{"on", `Z:\no\such\browser.exe`, false},
	}
	for _, c := range cases {
		target, _ := scanner.NewTarget("https://example.com/", scanner.Options{Browser: c.mode, BrowserPath: c.path})
		err := browserFor(target).unavailable()
		// Without a browser the checks could not run (they do apply), and
		// the reason says how to fix it.
		if errors.Is(err, scanner.ErrUnavailable) != c.skipped || errors.Is(err, scanner.ErrNotApplicable) {
			t.Errorf("mode %s: %v (want skipped=%v)", c.mode, err, c.skipped)
		}
		if c.mode == "auto" && !strings.Contains(err.Error(), "vulngo install-browser") {
			t.Errorf("the reason must say how to get a browser: %v", err)
		}
	}
}

func TestVitalsThresholds(t *testing.T) {
	target, _ := scanner.NewTarget("https://shop.example.com/", scanner.Options{})
	slow := &browser.Page{
		Vitals:        browser.Vitals{LCP: 4500 * time.Millisecond, FCP: 2 * time.Second, CLS: 0.15, TBT: 250 * time.Millisecond},
		TransferBytes: 7 << 20,
		Requests:      []browser.Request{{SameSite: true}, {SameSite: false}},
	}
	fast := &browser.Page{Vitals: browser.Vitals{LCP: time.Second, CLS: 0.01, TBT: 50 * time.Millisecond}, TransferBytes: 900 << 10}
	runs := []vitalsRun{
		{url: "https://shop.example.com/", page: fast},
		{url: "https://shop.example.com/", desktop: true, page: fast},
		{url: "https://shop.example.com/urun/kupa", page: slow},
	}
	got := map[string]scanner.Finding{}
	for _, f := range vitalsFindings(target, runs) {
		got[f.RuleID] = f
	}
	want := map[string]scanner.Severity{
		"vitals.summary": scanner.SeverityInfo, "vitals.lcp-slow": scanner.SeverityMedium, "vitals.layout-shift": scanner.SeverityLow,
		"vitals.main-thread-blocked": scanner.SeverityLow, "vitals.transfer-size": scanner.SeverityMedium,
	}
	if len(got) != len(want) {
		t.Errorf("findings: %v", got)
	}
	for id, sev := range want {
		if f, ok := got[id]; !ok || f.Severity != sev {
			t.Errorf("%s: %v (present=%v)", id, f.Severity, ok)
		}
	}
	if f := got["vitals.lcp-slow"]; f.Evidence != "LCP 4.5 s on /urun/kupa (good: under 2.5 s, poor: over 4 s)" {
		t.Errorf("LCP evidence names the slow template: %q", f.Evidence)
	}
	if s := got["vitals.summary"].Evidence; !strings.Contains(s, "/ (desktop): LCP 1.0 s") || !strings.Contains(s, "/urun/kupa: LCP 4.5 s") {
		t.Errorf("summary: %q", s)
	}
}

func TestTemplatePages(t *testing.T) {
	var pages []sitePage
	for _, p := range []string{"/", "/about", "/urun/kupa", "/urun/tabak", "/blog/ilk-yazi", "/urun/bardak", "/blog/ikinci", "/iletisim"} {
		u := "https://shop.example.com" + p
		pages = append(pages, sitePage{url: u, resp: &scanner.Response{URL: u}})
	}
	got := templatePages(&site{pages: pages}, 2)
	if strings.Join(got, " ") != "https://shop.example.com/urun/kupa https://shop.example.com/blog/ilk-yazi" {
		t.Errorf("the most common templates come first: %v", got)
	}
	if got := templatePages(&site{pages: pages[:2]}, 2); len(got) != 1 || !strings.HasSuffix(got[0], "/about") {
		t.Errorf("single pages fill in when there are no repeated templates: %v", got)
	}
}

const layoutPage = `<!doctype html><html lang="en"><head><title>Layout</title><meta name="viewport" content="width=device-width, initial-scale=1">
<style>@font-face { font-family: Brand; src: url(/brand.woff2); } body { font-family: Brand, sans-serif; margin: 0 }</style></head><body>
<h1>Shop</h1>
<div style="width:900px;background:#eee">A table that is too wide for phones</div>
<nav><a href="/a" style="display:inline-block;width:16px;height:16px">a</a><a href="/b" style="display:inline-block;width:16px;height:16px">b</a></nav>
<p style="font-size:10px">` + "Tiny print that nobody can read on a phone without zooming in. " + `` + "Tiny print again for the ratio. Tiny print again for the ratio. Tiny print again for the ratio." + `</p>
<img src="/photo.png" width="100" height="100" alt="Photo">
<div style="position:fixed;top:0;left:0;right:0;bottom:0;background:#fff">Get 10% off! Subscribe to our newsletter</div>
<script>document.cookie = "session_token=abc123; path=/";</script>
<script src="/bundle.js"></script><link rel="stylesheet" href="/styles.css">
</body></html>`

func noisePNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range img.Pix {
		img.Pix[i] = byte(rng.IntN(256))
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestMobileAndAssets(t *testing.T) {
	if testing.Short() {
		t.Skip("browser tests are skipped with -short")
	}
	if _, err := browser.Find(""); err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	photo := noisePNG(t, 600, 600)
	var bundle, styles strings.Builder
	for i := range 1200 {
		fmt.Fprintf(&bundle, "function unused%d(a){ return a * %d + Math.sqrt(a + %d); }\n", i, i, i)
		fmt.Fprintf(&styles, ".never-used-%d { color: #%03x; margin: %dpx; }\n", i, i%4096, i%9)
	}
	bundle.WriteString("document.body.dataset.ready = 'yes';\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, layoutPage)
		case "/bundle.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, bundle.String())
		case "/styles.css":
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprint(w, styles.String())
		case "/photo.png":
			w.Header().Set("Content-Type", "image/png")
			w.Write(photo)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 10 * time.Second, MaxPages: 3, Browser: "on"})
	if err != nil {
		t.Fatal(err)
	}
	rep := runChecks(t, target, Mobile(), Assets(), Cookies(), Vitals())
	got := ruleIDs(rep)
	want := map[string]string{
		"mobile.horizontal-scroll":        "900",
		"mobile.tap-targets":              "16x16",
		"mobile.small-text":               "under 12 px",
		"mobile.intrusive-popup":          "covers",
		"assets.oversized-images":         "/photo.png 600x600 shown at 100x100",
		"assets.legacy-image-format":      "/photo.png",
		"assets.font-display":             "Brand",
		"cookies.script-readable-session": "session_token",
		"assets.unused-code":              "/bundle.js",
	}
	for id, text := range want {
		if f, ok := got[id]; !ok || !strings.Contains(f.Evidence, text) {
			t.Errorf("%s: present=%v evidence %q, want it to contain %q", id, ok, f.Evidence, text)
		}
	}
	if len(rep.Screenshots) != 2 || len(rep.Screenshots[0].JPEG) < 1000 || !bytes.HasPrefix(rep.Screenshots[0].JPEG, []byte{0xFF, 0xD8}) {
		t.Errorf("want phone and desktop JPEG screenshots, got %d", len(rep.Screenshots))
	}
}

func TestWCAGFindings(t *testing.T) {
	if testing.Short() {
		t.Skip("browser tests are skipped with -short")
	}
	if _, err := browser.Find(""); err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html lang="en"><head><title>WCAG</title><meta name="viewport" content="width=device-width"></head><body>
<main><h1>Shop</h1><p style="color:#bbb">Faint text</p><ul><div>Not a list item</div></ul>
<div role="button"></div></main></body></html>`)
	}))
	defer srv.Close()
	target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 10 * time.Second, MaxPages: 1, Browser: "on"})
	if err != nil {
		t.Fatal(err)
	}
	rep := runChecks(t, target, WCAG(), Contrast())
	byTitle := map[string]scanner.Finding{}
	for _, f := range rep.Findings {
		if f.RuleID == "wcag.violation" {
			byTitle[f.Title[strings.LastIndex(f.Title, "[")+1:len(f.Title)-1]] = f
		}
	}
	if f, ok := byTitle["list"]; !ok || f.Severity != scanner.SeverityMedium || !strings.Contains(f.Evidence, "WCAG 1.3.1") || len(f.References) != 1 {
		t.Errorf("list violation: %+v (all: %v)", f, keys(byTitle))
	}
	if _, ok := byTitle["aria-command-name"]; !ok {
		t.Errorf("a role=button without a name must be reported: %v", keys(byTitle))
	}
	if _, dup := byTitle["color-contrast"]; dup {
		t.Error("color-contrast is reported by the contrast check and must not be duplicated")
	}
	if ruleIDs(rep)["contrast.text"].RuleID == "" {
		t.Error("the contrast check must still report the faint text")
	}
}

func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestWCAGHelpers(t *testing.T) {
	if got := wcagCriteria([]string{"wcag2411", "wcag143"}); got != "1.4.3, 2.4.11" {
		t.Errorf("wcagCriteria = %q", got)
	}
	cases := []struct {
		impact string
		wcag   bool
		want   scanner.Severity
	}{
		{"critical", true, scanner.SeverityMedium}, {"moderate", true, scanner.SeverityLow}, {"minor", true, scanner.SeverityInfo},
		{"serious", false, scanner.SeverityLow}, {"moderate", false, scanner.SeverityInfo},
	}
	for _, c := range cases {
		if got := axeSeverity(c.impact, c.wcag); got != c.want {
			t.Errorf("axeSeverity(%s, %v) = %s, want %s", c.impact, c.wcag, got, c.want)
		}
	}
}

func TestUnusedCodeEvidence(t *testing.T) {
	target, _ := scanner.NewTarget("https://shop.example.com/", scanner.Options{})
	page := &browser.Page{
		Requests: []browser.Request{{URL: "https://shop.example.com/app.js", Bytes: 300 << 10}, {URL: "https://shop.example.com/site.css", Bytes: 80 << 10}, {URL: "https://shop.example.com/tiny.js", Bytes: 10 << 10}},
		Coverage: []browser.FileCoverage{
			{URL: "https://shop.example.com/app.js", Type: "js", Total: 1000, Unused: 700},
			{URL: "https://shop.example.com/site.css", Type: "css", Total: 1000, Unused: 900},
			{URL: "https://shop.example.com/tiny.js", Type: "js", Total: 1000, Unused: 990},
		},
	}
	second := &browser.Page{
		Requests: []browser.Request{{URL: "https://shop.example.com/app.js", Bytes: 300 << 10}},
		Coverage: []browser.FileCoverage{{URL: "https://shop.example.com/app.js", Type: "js", Total: 1000, Unused: 400}},
	}
	rendered := []sitePage{
		{resp: &scanner.Response{URL: "https://shop.example.com/"}, rendered: page},
		{resp: &scanner.Response{URL: "https://shop.example.com/b"}, rendered: second},
	}
	f, ok := unusedCode(target, rendered, 2)
	if !ok {
		t.Fatal("no finding")
	}
	// app.js counts with its best page (40% unused = 120 KB); tiny.js wastes under 20 KB.
	if !strings.Contains(f.Evidence, "/app.js 40% unused (120 KB)") || !strings.Contains(f.Evidence, "/site.css 90% unused (72 KB)") || strings.Contains(f.Evidence, "tiny.js") {
		t.Errorf("evidence: %q", f.Evidence)
	}
}

func TestThirdPartyCPU(t *testing.T) {
	target, _ := scanner.NewTarget("https://www.shop-example.com/", scanner.Options{})
	page := &browser.Page{ScriptCPU: map[string]float64{
		"www.googletagmanager.com": 820, "connect.facebook.net": 410, "cdn.shop-example.com": 2000, "widget.tiny.com": 40,
	}}
	f, ok := thirdPartyCPU(target, "https://www.shop-example.com/", page)
	if !ok || f.Severity != scanner.SeverityMedium || !strings.Contains(f.Evidence, "1270 ms") || !strings.Contains(f.Evidence, "www.googletagmanager.com 820 ms") ||
		strings.Contains(f.Evidence, "shop-example.com 2000") || strings.Contains(f.Evidence, "widget.tiny.com") {
		t.Errorf("third-party CPU: %v %s %q", ok, f.Severity, f.Evidence)
	}
	if _, ok := thirdPartyCPU(target, "x", &browser.Page{ScriptCPU: map[string]float64{"cdn.shop-example.com": 5000, "a.com": 100}}); ok {
		t.Error("the site's own scripts and small third parties are not reported")
	}
}
