package checks

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Errtu0/vulngo/internal/browser"
	"github.com/Errtu0/vulngo/internal/scanner"
)

// Checks that need a real browser render. Without Chrome, Edge or Chromium
// (or with --browser off) they are skipped, with the reason in the report.

var (
	ruleWebVitals = scanner.Rule{
		ID: "vitals.summary", Title: "Core Web Vitals (lab measurement)", Severity: scanner.SeverityInfo,
		Description: "Core Web Vitals measured in a real browser on an emulated mid-range phone (4x slower CPU, slow 4G), like Lighthouse's mobile profile. Google uses these metrics for ranking; real-user values can differ.",
		Remediation: "Keep LCP under 2.5 s, CLS under 0.1 and Total Blocking Time under 200 ms. Check real-user data in Google Search Console or PageSpeed Insights after launch.",
		References:  []string{"https://web.dev/articles/vitals"},
	}
	ruleLCP = scanner.Rule{
		ID: "vitals.lcp-slow", Title: "Main content appears slowly (LCP)", Severity: scanner.SeverityLow,
		Description: "Largest Contentful Paint (the moment the main image or text block appears) is over 2.5 seconds on a mid-range phone. Visitors leave and Google ranks slow pages lower.",
		Remediation: "Optimise the hero image (size, WebP/AVIF, `fetchpriority=\"high\"`, no lazy-loading above the fold), server-render the main content, cut render-blocking scripts and CSS, and use a CDN.",
		References:  []string{"https://web.dev/articles/optimize-lcp"},
	}
	ruleCLS = scanner.Rule{
		ID: "vitals.layout-shift", Title: "Page content jumps while loading (CLS)", Severity: scanner.SeverityLow,
		Description: "Cumulative Layout Shift is over 0.1: text and buttons move while the page loads (late images, ads, banners, web fonts), so visitors misclick and lose their place.",
		Remediation: "Give images, videos, ads and embeds a fixed size (width/height or aspect-ratio), reserve space for banners, and use `font-display: optional` or size-adjusted fallback fonts.",
		References:  []string{"https://web.dev/articles/optimize-cls"},
	}
	ruleTBT = scanner.Rule{
		ID: "vitals.main-thread-blocked", Title: "JavaScript blocks the page (Total Blocking Time)", Severity: scanner.SeverityLow,
		Description: "Long JavaScript tasks block the main thread for over 200 ms while the page loads, so taps and clicks respond late. Total Blocking Time is the lab stand-in for Interaction to Next Paint (INP).",
		Remediation: "Ship less JavaScript (code splitting, removing unused libraries and third-party tags), defer non-critical scripts, and break long tasks up.",
		References:  []string{"https://web.dev/articles/tbt"},
	}
	ruleTransfer = scanner.Rule{
		ID: "vitals.transfer-size", Title: "First visit downloads a lot of data", Severity: scanner.SeverityLow,
		Description: "Everything the page downloaded on the first visit (HTML, scripts, styles, images, fonts and third-party tags) adds up to several megabytes, which is slow and costly on mobile data.",
		Remediation: "Compress and resize images, split JavaScript bundles, lazy-load below-the-fold media, and remove third-party tags you don't need.",
	}
	ruleContrast = scanner.Rule{
		ID: "contrast.text", Title: "Text with too little contrast", Severity: scanner.SeverityMedium,
		Description: "Text is too light (or too dark) against its background to be read comfortably by people with low vision, older visitors, or anyone on a phone in sunlight. WCAG 2.2 criterion 1.4.3 asks for 4.5:1 (3:1 for large text).",
		Remediation: "Darken the text or lighten the background until the ratio meets 4.5:1. Light grey on white is the usual culprit: #767676 is the lightest grey that passes on white.",
		References:  []string{"https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html"},
	}
	ruleJSErrors = scanner.Rule{
		ID: "runtime.js-errors", Title: "JavaScript errors while the page loads", Severity: scanner.SeverityMedium,
		Description: "Scripts throw errors while the page loads in a real browser. Uncaught errors often mean a broken menu, form, checkout or tracking setup that nobody notices until visitors complain.",
		Remediation: "Open the page with the browser's developer tools (Console tab), fix the errors listed, and add error monitoring (Sentry, Bugsnag, your hosting provider's logs) before launch.",
	}
	ruleFailedRequests = scanner.Rule{
		ID: "runtime.failed-requests", Title: "Requests made by the page fail", Severity: scanner.SeverityMedium,
		Description: "API calls, scripts or fonts that the page loads while running in the browser fail (error status, CORS or network errors). Parts of the page that depend on them stay empty or broken.",
		Remediation: "Check the failing URLs: wrong API base URL in production, missing CORS headers, deleted chunks after a deploy (serve old chunks for a while), or a third-party service you no longer use.",
	}
)

// --- Core Web Vitals -------------------------------------------------------

type vitalsCheck struct{}

// Vitals measures Core Web Vitals in a headless browser: the start page and up
// to two other page templates on a phone profile, and the start page on a
// desktop profile.
func Vitals() scanner.Check { return vitalsCheck{} }

func (vitalsCheck) ID() string                 { return "vitals" }
func (vitalsCheck) Name() string               { return "Core Web Vitals" }
func (vitalsCheck) Category() scanner.Category { return scanner.CategoryPerformance }
func (vitalsCheck) Description() string {
	return "LCP, CLS, Total Blocking Time and transfer size in a real browser: start page and two more page templates on a phone (slow 4G), start page on desktop"
}
func (vitalsCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleWebVitals, ruleLCP, ruleCLS, ruleTBT, ruleTransfer, ruleThirdPartyCPU}
}

// vitalsRun is one measured page load.
type vitalsRun struct {
	url     string
	desktop bool
	page    *browser.Page
}

func (r vitalsRun) label() string {
	if r.desktop {
		return shortURL(r.url) + " (desktop)"
	}
	return shortURL(r.url)
}

// measureConcurrency keeps measured loads from competing for the CPU, which
// would distort Total Blocking Time.
const measureConcurrency = 2

func (vitalsCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	main, p, err := mainPage(ctx, t)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errNotHTML
	}
	if st := browserFor(t); st.b == nil {
		return nil, st.unavailable()
	}
	// Measure after the crawl, so the measured loads don't share the CPU
	// with crawl renders.
	s, err := siteCrawl(ctx, t)
	if err != nil {
		return nil, err
	}
	runs := []vitalsRun{{url: main.URL}, {url: main.URL, desktop: true}}
	for _, u := range templatePages(s, 2) {
		runs = append(runs, vitalsRun{url: u})
	}
	sem := make(chan struct{}, measureConcurrency)
	errs := make([]error, len(runs))
	var wg sync.WaitGroup
	for i := range runs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			runs[i].page, errs[i] = renderWith(ctx, t, runs[i].url, browser.RenderOptions{Measure: true, Desktop: runs[i].desktop, Screenshot: i < 2, CPUProfile: i == 0})
		}()
	}
	wg.Wait()
	if errs[0] != nil {
		return nil, errs[0] // the start page must be measurable
	}
	for i, label := range []string{"Phone (412 px, emulated)", "Desktop (1350 px)"} {
		if errs[i] == nil && len(runs[i].page.Screenshot) > 0 {
			t.AddScreenshot(scanner.Screenshot{Label: label, URL: runs[i].url, JPEG: runs[i].page.Screenshot})
		}
	}
	var ok []vitalsRun
	for i, r := range runs {
		if errs[i] == nil {
			ok = append(ok, r)
		}
	}
	findings := vitalsFindings(t, ok)
	if f, ok := thirdPartyCPU(t, runs[0].url, runs[0].page); ok {
		findings = append(findings, f)
	}
	return findings, ctx.Err()
}

var ruleThirdPartyCPU = scanner.Rule{
	ID: "vitals.third-party-cpu", Title: "Third-party scripts keep the main thread busy", Severity: scanner.SeverityLow,
	Description: "During the measured page load on an emulated mid-range phone, scripts from other domains (tag managers, analytics, chat, ads, A/B testing) ran for a long time on the main thread. While they run, the page can't respond to taps, which hurts Interaction to Next Paint and conversions.",
	Remediation: "Remove tags you don't use, load the rest after the page is interactive (defer, a consent or interaction trigger, Partytown or a server-side tag manager), and replace heavy widgets with a lightweight placeholder that loads them on click.",
	References:  []string{"https://web.dev/articles/optimizing-content-efficiency-loading-third-party-javascript"},
}

const thirdPartyCPUThreshold = 250.0 // ms on the throttled phone

// thirdPartyCPU reports script hosts outside the site that used a lot of
// main-thread time during the measured load of the start page.
func thirdPartyCPU(t *scanner.Target, pageURL string, p *browser.Page) (scanner.Finding, bool) {
	if p == nil || len(p.ScriptCPU) == 0 {
		return scanner.Finding{}, false
	}
	site := registrableDomain(t.URL.Hostname())
	type usage struct {
		host string
		ms   float64
	}
	var heavy []usage
	total := 0.0
	for host, ms := range p.ScriptCPU {
		if registrableDomain(host) == site {
			continue
		}
		total += ms
		if ms >= thirdPartyCPUThreshold/2 {
			heavy = append(heavy, usage{host, ms})
		}
	}
	if total < thirdPartyCPUThreshold || len(heavy) == 0 {
		return scanner.Finding{}, false
	}
	slices.SortFunc(heavy, func(a, b usage) int { return int(b.ms - a.ms) })
	var parts []string
	for i, h := range heavy {
		if i == 5 {
			break
		}
		parts = append(parts, fmt.Sprintf("%s %.0f ms", h.host, h.ms))
	}
	f := scanner.NewFinding(ruleThirdPartyCPU, pageURL, fmt.Sprintf("third-party JavaScript ran %.0f ms on the main thread during load (throttled phone): %s", total, strings.Join(parts, ", ")), "")
	if total >= 1000 {
		f.Severity = scanner.SeverityMedium
	}
	return f, true
}

// templatePages picks up to n crawled pages that represent other page
// templates than the start page: the most common URL shapes first
// (/urun/x, /blog/y), then other single pages in crawl order.
func templatePages(s *site, n int) []string {
	type group struct {
		first string
		count int
		order int
	}
	groups := map[string]*group{}
	var keys []string
	for i, sp := range s.pages {
		if i == 0 {
			continue
		}
		u, err := url.Parse(sp.resp.URL)
		if err != nil {
			continue
		}
		k := templateKey(u)
		if k == "/" {
			continue
		}
		if g, ok := groups[k]; ok {
			g.count++
			continue
		}
		groups[k] = &group{first: sp.resp.URL, count: 1, order: i}
		keys = append(keys, k)
	}
	slices.SortStableFunc(keys, func(a, b string) int {
		if c := groups[b].count - groups[a].count; c != 0 {
			return c
		}
		return groups[a].order - groups[b].order
	})
	var out []string
	for _, k := range keys {
		if len(out) == n {
			break
		}
		out = append(out, groups[k].first)
	}
	return out
}

// templateKey reduces a URL path to its shape: /blog/my-post -> "blog/*",
// /urun/kupa/mavi -> "urun/*/*", / -> "/".
func templateKey(u *url.URL) string {
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) == 1 && segs[0] == "" {
		return "/"
	}
	return strings.ToLower(segs[0]) + strings.Repeat("/*", len(segs)-1)
}

func vitalsFindings(t *scanner.Target, runs []vitalsRun) []scanner.Finding {
	var summary []string
	var pages []string
	for _, r := range runs {
		v := r.page.Vitals
		lcp := "LCP –"
		if v.LCP > 0 {
			lcp = "LCP " + seconds(v.LCP)
		}
		third := 0
		for _, req := range r.page.Requests {
			if !req.SameSite {
				third++
			}
		}
		summary = append(summary, fmt.Sprintf("%s: %s · CLS %.2f · TBT %d ms · %s in %d requests (%d third-party)",
			r.label(), lcp, v.CLS, v.TBT.Milliseconds(), formatBytes(int(r.page.TransferBytes)), len(r.page.Requests), third))
		if !slices.Contains(pages, r.url) {
			pages = append(pages, r.url)
		}
	}
	findings := []scanner.Finding{siteFinding(ruleWebVitals, t, pages,
		strings.Join(summary, "; ")+". Phone: 4x slower CPU on slow 4G; desktop: 10 Mbps", "")}

	// One finding per metric across all measured loads, rated by the worst.
	metric := func(rule scanner.Rule, value func(vitalsRun) float64, good, poor float64, format func(float64) string, thresholds string) {
		var over []string
		var overPages []string
		worst := 0.0
		for _, r := range runs {
			if v := value(r); v > good {
				over = append(over, format(v)+" on "+r.label())
				overPages = append(overPages, r.url)
				worst = max(worst, v)
			}
		}
		if len(over) == 0 {
			return
		}
		f := siteFinding(rule, t, overPages, strings.Join(over, ", ")+" "+thresholds, "")
		if worst > poor {
			f.Severity = scanner.SeverityMedium
		}
		findings = append(findings, f)
	}
	metric(ruleLCP, func(r vitalsRun) float64 { return r.page.Vitals.LCP.Seconds() }, 2.5, 4,
		func(v float64) string { return fmt.Sprintf("LCP %.1f s", v) }, "(good: under 2.5 s, poor: over 4 s)")
	metric(ruleCLS, func(r vitalsRun) float64 { return r.page.Vitals.CLS }, 0.1, 0.25,
		func(v float64) string { return fmt.Sprintf("CLS %.2f", v) }, "(good: under 0.1, poor: over 0.25)")
	metric(ruleTBT, func(r vitalsRun) float64 { return float64(r.page.Vitals.TBT.Milliseconds()) }, 200, 600,
		func(v float64) string { return fmt.Sprintf("TBT %.0f ms", v) }, "(good: under 200 ms, poor: over 600 ms)")
	metric(ruleTransfer, func(r vitalsRun) float64 {
		if r.desktop {
			return 0 // the same bytes as the phone load of that page
		}
		return float64(r.page.TransferBytes)
	}, 3<<20, 6<<20, func(v float64) string { return formatBytes(int(v)) }, "downloaded on the first visit")
	return findings
}

func seconds(d time.Duration) string { return fmt.Sprintf("%.1f s", d.Seconds()) }

// --- Colour contrast -------------------------------------------------------

type contrastCheck struct{}

// Contrast measures text contrast on the rendered pages (WCAG AA).
func Contrast() scanner.Check { return contrastCheck{} }

func (contrastCheck) ID() string                 { return "contrast" }
func (contrastCheck) Name() string               { return "Colour contrast" }
func (contrastCheck) Category() scanner.Category { return scanner.CategoryAccessibility }
func (contrastCheck) Description() string {
	return "WCAG AA text contrast measured on the rendered pages (computed colours in a real browser)"
}
func (contrastCheck) Rules() []scanner.Rule { return []scanner.Rule{ruleContrast} }

func (contrastCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	s, rendered, err := renderedSite(ctx, t)
	if err != nil {
		return nil, err
	}
	failing, checked := 0, 0
	var pages, examples []string
	seen := map[string]bool{}
	for _, sp := range rendered {
		checked += sp.rendered.ContrastChecked
		if sp.rendered.ContrastFailing == 0 {
			continue
		}
		failing += sp.rendered.ContrastFailing
		pages = append(pages, sp.resp.URL)
		for _, c := range sp.rendered.Contrast {
			if !seen[c.Text] && len(examples) < 3 {
				seen[c.Text] = true
				examples = append(examples, fmt.Sprintf("%q %.2f:1 (%s on %s, needs %.1f:1)", c.Text, c.Ratio, c.FG, c.BG, c.Need))
			}
		}
	}
	if failing == 0 {
		return nil, ctx.Err()
	}
	ev := fmt.Sprintf("%d of %d text element(s) below WCAG AA on %s, e.g. %s", failing, checked, pageList(pages, len(s.pages)), strings.Join(examples, "; "))
	return []scanner.Finding{siteFinding(ruleContrast, t, pages, ev, "")}, ctx.Err()
}

// --- Runtime errors --------------------------------------------------------

type runtimeCheck struct{}

// Runtime reports JavaScript errors and failing requests of rendered pages.
func Runtime() scanner.Check { return runtimeCheck{} }

func (runtimeCheck) ID() string                 { return "runtime" }
func (runtimeCheck) Name() string               { return "JavaScript errors & failing requests" }
func (runtimeCheck) Category() scanner.Category { return scanner.CategoryQuality }
func (runtimeCheck) Description() string {
	return "Uncaught JavaScript errors, console errors and failing API/script/font requests while the pages run in a real browser"
}
func (runtimeCheck) Rules() []scanner.Rule { return []scanner.Rule{ruleJSErrors, ruleFailedRequests} }

func (runtimeCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	s, rendered, err := renderedSite(ctx, t)
	if err != nil {
		return nil, err
	}
	total := len(s.pages)
	var findings []scanner.Finding

	var errPages, errExamples []string
	exceptions, consoleErrs := 0, 0
	seenMsg := map[string]bool{}
	for _, sp := range rendered {
		n := len(sp.rendered.Exceptions) + len(sp.rendered.ConsoleErrors)
		if n == 0 {
			continue
		}
		exceptions += len(sp.rendered.Exceptions)
		consoleErrs += len(sp.rendered.ConsoleErrors)
		errPages = append(errPages, sp.resp.URL)
		for _, m := range append(append([]string{}, sp.rendered.Exceptions...), sp.rendered.ConsoleErrors...) {
			if !seenMsg[m] && len(errExamples) < 3 {
				seenMsg[m] = true
				errExamples = append(errExamples, m)
			}
		}
	}
	if len(errPages) > 0 {
		f := siteFinding(ruleJSErrors, t, errPages, fmt.Sprintf("%d uncaught error(s) and %d console error(s) on %s, e.g. %s",
			exceptions, consoleErrs, pageList(errPages, total), strings.Join(errExamples, " | ")), "")
		if exceptions == 0 {
			f.Severity = scanner.SeverityLow // console.error only: logged, not crashed
		}
		findings = append(findings, f)
	}

	var failPages, fails []string
	sameSiteFail := false
	seenURL := map[string]bool{}
	for _, sp := range rendered {
		static := map[string]bool{}
		for _, u := range append(sp.raw.refs("script", "src"), sp.raw.refs("link", "href")...) {
			static[u.String()] = true // broken static files are reported by quality.broken-asset
		}
		pageHas := false
		for _, r := range sp.rendered.Requests {
			if !failedRuntimeRequest(r) || static[r.URL] || seenURL[r.URL] {
				continue
			}
			seenURL[r.URL] = true
			why := r.Failed
			if why == "" {
				why = fmt.Sprint(r.Status)
			}
			fails = append(fails, fmt.Sprintf("%s %s (%s)", strings.ToLower(r.Type), shortRequest(r), why))
			sameSiteFail = sameSiteFail || r.SameSite
			pageHas = true
		}
		if pageHas {
			failPages = append(failPages, sp.resp.URL)
		}
	}
	if len(fails) > 0 {
		f := siteFinding(ruleFailedRequests, t, failPages, fmt.Sprintf("%d failing request(s) on %s: %s", len(fails), pageList(failPages, total), joinLimited(fails, 4)), "")
		if !sameSiteFail {
			f.Severity = scanner.SeverityLow // only third-party services
		}
		findings = append(findings, f)
	}
	return findings, ctx.Err()
}

// failedRuntimeRequest keeps the failures that break functionality: API
// calls, scripts and fonts. Images are covered by quality.broken-asset.
func failedRuntimeRequest(r browser.Request) bool {
	switch r.Type {
	case "XHR", "Fetch", "Script", "Font", "EventSource", "Stylesheet":
	default:
		return false
	}
	if strings.Contains(r.Failed, "ERR_ABORTED") || strings.Contains(r.Failed, "ERR_BLOCKED_BY_CLIENT") {
		return false
	}
	return r.Failed != "" || r.Status >= 400
}

func shortRequest(r browser.Request) string {
	if r.SameSite {
		return shortURL(r.URL)
	}
	return stripQuery(r.URL)
}

// renderedSite returns the crawl and its pages that were rendered.
func renderedSite(ctx context.Context, t *scanner.Target) (*site, []sitePage, error) {
	_, p, err := mainPage(ctx, t)
	if err != nil {
		return nil, nil, err
	}
	if p == nil {
		return nil, nil, errNotHTML
	}
	if st := browserFor(t); st.b == nil {
		return nil, nil, st.unavailable()
	}
	s, err := siteCrawl(ctx, t)
	if err != nil {
		return nil, nil, err
	}
	var out []sitePage
	for _, sp := range s.pages {
		if sp.rendered != nil {
			out = append(out, sp)
		}
	}
	if len(out) == 0 {
		return nil, nil, fmt.Errorf("the browser could not render any page")
	}
	return s, out, nil
}
