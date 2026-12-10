package checks

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleCompression = scanner.Rule{
		ID: "performance.compression-missing", Title: "Text responses are not compressed", Severity: scanner.SeverityMedium,
		Description: "HTML, JavaScript and CSS are sent uncompressed. gzip or Brotli usually shrink them by 70-90%, which directly speeds up the first page load on mobile networks.",
		Remediation: "Enable compression on the web server or CDN. Nginx: `gzip on; gzip_types text/css application/javascript application/json image/svg+xml;` (or brotli). Express: `app.use(compression())`. Most CDNs do it automatically.",
	}
	ruleNoHTTP2 = scanner.Rule{
		ID: "performance.http2-missing", Title: "HTTP/2 is not enabled", Severity: scanner.SeverityLow,
		Description: "The server only speaks HTTP/1.1, so browsers have to open several connections and load resources one by one per connection.",
		Remediation: "Enable HTTP/2 on the web server or load balancer. Nginx: `listen 443 ssl; http2 on;` (or `listen 443 ssl http2;` on older versions). Most CDNs support HTTP/2 and HTTP/3 out of the box.",
	}
	ruleSlowResponse = scanner.Rule{
		ID: "performance.slow-response", Title: "Server responds slowly", Severity: scanner.SeverityLow,
		Description: "The time to first byte of the main page is high. Everything else on the page waits for it, and Google considers more than 0.8 s as needing improvement.",
		Remediation: "Profile the request on the server (slow database queries, missing indexes, N+1 queries, no caching). Cache rendered pages or put a CDN in front of the site.",
		References:  []string{"https://web.dev/articles/ttfb"},
	}
	ruleRedirectChain = scanner.Rule{
		ID: "performance.redirect-chain", Title: "Redirect chain before the page loads", Severity: scanner.SeverityLow,
		Description: "The address redirects more than once before reaching the page. Each hop costs a full round trip, which is especially slow on mobile.",
		Remediation: "Redirect directly to the final URL in a single hop (e.g. http://example.com straight to https://www.example.com/en/).",
	}
	ruleCacheHeaders = scanner.Rule{
		ID: "performance.cache-headers-missing", Title: "Static files are served without caching headers", Severity: scanner.SeverityLow,
		Description: "JavaScript and CSS files have no Cache-Control or Expires header, so browsers re-check or re-download them on every visit.",
		Remediation: "Serve fingerprinted assets (app.3f9a1c.js) with `Cache-Control: public, max-age=31536000, immutable`, and HTML with a short max-age or `no-cache`.",
	}
	ruleHeavyPage = scanner.Rule{
		ID: "performance.heavy-page", Title: "Page downloads a lot of code", Severity: scanner.SeverityLow,
		Description: "The HTML or the JavaScript of the page is very large. Phones on slow networks spend seconds downloading and parsing it before the page becomes usable.",
		Remediation: "Split the JavaScript bundle (code splitting / lazy loading routes), remove unused libraries, and avoid embedding large data in the HTML.",
	}
)

// Thresholds; variables so tests can shrink them.
var (
	slowTTFB        = 800 * time.Millisecond
	verySlowTTFB    = 1800 * time.Millisecond
	compressMinSize = 1024
)

type performanceCheck struct{}

// Performance looks for server-side settings that make pages load slowly.
func Performance() scanner.Check { return performanceCheck{} }

func (performanceCheck) ID() string                 { return "performance" }
func (performanceCheck) Name() string               { return "Performance" }
func (performanceCheck) Category() scanner.Category { return scanner.CategoryPerformance }
func (performanceCheck) Description() string {
	return "Compression, HTTP/2, response time, redirect chains, caching headers, page weight, render-blocking scripts, large images, images without dimensions"
}
func (performanceCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleCompression, ruleNoHTTP2, ruleSlowResponse, ruleRedirectChain, ruleCacheHeaders, ruleHeavyPage, ruleRenderBlocking, ruleLargeImages, ruleImageDimensions, ruleDevBuild, ruleNoCDN, ruleNoHTTP3, ruleNoIPv6}
}

func (performanceCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	main, err := t.Main(ctx)
	if err != nil {
		return nil, mainPageError(err)
	}
	var findings []scanner.Finding
	local := isLocalHost(t.URL.Hostname())

	var scripts, styles []string
	if main.IsHTML() {
		p := parsePage(main.URL, main.Body)
		scripts = p.scripts()
		styles = p.filterSameSite(p.stylesheets(), 10)
	}

	// Compression: ask for gzip/br explicitly so Go's transport does not
	// decompress transparently and hide the Content-Encoding header.
	candidates := []string{main.URL}
	candidates = append(candidates, scripts[:min(3, len(scripts))]...)
	candidates = append(candidates, styles[:min(2, len(styles))]...)
	var uncompressed []string
	for _, u := range candidates {
		resp, err := t.Do(ctx, scanner.Request{URL: u, Header: map[string]string{"Accept-Encoding": "gzip, deflate, br"}, MaxBody: 8 << 10})
		if err != nil || resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != "" {
			continue
		}
		size := len(resp.Body)
		if cl, err := strconv.Atoi(resp.Header.Get("Content-Length")); err == nil {
			size = cl
		}
		if size >= compressMinSize {
			uncompressed = append(uncompressed, fmt.Sprintf("%s (%s)", shortURL(u), formatBytes(size)))
		}
	}
	if len(uncompressed) > 0 {
		findings = append(findings, scanner.NewFinding(ruleCompression, main.URL, "sent without gzip/br: "+joinLimited(uncompressed, 4), ""))
	}

	if t.URL.Scheme == "https" && !local && main.ProtoMajor() < 2 {
		findings = append(findings, scanner.NewFinding(ruleNoHTTP2, main.URL, "server answered with "+main.Proto, ""))
	}

	// Response time: median of three warm requests.
	var samples []time.Duration
	for range 3 {
		resp, err := t.Do(ctx, scanner.Request{URL: main.URL, MaxBody: 64 << 10})
		if err != nil {
			break
		}
		samples = append(samples, resp.Duration)
	}
	if len(samples) > 0 {
		slices.Sort(samples)
		median := samples[len(samples)/2]
		if median >= slowTTFB {
			f := scanner.NewFinding(ruleSlowResponse, main.URL, fmt.Sprintf("median time to first byte %s over %d requests", reporterDuration(median), len(samples)), "")
			if median >= verySlowTTFB {
				f.Severity = scanner.SeverityMedium
			}
			findings = append(findings, f)
		}
	}

	if chain := redirectChain(ctx, t); len(chain) > 2 {
		findings = append(findings, scanner.NewFinding(ruleRedirectChain, t.URL.String(),
			fmt.Sprintf("%d redirects: %s", len(chain)-1, strings.Join(chain, " → ")), ""))
	}

	// Caching headers and weight of static assets (shared cache with other checks).
	jsAssets := fetchAll(ctx, t, scripts, maxScriptBytes)
	cssAssets := fetchAll(ctx, t, styles, assetMaxBody)
	var uncached []string
	firstUncached := ""
	total := 0
	for _, a := range append(slices.Clone(jsAssets), cssAssets...) {
		if a.resp.Header.Get("Cache-Control") == "" && a.resp.Header.Get("Expires") == "" {
			if firstUncached == "" {
				firstUncached = a.url
			}
			uncached = append(uncached, shortURL(a.url))
		}
	}
	for _, a := range jsAssets {
		total += len(a.resp.Body)
	}
	if len(uncached) > 0 {
		findings = append(findings, scanner.NewFinding(ruleCacheHeaders, firstUncached,
			fmt.Sprintf("%d static file(s) without Cache-Control/Expires: %s", len(uncached), joinLimited(uncached, 4)), ""))
	}
	if main.IsHTML() && (len(main.Body) > 1<<20 || main.Truncated) {
		findings = append(findings, scanner.NewFinding(ruleHeavyPage, main.URL, "HTML document is "+formatBytes(len(main.Body))+" (uncompressed)", "html"))
	}
	if total > 2<<20 {
		f := scanner.NewFinding(ruleHeavyPage, main.URL, fmt.Sprintf("%d same-site script(s) total %s (uncompressed)", len(jsAssets), formatBytes(total)), "js")
		if total > 5<<20 {
			f.Severity = scanner.SeverityMedium
		}
		findings = append(findings, f)
	}
	if !local {
		findings = append(findings, deliveryHints(ctx, t, main)...)
	}
	if main.IsHTML() {
		findings = append(findings, pageHints(ctx, t)...)
		if s, err := siteCrawl(ctx, t); err == nil {
			if f, ok := devBuild(ctx, t, s); ok {
				findings = append(findings, f)
			}
		}
	}
	return findings, ctx.Err()
}

// redirectChain follows redirects from the target URL by hand and returns
// every URL visited (the first entry is the starting URL).
func redirectChain(ctx context.Context, t *scanner.Target) []string {
	current := t.URL.String()
	chain := []string{current}
	for range 10 {
		resp, err := t.Do(ctx, scanner.Request{URL: current, NoRedirect: true, MaxBody: 1 << 10})
		if err != nil || resp.StatusCode < 300 || resp.StatusCode >= 400 {
			return chain
		}
		loc := resp.Header.Get("Location")
		if loc == "" {
			return chain
		}
		base, _ := url.Parse(current)
		next, err := base.Parse(loc)
		if err != nil {
			return chain
		}
		current = next.String()
		chain = append(chain, current)
	}
	return chain
}

func shortURL(u string) string {
	if p, err := url.Parse(u); err == nil && p.Path != "" {
		return p.Path
	}
	return u
}

func joinLimited(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:n], ", ") + fmt.Sprintf(" and %d more", len(items)-n)
}

func formatBytes(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func reporterDuration(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return d.Round(10 * time.Millisecond).String()
}

var (
	ruleRenderBlocking = scanner.Rule{
		ID: "performance.render-blocking", Title: "Scripts block the page from rendering", Severity: scanner.SeverityLow,
		Description: "External scripts in the <head> without `defer` or `async` stop the browser from showing anything until each one is downloaded and run. On mobile networks this delays the first paint (LCP) by seconds.",
		Remediation: "Add `defer` to scripts that need the DOM (or `async` to independent ones such as analytics), or move them to the end of <body>. `type=\"module\"` scripts are deferred automatically.",
		References:  []string{"https://web.dev/articles/render-blocking-resources"},
	}
	ruleLargeImages = scanner.Rule{
		ID: "performance.large-images", Title: "Images are very large", Severity: scanner.SeverityLow,
		Description: "Images are often the heaviest part of a page; multi-megabyte photos make pages slow on phones and hurt Largest Contentful Paint and SEO.",
		Remediation: "Resize images to the size they are displayed at, compress them, and serve WebP or AVIF (`<picture>` with fallbacks). Most frameworks have an image component that does this (Next.js `<Image>`, Nuxt Image, Astro `<Image>`).",
		References:  []string{"https://web.dev/articles/serve-images-webp"},
	}
	ruleImageDimensions = scanner.Rule{
		ID: "performance.image-dimensions", Title: "Images without width and height", Severity: scanner.SeverityInfo,
		Description: "Without width and height the browser cannot reserve space for an image, so the content jumps when it loads (Cumulative Layout Shift). CSS can also fix the size, which static analysis cannot see.",
		Remediation: "Add `width` and `height` attributes with the image's real proportions (CSS can still scale it), or set `aspect-ratio` in CSS.",
		References:  []string{"https://web.dev/articles/optimize-cls"},
	}
)

const (
	largeImage     = 500 << 10
	hugeImage      = 2 << 20
	maxSizedImages = 15
)

var headEndPattern = regexp.MustCompile(`(?i)</head\s*>|<body\b`)

// pageHints is a static Lighthouse-style pass over the crawled pages: what the
// HTML itself proves about render blocking, image weight and layout shift.
func pageHints(ctx context.Context, t *scanner.Target) []scanner.Finding {
	s, err := siteCrawl(ctx, t)
	if err != nil || len(s.pages) == 0 {
		return nil
	}
	total := len(s.pages)
	var blocking, noSize a11yIssue
	var images []string
	seen := map[string]bool{}
	for _, sp := range s.pages {
		headEnd := -1
		if loc := headEndPattern.FindStringIndex(sp.page.stripped); loc != nil {
			headEnd = loc[0]
		}
		for _, tag := range sp.page.tags {
			switch tag.name {
			case "script":
				if headEnd >= 0 && tag.pos < headEnd && tag.attr("src") != "" && !tag.has("async") && !tag.has("defer") &&
					!strings.EqualFold(tag.attr("type"), "module") {
					blocking.add(sp.resp.URL, shortURL(tag.attr("src")))
				}
			case "img":
				src := tag.attr("src")
				if hidden(tag.attrs) || src == "" || strings.HasPrefix(src, "data:") {
					continue
				}
				if !tag.has("width") || !tag.has("height") {
					noSize.add(sp.resp.URL, shortURL(src))
				}
				if u, ok := sp.page.resolve(src); ok && sp.page.sameSite(u) && !seen[u.String()] && len(images) < maxSizedImages {
					seen[u.String()] = true
					images = append(images, u.String())
				}
			}
		}
	}
	var findings []scanner.Finding
	if blocking.count > 0 {
		findings = append(findings, siteFinding(ruleRenderBlocking, t, blocking.pages, blocking.evidence("blocking script(s) in <head>", total), ""))
	}
	if noSize.count > 0 {
		findings = append(findings, siteFinding(ruleImageDimensions, t, noSize.pages, noSize.evidence("image(s) without width/height", total), ""))
	}
	if f, ok := largeImages(ctx, t, images); ok {
		findings = append(findings, f)
	}
	return findings
}

// largeImages reads the size of same-site images from Content-Length without
// downloading them.
func largeImages(ctx context.Context, t *scanner.Target, images []string) (scanner.Finding, bool) {
	type sized struct {
		url  string
		size int
	}
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		heavy []sized
	)
	for _, u := range images {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := t.Do(ctx, scanner.Request{URL: u, MaxBody: 1 << 10})
			if err != nil || resp.StatusCode != 200 {
				return
			}
			if n, err := strconv.Atoi(resp.Header.Get("Content-Length")); err == nil && n >= largeImage {
				mu.Lock()
				heavy = append(heavy, sized{u, n})
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(heavy) == 0 {
		return scanner.Finding{}, false
	}
	slices.SortFunc(heavy, func(a, b sized) int { return b.size - a.size })
	var parts []string
	for _, h := range heavy {
		parts = append(parts, fmt.Sprintf("%s (%s)", shortURL(h.url), formatBytes(h.size)))
	}
	f := scanner.NewFinding(ruleLargeImages, heavy[0].url, fmt.Sprintf("%d image(s) over %s: %s", len(heavy), formatBytes(largeImage), joinLimited(parts, 4)), "")
	if heavy[0].size >= hugeImage {
		f.Severity = scanner.SeverityMedium
	}
	return f, true
}

var (
	ruleNoCDN = scanner.Rule{
		ID: "performance.no-cdn", Title: "No CDN or WAF in front of the site", Severity: scanner.SeverityInfo,
		Description: "The response headers show no CDN or web application firewall (Cloudflare, CloudFront, Fastly, Akamai, Vercel, Netlify, Bunny, Sucuri, ...). Visitors far from the server wait longer, and the server takes every request, bots and floods included.",
		Remediation: "Put a CDN in front of the site (most have a free tier); it caches static files near visitors and filters abusive traffic.",
	}
	ruleNoHTTP3 = scanner.Rule{
		ID: "performance.no-http3", Title: "HTTP/3 not offered", Severity: scanner.SeverityInfo,
		Description: "The server doesn't advertise HTTP/3 (Alt-Svc: h3). HTTP/3 connects faster and copes better with mobile networks that lose packets.",
		Remediation: "Enable HTTP/3 on the CDN or web server (one switch on Cloudflare and most CDNs; nginx 1.25+ supports it with quic).",
	}
	ruleNoIPv6 = scanner.Rule{
		ID: "performance.no-ipv6", Title: "Site not reachable over IPv6", Severity: scanner.SeverityInfo,
		Description: "The host has no AAAA record. Many mobile networks are IPv6-first and reach IPv4-only sites through translation gateways, which adds latency.",
		Remediation: "Add an AAAA record (CDNs and most hosts provide one) and make sure the web server listens on IPv6.",
	}
)

// cdnHeader recognises responses served through a CDN or WAF.
var cdnHeader = regexp.MustCompile(`(?i)^(?:cf-ray|x-amz-cf-id|x-amz-cf-pop|x-served-by|x-fastly-request-id|x-akamai[\w-]*|akamai-[\w-]+|x-vercel-id|x-nf-request-id|x-azure-ref|x-cdn|x-bunny[\w-]*|cdn-\w+|x-sucuri-id|x-iinfo|x-github-request-id|x-cache|fly-request-id|x-goog-[\w-]+|via)$`)
var cdnValue = regexp.MustCompile(`(?i)cloudflare|cloudfront|fastly|akamai|varnish|vercel|netlify|bunny|sucuri|imperva|incapsula|google|azure|cdn77|keycdn|stackpath|gcore|edgecast`)

// deliveryHints reports a missing CDN, HTTP/3 and IPv6 (informational).
func deliveryHints(ctx context.Context, t *scanner.Target, main *scanner.Response) []scanner.Finding {
	var out []scanner.Finding
	host := t.URL.Hostname()
	page := t.URL.String()
	cdn := false
	for k, vals := range main.Header {
		v := strings.Join(vals, " ")
		if cdnHeader.MatchString(k) && (strings.ToLower(k) != "via" && strings.ToLower(k) != "x-cache" || cdnValue.MatchString(v)) {
			cdn = true
		}
		if strings.EqualFold(k, "Server") && cdnValue.MatchString(v) {
			cdn = true
		}
	}
	if !cdn && platformSuffix(host) == "" {
		out = append(out, scanner.NewFinding(ruleNoCDN, page, "no CDN or WAF headers (Server: "+orUnknown(main.Header.Get("Server"))+")", ""))
	}
	if !strings.Contains(strings.ToLower(main.Header.Get("Alt-Svc")), "h3") {
		out = append(out, scanner.NewFinding(ruleNoHTTP3, page, "no Alt-Svc: h3 header", ""))
	}
	if !isIPAddress(host) {
		if ans, err := doh(ctx, host, "AAAA"); err == nil && ans.Status == 0 {
			v6 := false
			for _, a := range ans.Answer {
				v6 = v6 || a.Type == 28
			}
			if !v6 {
				out = append(out, scanner.NewFinding(ruleNoIPv6, page, "no AAAA record for "+host, ""))
			}
		}
	}
	return out
}
