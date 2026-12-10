package checks

import (
	"bufio"
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleNoindex = scanner.Rule{
		ID: "seo.noindex", Title: "Page tells search engines not to index it", Severity: scanner.SeverityHigh,
		Description: "A `noindex` directive (meta robots tag or X-Robots-Tag header) keeps the page out of Google and other search engines. It is usually left over from a staging environment and is one of the most common launch mistakes.",
		Remediation: "Remove `<meta name=\"robots\" content=\"noindex\">` and any `X-Robots-Tag: noindex` header in production. Keep it only on staging/preview hosts.",
		References:  []string{"https://developers.google.com/search/docs/crawling-indexing/block-indexing"},
	}
	ruleRobotsDisallowAll = scanner.Rule{
		ID: "seo.robots-disallow-all", Title: "robots.txt blocks all crawlers", Severity: scanner.SeverityHigh,
		Description: "robots.txt contains `Disallow: /` for every user agent, so search engines will not crawl the site. This is typical of a staging configuration that was deployed to production.",
		Remediation: "Use a production robots.txt that allows crawling (e.g. `User-agent: *` with `Disallow:` empty) and lists your sitemap with a `Sitemap:` line.",
		References:  []string{"https://developers.google.com/search/docs/crawling-indexing/robots/intro"},
	}
	ruleTitleMissing = scanner.Rule{
		ID: "seo.title-missing", Title: "Page has no title", Severity: scanner.SeverityMedium,
		Description: "The <title> is the headline shown in search results, browser tabs and bookmarks. Without it search engines invent one.",
		Remediation: "Add a unique, descriptive `<title>` of roughly 30-60 characters to every page.",
	}
	ruleDescriptionMissing = scanner.Rule{
		ID: "seo.description-missing", Title: "Meta description missing", Severity: scanner.SeverityLow,
		Description: "The meta description is often used as the snippet under your link in search results; without it search engines pick random page text.",
		Remediation: "Add `<meta name=\"description\" content=\"…\">` with a 70-160 character summary of the page.",
	}
	ruleViewportMissing = scanner.Rule{
		ID: "seo.viewport-missing", Title: "Page is not set up for mobile devices", Severity: scanner.SeverityMedium,
		Description: "Without a viewport meta tag phones render the page at desktop width and shrink it, making text unreadable. Google ranks with its mobile crawler.",
		Remediation: "Add `<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">` to the <head>.",
	}
	ruleLangMissing = scanner.Rule{
		ID: "seo.lang-missing", Title: "Page language is not declared", Severity: scanner.SeverityLow,
		Description: "The `lang` attribute tells screen readers how to pronounce the text and helps search engines and browsers (translation, hyphenation) handle the page.",
		Remediation: "Declare the language on the root element, e.g. `<html lang=\"en\">` or `<html lang=\"tr\">`.",
	}
	ruleSitemapMissing = scanner.Rule{
		ID: "seo.sitemap-missing", Title: "No sitemap found", Severity: scanner.SeverityLow,
		Description: "A sitemap helps search engines discover all pages, especially new sites with few inbound links.",
		Remediation: "Publish /sitemap.xml (most frameworks have a plugin for it) and reference it in robots.txt with `Sitemap: https://your-site/sitemap.xml`.",
	}
	ruleRobotsMissing = scanner.Rule{
		ID: "seo.robots-missing", Title: "No robots.txt", Severity: scanner.SeverityInfo,
		Description: "robots.txt is optional, but it is where crawlers look for your sitemap and crawl rules.",
		Remediation: "Add a /robots.txt that allows crawling and points to your sitemap.",
	}
	ruleSocialPreview = scanner.Rule{
		ID: "seo.social-preview-missing", Title: "Link previews are not configured", Severity: scanner.SeverityInfo,
		Description: "Without Open Graph tags, links shared on WhatsApp, LinkedIn, Slack or X show no image and a guessed title.",
		Remediation: "Add `og:title`, `og:description` and `og:image` (1200x630) meta tags, plus `twitter:card`.",
		References:  []string{"https://ogp.me/"},
	}
	ruleFaviconMissing = scanner.Rule{
		ID: "seo.favicon-missing", Title: "No favicon", Severity: scanner.SeverityInfo,
		Description: "Browsers request /favicon.ico for every visit; without one the tab and bookmarks show a blank icon and logs fill with 404s.",
		Remediation: "Add a favicon (`<link rel=\"icon\" href=\"/favicon.ico\">`, plus an apple-touch-icon for iOS).",
	}
	ruleSoft404 = scanner.Rule{
		ID: "seo.soft-404", Title: "Missing pages return 200 instead of 404", Severity: scanner.SeverityInfo,
		Description: "Unknown URLs answer with status 200. Search engines then index error pages as real content (\"soft 404\") and monitoring cannot detect broken links. Common in single-page apps.",
		Remediation: "Return HTTP 404 for unknown routes. SPAs: let the server answer 404 for paths the router does not know, or render a not-found page with a `noindex` meta tag.",
	}
	ruleDuplicateHost = scanner.Rule{
		ID: "seo.duplicate-host", Title: "Site is served on both www and non-www", Severity: scanner.SeverityLow,
		Description: "The same content is available on two hostnames without a redirect, which splits search ranking signals and can confuse cookies and analytics.",
		Remediation: "Pick one canonical hostname and 301-redirect the other to it, and add `<link rel=\"canonical\">` tags.",
	}
	ruleDuplicateTitle = scanner.Rule{
		ID: "seo.duplicate-title", Title: "Several pages share the same title", Severity: scanner.SeverityLow,
		Description: "Pages with identical titles compete with each other in search results, and visitors cannot tell them apart in tabs or results. Usually a template sets one title for every page.",
		Remediation: "Give every page its own title that describes its content (e.g. \"Pricing – Brand\", \"Blog post title – Brand\"). Most frameworks set it per route (Next.js metadata, react-helmet, Laravel sections).",
	}
	ruleDuplicateDescription = scanner.Rule{
		ID: "seo.duplicate-description", Title: "Several pages share the same meta description", Severity: scanner.SeverityInfo,
		Description: "A description copied to every page gives search engines no page-specific snippet, so they generate one themselves.",
		Remediation: "Write a short, page-specific meta description for important pages, or remove the shared one.",
	}
	ruleH1Missing = scanner.Rule{
		ID: "seo.h1-missing", Title: "Pages without a main heading (h1)", Severity: scanner.SeverityInfo,
		Description: "The <h1> tells readers, screen readers and search engines what the page is about. In single-page apps it may only appear after JavaScript runs, which vulngo does not execute.",
		Remediation: "Give every page one <h1> describing its content, rendered on the server if the page should be indexed.",
	}
	ruleCanonical = scanner.Rule{
		ID: "seo.canonical-mismatch", Title: "Canonical URL points to another site", Severity: scanner.SeverityMedium,
		Description: "The <link rel=\"canonical\"> tag tells search engines which URL to index. When it points to a different host (often the staging site or localhost the page was built on), Google indexes that host instead of yours, or nothing at all.",
		Remediation: "Generate canonical URLs from the production base URL (an environment variable such as SITE_URL / NEXT_PUBLIC_SITE_URL) and rebuild.",
		References:  []string{"https://developers.google.com/search/docs/crawling-indexing/consolidate-duplicate-urls"},
	}
	ruleSitemapInvalid = scanner.Rule{
		ID: "seo.sitemap-invalid-url", Title: "Sitemap lists pages that can't be indexed", Severity: scanner.SeverityLow,
		Description: "The sitemap contains URLs that return errors or redirects, or pages marked noindex. Search engines lose trust in sitemaps with many invalid entries.",
		Remediation: "Regenerate the sitemap from the live routes and list only final, indexable 200 URLs.",
	}
)

type seoCheck struct{}

// SEO looks for launch mistakes that hurt search visibility and link sharing.
func SEO() scanner.Check { return seoCheck{} }

func (seoCheck) ID() string                 { return "seo" }
func (seoCheck) Name() string               { return "SEO & sharing" }
func (seoCheck) Category() scanner.Category { return scanner.CategorySEO }
func (seoCheck) Description() string {
	return "Leftover noindex / robots.txt blocks, titles and descriptions on every crawled page (missing, duplicate), canonical URLs, sitemap, mobile viewport, language, link previews"
}
func (seoCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleNoindex, ruleRobotsDisallowAll, ruleTitleMissing, ruleDescriptionMissing, ruleViewportMissing,
		ruleLangMissing, ruleSitemapMissing, ruleRobotsMissing, ruleSocialPreview, ruleFaviconMissing, ruleSoft404, ruleDuplicateHost, ruleClientRendered,
		ruleDuplicateTitle, ruleDuplicateDescription, ruleH1Missing, ruleCanonical, ruleSitemapInvalid}
}

func (seoCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	main, p, err := mainPage(ctx, t)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errNotHTML
	}
	s, err := siteCrawl(ctx, t)
	if err != nil {
		return nil, err
	}
	preview := isPreviewHost(t.URL.Hostname())
	var findings []scanner.Finding
	add := func(f scanner.Finding) { findings = append(findings, f) }

	// Leftover staging directives. On a staging/preview host they are expected,
	// so they are only informational there (but still listed as a reminder).
	launchBlocker := func(f scanner.Finding) {
		if preview {
			f.Severity = scanner.SeverityInfo
			f.Evidence += " (expected on a staging/preview host — remove it in production)"
		}
		add(f)
	}
	if robots, ok := p.meta("robots"); ok && strings.Contains(strings.ToLower(robots), "noindex") {
		launchBlocker(scanner.NewFinding(ruleNoindex, main.URL, `<meta name="robots" content="`+robots+`">`, ""))
	} else if xr := main.Header.Get("X-Robots-Tag"); strings.Contains(strings.ToLower(xr), "noindex") {
		launchBlocker(scanner.NewFinding(ruleNoindex, main.URL, "X-Robots-Tag: "+xr, ""))
	}

	notFound, _ := t.NotFound(ctx)
	robotsResp, err := t.Fetch(ctx, t.Resolve("/robots.txt"), robotsMaxBody)
	robotsOK := err == nil && robotsResp.StatusCode == 200 && !robotsResp.IsHTML() && !isSoft404(robotsResp, notFound)
	sitemapInRobots := false
	if robotsOK {
		body := string(robotsResp.Body)
		if robotsDisallowsAll(body) {
			launchBlocker(scanner.NewFinding(ruleRobotsDisallowAll, robotsResp.URL, "robots.txt: User-agent: * / Disallow: /", ""))
		}
		sitemapInRobots = strings.Contains(strings.ToLower(body), "sitemap:")
	} else if ctx.Err() == nil {
		add(scanner.NewFinding(ruleRobotsMissing, t.Resolve("/robots.txt"), "GET /robots.txt did not return a robots file", ""))
	}
	if !sitemapInRobots && !s.sitemapFound && ctx.Err() == nil {
		add(scanner.NewFinding(ruleSitemapMissing, t.Resolve("/sitemap.xml"), "no /sitemap.xml and no Sitemap: line in robots.txt", ""))
	}

	// Per-page metadata across the crawl.
	total := len(s.pages)
	var noTitle, noDesc, noH1 []string
	titles := map[string][]string{}
	descs := map[string][]string{}
	var titleOrder, descOrder []string
	for _, sp := range s.pages {
		u := sp.resp.URL
		if !sp.page.hasTitle || sp.page.title == "" {
			noTitle = append(noTitle, u)
		} else {
			if _, ok := titles[sp.page.title]; !ok {
				titleOrder = append(titleOrder, sp.page.title)
			}
			titles[sp.page.title] = append(titles[sp.page.title], u)
		}
		if d, ok := sp.page.meta("description"); !ok || strings.TrimSpace(d) == "" {
			noDesc = append(noDesc, u)
		} else {
			d = strings.TrimSpace(d)
			if _, ok := descs[d]; !ok {
				descOrder = append(descOrder, d)
			}
			descs[d] = append(descs[d], u)
		}
		if len(sp.page.find("h1")) == 0 {
			noH1 = append(noH1, u)
		}
	}
	if len(noTitle) > 0 {
		add(siteFinding(ruleTitleMissing, t, noTitle, "no <title> or an empty one on "+pageList(noTitle, total), ""))
	}
	if len(noDesc) > 0 {
		add(siteFinding(ruleDescriptionMissing, t, noDesc, `no <meta name="description"> on `+pageList(noDesc, total), ""))
	}
	if len(noH1) > 0 {
		add(siteFinding(ruleH1Missing, t, noH1, "no <h1> on "+pageList(noH1, total), ""))
	}
	if dups := duplicates(titles, titleOrder); len(dups) > 0 {
		add(siteFinding(ruleDuplicateTitle, t, titles[dups[0]], duplicateEvidence(dups, titles), ""))
	}
	if dups := duplicates(descs, descOrder); len(dups) > 0 {
		add(siteFinding(ruleDuplicateDescription, t, descs[dups[0]], duplicateEvidence(dups, descs), ""))
	}
	if f, ok := canonicalMismatch(t, s, preview); ok {
		add(f)
	}
	if f, ok := sitemapInvalid(t, s); ok {
		add(f)
	}

	if _, ok := p.meta("viewport"); !ok {
		add(scanner.NewFinding(ruleViewportMissing, main.URL, `no <meta name="viewport">`, ""))
	}
	if html := p.find("html"); len(html) > 0 && strings.TrimSpace(html[0].attr("lang")) == "" {
		add(scanner.NewFinding(ruleLangMissing, main.URL, "<html> has no lang attribute", ""))
	}
	_, hasOGTitle := p.meta("og:title")
	_, hasOGImage := p.meta("og:image")
	if !hasOGTitle || !hasOGImage {
		var missing []string
		if !hasOGTitle {
			missing = append(missing, "og:title")
		}
		if !hasOGImage {
			missing = append(missing, "og:image")
		}
		ev := "missing " + strings.Join(missing, ", ")
		if len(s.pages) > 0 && s.pages[0].rendered != nil {
			if _, ok := s.pages[0].page.meta("og:title"); ok {
				ev += " in the HTML (the tags are only added by JavaScript, which link previews don't run)"
			}
		}
		add(scanner.NewFinding(ruleSocialPreview, main.URL, ev, ""))
	}
	if f, ok := clientRendered(main.URL, p, s); ok {
		add(f)
	}
	if len(p.linkRel("icon")) == 0 {
		fav, err := t.Do(ctx, scanner.Request{URL: "/favicon.ico", MaxBody: 1 << 10})
		if (err != nil || fav.StatusCode != 200 || fav.IsHTML()) && ctx.Err() == nil {
			add(scanner.NewFinding(ruleFaviconMissing, t.Resolve("/favicon.ico"), "no <link rel=\"icon\"> and /favicon.ico is missing", ""))
		}
	}
	if notFound != nil && notFound.StatusCode == 200 {
		add(scanner.NewFinding(ruleSoft404, notFound.URL, fmt.Sprintf("GET %s returned 200", scanner.NotFoundPath), ""))
	}
	if f, ok := duplicateHost(ctx, t, main); ok {
		add(f)
	}
	return findings, ctx.Err()
}

// duplicates returns the keys shared by two or more pages, in first-seen order.
func duplicates(groups map[string][]string, order []string) []string {
	var out []string
	for _, k := range order {
		if len(groups[k]) > 1 {
			out = append(out, k)
		}
	}
	return out
}

func duplicateEvidence(keys []string, groups map[string][]string) string {
	var parts []string
	for _, k := range keys[:min(3, len(keys))] {
		parts = append(parts, fmt.Sprintf("%q on %s", truncateRunes(k, 60), pageList(groups[k], 0)))
	}
	if len(keys) > 3 {
		parts = append(parts, fmt.Sprintf("and %d more", len(keys)-3))
	}
	return strings.Join(parts, "; ")
}

// truncateRunes shortens s to n runes.
func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// canonicalMismatch finds canonical links pointing to a different host. The
// www/non-www twin of the target is accepted (that is what canonicals are for).
func canonicalMismatch(t *scanner.Target, s *site, preview bool) (scanner.Finding, bool) {
	host := strings.ToLower(t.URL.Hostname())
	twin := strings.TrimPrefix(host, "www.")
	var pages, targets []string
	worst := scanner.SeverityMedium
	for _, sp := range s.pages {
		for _, l := range sp.page.linkRel("canonical") {
			cu, ok := sp.page.resolve(l.attr("href"))
			if !ok {
				continue
			}
			ch := strings.ToLower(cu.Hostname())
			if ch == host || strings.TrimPrefix(ch, "www.") == twin {
				continue
			}
			pages = append(pages, sp.resp.URL)
			targets = append(targets, cu.Host)
			if isLocalHost(ch) || isStagingHost(ch) {
				worst = scanner.SeverityHigh
			}
			break
		}
	}
	if len(pages) == 0 {
		return scanner.Finding{}, false
	}
	f := siteFinding(ruleCanonical, t, pages, fmt.Sprintf("canonical points to %s on %s", targets[0], pageList(pages, len(s.pages))), "")
	f.Severity = worst
	if preview {
		f.Severity = scanner.SeverityInfo
	}
	return f, true
}

// sitemapInvalid reports sitemap entries the crawl found broken, redirected
// or noindex.
func sitemapInvalid(t *scanner.Target, s *site) (scanner.Finding, bool) {
	listed := make(map[string]bool, len(s.sitemap))
	for _, u := range s.sitemap {
		listed[u] = true
	}
	var bad []string
	for _, u := range s.sitemap {
		if st, ok := s.status[u]; ok && st != 200 {
			bad = append(bad, fmt.Sprintf("%s (%d)", shortURL(u), st))
		}
	}
	for _, sp := range s.pages {
		if !listed[sp.url] {
			continue
		}
		if sp.resp.URL != sp.url {
			bad = append(bad, shortURL(sp.url)+" (redirects)")
		} else if r, ok := sp.page.meta("robots"); ok && strings.Contains(strings.ToLower(r), "noindex") {
			bad = append(bad, shortURL(sp.url)+" (noindex)")
		}
	}
	if len(bad) == 0 {
		return scanner.Finding{}, false
	}
	return siteFinding(ruleSitemapInvalid, t, nil, fmt.Sprintf("%d sitemap URL(s): %s", len(bad), joinLimited(bad, 5)), ""), true
}

// robotsDisallowsAll reports whether the "User-agent: *" group disallows "/".
func robotsDisallowsAll(body string) bool {
	sc := bufio.NewScanner(strings.NewReader(body))
	inStarGroup, groupHasRules := false, false
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch key {
		case "user-agent":
			if groupHasRules { // a new group starts after rules
				inStarGroup, groupHasRules = false, false
			}
			if value == "*" {
				inStarGroup = true
			}
		case "disallow", "allow":
			groupHasRules = true
			if inStarGroup && key == "disallow" && value == "/" {
				return true
			}
		}
	}
	return false
}

// duplicateHost checks whether the www / non-www twin serves the site too.
func duplicateHost(ctx context.Context, t *scanner.Target, main *scanner.Response) (scanner.Finding, bool) {
	host := strings.ToLower(t.URL.Hostname())
	if isLocalHost(host) || strings.Count(host, ".") == 0 || isIPAddress(host) {
		return scanner.Finding{}, false
	}
	twin := "www." + host
	if strings.HasPrefix(host, "www.") {
		twin = strings.TrimPrefix(host, "www.")
	}
	twinURL := *t.URL
	twinURL.Host = strings.Replace(t.URL.Host, t.URL.Hostname(), twin, 1)
	twinURL.Path, twinURL.RawQuery = "/", ""
	resp, err := t.Do(ctx, scanner.Request{URL: twinURL.String(), NoRedirect: true, MaxBody: 64 << 10})
	if err != nil || resp.StatusCode != 200 {
		return scanner.Finding{}, false // no DNS record, a redirect or an error: all fine
	}
	// Only report when it really is the same site (same title).
	if parsePage(resp.URL, resp.Body).title != parsePage(main.URL, main.Body).title {
		return scanner.Finding{}, false
	}
	return scanner.NewFinding(ruleDuplicateHost, twinURL.String(),
		fmt.Sprintf("%s and %s both return 200 without redirecting to one of them", host, twin), ""), true
}

var ruleClientRendered = scanner.Rule{
	ID: "seo.client-rendered", Title: "Content only appears after JavaScript runs", Severity: scanner.SeverityMedium,
	Description: "The HTML the server sends is an almost empty app shell; text and links are built in the browser by JavaScript. Google renders JavaScript (with a delay), but link previews, many search engines and the AI crawlers behind ChatGPT, Claude and Perplexity read the HTML as served and see an empty page.",
	Remediation: "Render pages on the server or at build time: Next.js / Nuxt / SvelteKit / Remix / Astro with SSR or static generation, or a pre-rendering step for a Vite / Create React App single-page app. At least server-render the title, description, Open Graph tags and main text of public pages.",
	References:  []string{"https://developers.google.com/search/docs/crawling-indexing/javascript/javascript-seo-basics"},
}

var appShellPattern = regexp.MustCompile(`(?i)<(?:div|main)[^>]+id\s*=\s*["']?(?:root|app|__next|__nuxt|svelte|q-app|main-app)["'\s>]|<app-root\b|data-reactroot`)

// clientRendered compares the start page as served with the rendered DOM
// (or, without a browser, recognises an empty app shell).
func clientRendered(pageURL string, raw *page, s *site) (scanner.Finding, bool) {
	rawText := len(strings.Fields(raw.text()))
	rawLinks := len(raw.find("a"))
	if rawText > 40 {
		return scanner.Finding{}, false // real content in the HTML
	}
	if len(s.pages) > 0 && s.pages[0].rendered != nil {
		rendered := s.pages[0].page
		words := len(strings.Fields(rendered.text()))
		links := len(rendered.find("a"))
		if words < 80 || words < rawText*3 {
			return scanner.Finding{}, false
		}
		f := scanner.NewFinding(ruleClientRendered, pageURL, fmt.Sprintf(
			"the HTML has %d word(s) and %d link(s); after JavaScript runs the page has %d words and %d links", rawText, rawLinks, words, links), "")
		if u, err := url.Parse(pageURL); err == nil && appHostLabels[strings.SplitN(strings.ToLower(u.Hostname()), ".", 2)[0]] {
			f.Severity = scanner.SeverityInfo
			f.Evidence += " (fine for a logged-in app; make sure public pages are server-rendered)"
		}
		return f, true
	}
	if appShellPattern.MatchString(raw.stripped) && len(raw.find("script")) > 0 {
		f := scanner.NewFinding(ruleClientRendered, pageURL, fmt.Sprintf(
			"the HTML is an empty app shell (%d word(s), %d link(s)); run with Chrome or Edge installed to confirm with a real render", rawText, rawLinks), "")
		f.Severity = scanner.SeverityInfo // a guess without a render
		return f, true
	}
	return scanner.Finding{}, false
}

// appHostLabels mark logged-in applications, where client-side rendering is
// normal and search engines don't matter.
var appHostLabels = map[string]bool{"app": true, "dashboard": true, "admin": true, "portal": true, "console": true, "my": true, "panel": true, "account": true}
