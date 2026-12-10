package checks

import (
	"bufio"
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleCanonicalBroken = scanner.Rule{
		ID: "indexing.canonical-broken", Title: "Canonical URL points to a missing or redirecting page", Severity: scanner.SeverityMedium,
		Description: "A page's canonical tag names a URL that returns an error or redirects. Search engines then ignore the canonical, or worse, drop the page in favour of an address that doesn't work.",
		Remediation: "Point every canonical tag at the final, working (200) URL of the page, usually the page's own clean address.",
		References:  []string{"https://developers.google.com/search/docs/crawling-indexing/consolidate-duplicate-urls"},
	}
	ruleOrphanPages = scanner.Rule{
		ID: "indexing.orphan-pages", Title: "Pages in the sitemap that no page links to", Severity: scanner.SeverityLow,
		Description: "These sitemap URLs are not linked from any crawled page. Orphan pages get little search visibility and are often forgotten old or test pages.",
		Remediation: "Link pages you want found from your navigation or related pages; remove retired pages from the sitemap (and redirect them).",
	}
	ruleRobotsAssets = scanner.Rule{
		ID: "indexing.robots-blocks-assets", Title: "robots.txt blocks CSS or JavaScript", Severity: scanner.SeverityMedium,
		Description: "Google renders pages like a browser. If robots.txt disallows the CSS or JavaScript files, Google sees a broken page and may rank it lower or not understand its content.",
		Remediation: "Remove the Disallow rules that match your CSS/JS (often `/wp-includes/`, `/assets/` or `/static/`), or add explicit `Allow:` rules for them.",
		References:  []string{"https://developers.google.com/search/docs/crawling-indexing/robots/robots_txt"},
	}
	ruleInternalRedirects = scanner.Rule{
		ID: "indexing.internal-redirects", Title: "Internal links point to redirects", Severity: scanner.SeverityLow,
		Description: "Links between your own pages go through a redirect (old URLs, http:// instead of https://, missing trailing slash). Every redirect slows visitors down and wastes crawl budget.",
		Remediation: "Update the links to point straight at the final URL shown in the evidence.",
	}
	ruleDuplicateVariants = scanner.Rule{
		ID: "indexing.duplicate-variants", Title: "The same page answers at several URLs", Severity: scanner.SeverityLow,
		Description: "Variants of a page URL (with or without a trailing slash, different letter case, `/index.html`) return the same page with 200 instead of redirecting, and without a canonical tag. Search engines may index duplicates and split ranking signals between them.",
		Remediation: "Redirect variants with 301 to one preferred form, or at least add a canonical tag pointing at the preferred URL.",
		References:  []string{"https://developers.google.com/search/docs/crawling-indexing/consolidate-duplicate-urls"},
	}
	ruleURLStructure = scanner.Rule{
		ID: "indexing.url-structure", Title: "URLs that are hard to read or share", Severity: scanner.SeverityInfo,
		Description: "Some page URLs use upper-case letters, underscores, many query parameters or are very long. Readable, lower-case, hyphenated URLs are easier to share and avoid duplicate-URL problems.",
		Remediation: "Use short, lower-case paths with hyphens (e.g. `/blog/launch-checklist`) and keep tracking parameters out of internal links.",
	}
	ruleThinContent = scanner.Rule{
		ID: "indexing.thin-content", Title: "Pages with very little text", Severity: scanner.SeverityInfo,
		Description: "These pages have under 150 words of visible text. Thin pages rarely rank and can make a whole site look low-quality; sometimes they are unfinished pages.",
		Remediation: "Add useful content to pages that should rank, or mark utility pages (login, cart, thank-you) `noindex`.",
	}
	ruleLLMsTxt = scanner.Rule{
		ID: "indexing.llms-txt", Title: "No llms.txt file", Severity: scanner.SeverityInfo,
		Description: "llms.txt is an emerging, optional convention: a short Markdown summary of the site and links to its key pages for AI assistants. It is not an official standard and search engines don't require it.",
		Remediation: "Optionally publish `/llms.txt` with a one-paragraph description of the site and links to your most important pages.",
		References:  []string{"https://llmstxt.org/"},
	}
	ruleSearchConsole = scanner.Rule{
		ID: "indexing.search-console", Title: "No sign of Google Search Console verification", Severity: scanner.SeverityInfo,
		Description: "No google-site-verification meta tag or DNS TXT record was found. Without Search Console you don't see indexing errors, search queries or penalties after launch. (Verification by HTML file or through Google Analytics is not visible from the outside.)",
		Remediation: "Verify the domain in Google Search Console (DNS TXT record is best) and submit your sitemap; do the same in Bing Webmaster Tools.",
		References:  []string{"https://search.google.com/search-console/about"},
	}
	ruleAnalyticsMissing = scanner.Rule{
		ID: "indexing.analytics-missing", Title: "No analytics found", Severity: scanner.SeverityInfo,
		Description: "No web analytics was found on the crawled pages, so after launch you won't know how many people visit, where they come from or where they drop off.",
		Remediation: "Add analytics before launch: privacy-friendly tools (Plausible, Fathom, Matomo, Umami, Cloudflare Web Analytics) or Google Analytics with a consent banner.",
	}
)

var (
	analyticsPattern   = regexp.MustCompile(`(?i)googletagmanager\.com|google-analytics\.com|plausible\.io|usefathom\.com|cdn\.usefathom|matomo|piwik|umami|static\.cloudflareinsights\.com|/_vercel/insights|va\.vercel-scripts\.com|mc\.yandex|clarity\.ms|static\.hotjar\.com|cdn\.segment\.com|posthog|mixpanel|simpleanalytics|pirsch\.io`)
	sessionInURL       = regexp.MustCompile(`(?i)(?:jsessionid|phpsessid|sessionid|sid)=`)
	upperInPath        = regexp.MustCompile(`[A-Z]`)
	maxCanonicalChecks = 20
)

type indexingCheck struct{}

// Indexing looks for problems that keep pages out of search results or split
// their ranking: canonical targets, orphan pages, robots rules for assets,
// internal redirects, duplicate URL variants, URL structure and thin pages.
func Indexing() scanner.Check { return indexingCheck{} }

func (indexingCheck) ID() string                 { return "indexing" }
func (indexingCheck) Name() string               { return "Indexing & site structure" }
func (indexingCheck) Category() scanner.Category { return scanner.CategorySEO }
func (indexingCheck) Description() string {
	return "Canonical targets, orphan sitemap pages, robots.txt blocking CSS/JS, internal links to redirects, duplicate URL variants, URL structure, thin pages, llms.txt, Search Console and analytics"
}
func (indexingCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleCanonicalBroken, ruleOrphanPages, ruleRobotsAssets, ruleInternalRedirects, ruleDuplicateVariants,
		ruleURLStructure, ruleThinContent, ruleLLMsTxt, ruleSearchConsole, ruleAnalyticsMissing}
}

func (indexingCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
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
	total := len(s.pages)
	var findings []scanner.Finding
	add := func(f scanner.Finding, ok bool) {
		if ok {
			findings = append(findings, f)
		}
	}
	add(canonicalTargets(ctx, t, s))
	add(orphanPages(t, s))
	add(robotsBlocksAssets(ctx, t, s))
	add(internalRedirects(t, s, total))
	add(duplicateVariants(ctx, t, s))
	add(urlStructure(t, s, total))
	add(thinContent(t, s, total))

	if r, err := t.Do(ctx, scanner.Request{URL: "/llms.txt", MaxBody: 4 << 10}); err == nil && (r.StatusCode != 200 || r.IsHTML()) && ctx.Err() == nil {
		findings = append(findings, scanner.NewFinding(ruleLLMsTxt, t.Resolve("/llms.txt"), "GET /llms.txt did not return a text file", ""))
	}
	if f, ok := searchConsole(ctx, t, s); ok {
		findings = append(findings, f)
	}
	analytics := false
	for _, sp := range s.pages {
		if analyticsPattern.MatchString(sp.page.raw + requestURLs(sp)) {
			analytics = true
			break
		}
	}
	if !analytics {
		findings = append(findings, scanner.NewFinding(ruleAnalyticsMissing, main.URL, fmt.Sprintf("no analytics script or request on %d crawled page(s)", total), ""))
	}
	return findings, ctx.Err()
}

// canonicalTargets checks that same-site canonical URLs answer 200 directly.
func canonicalTargets(ctx context.Context, t *scanner.Target, s *site) (scanner.Finding, bool) {
	from := map[string]string{} // canonical -> first page using it
	var order []string
	for _, sp := range s.pages {
		for _, l := range sp.raw.linkRel("canonical") {
			u, ok := sp.raw.resolve(l.attr("href"))
			if !ok || !strings.EqualFold(u.Host, t.URL.Host) {
				continue // other hosts are reported by seo.canonical-mismatch
			}
			c := normalizeURL(u)
			if c == normalizeURL(mustURL(sp.resp.URL)) {
				continue // self-canonical, and the page itself loaded
			}
			if _, seen := from[c]; !seen && len(order) < maxCanonicalChecks {
				from[c] = sp.resp.URL
				order = append(order, c)
			}
		}
	}
	type result struct {
		url    string
		status int
	}
	results := make([]result, len(order))
	var wg sync.WaitGroup
	for i, c := range order {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, err := t.Do(ctx, scanner.Request{URL: c, NoRedirect: true, MaxBody: 1 << 10}); err == nil {
				results[i] = result{c, r.StatusCode}
			}
		}()
	}
	wg.Wait()
	var bad, pages []string
	worst := scanner.SeverityLow
	for _, r := range results {
		switch {
		case r.status >= 400:
			worst = scanner.SeverityMedium
		case r.status >= 300:
		default:
			continue
		}
		bad = append(bad, fmt.Sprintf("%s → %s (%d)", shortURL(from[r.url]), shortURL(r.url), r.status))
		pages = appendOnce(pages, from[r.url])
	}
	if len(bad) == 0 {
		return scanner.Finding{}, false
	}
	f := siteFinding(ruleCanonicalBroken, t, pages, fmt.Sprintf("%d canonical tag(s): %s", len(bad), joinLimited(bad, 4)), "")
	f.Severity = worst
	return f, true
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		return &url.URL{}
	}
	return u
}

// orphanPages lists sitemap URLs no crawled page links to. Only a complete
// crawl can prove a page is not linked.
func orphanPages(t *scanner.Target, s *site) (scanner.Finding, bool) {
	if s.truncated || len(s.sitemap) == 0 {
		return scanner.Finding{}, false
	}
	start := ""
	if len(s.pages) > 0 {
		start = normalizeURL(mustURL(s.pages[0].resp.URL))
	}
	var orphans []string
	for _, u := range s.sitemap {
		if st, fetched := s.status[u]; u == start || (fetched && st != 200) { // failing URLs: seo.sitemap-invalid-url
			continue
		}
		if _, linked := s.linkedFrom[u]; !linked {
			orphans = append(orphans, shortURL(u))
		}
	}
	if len(orphans) == 0 {
		return scanner.Finding{}, false
	}
	return siteFinding(ruleOrphanPages, t, nil, fmt.Sprintf("%d of %d sitemap URL(s) are not linked from any of the %d crawled page(s): %s",
		len(orphans), len(s.sitemap), len(s.pages), joinLimited(orphans, 5)), ""), true
}

// robotsBlocksAssets tests the site's CSS and JavaScript URLs against the
// robots.txt rules that apply to Googlebot.
func robotsBlocksAssets(ctx context.Context, t *scanner.Target, s *site) (scanner.Finding, bool) {
	r, err := t.Fetch(ctx, t.Resolve("/robots.txt"), robotsMaxBody)
	if err != nil || r.StatusCode != 200 || r.IsHTML() {
		return scanner.Finding{}, false
	}
	if robotsDisallowsAll(string(r.Body)) {
		return scanner.Finding{}, false // reported as seo.robots-disallow-all
	}
	rules := robotsGroup(string(r.Body), "googlebot")
	if len(rules) == 0 {
		return scanner.Finding{}, false
	}
	var blocked []string
	seen := map[string]bool{}
	for _, sp := range s.pages {
		var assets []*url.URL
		assets = append(assets, sp.raw.refs("script", "src")...)
		for _, l := range sp.raw.linkRel("stylesheet") {
			if u, ok := sp.raw.resolve(l.attr("href")); ok {
				assets = append(assets, u)
			}
		}
		for _, u := range assets {
			if !strings.EqualFold(u.Host, t.URL.Host) || seen[u.String()] {
				continue
			}
			seen[u.String()] = true
			if !robotsAllowed(rules, u.RequestURI()) {
				blocked = append(blocked, u.Path)
			}
		}
	}
	if len(blocked) == 0 {
		return scanner.Finding{}, false
	}
	return scanner.NewFinding(ruleRobotsAssets, r.URL, fmt.Sprintf("%d CSS/JS file(s) disallowed for Googlebot: %s", len(blocked), joinLimited(blocked, 4)), ""), true
}

type robotsRule struct {
	allow   bool
	pattern string
}

// robotsGroup returns the rules of the most specific user-agent group for
// agent (falling back to "*"), following Google's robots.txt rules.
func robotsGroup(body, agent string) []robotsRule {
	groups := map[string][]robotsRule{}
	var current []string
	inRules := false
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value)
		switch key {
		case "user-agent":
			if inRules {
				current, inRules = nil, false
			}
			current = append(current, strings.ToLower(value))
		case "allow", "disallow":
			inRules = true
			if value == "" {
				continue // an empty Disallow allows everything
			}
			for _, ua := range current {
				groups[ua] = append(groups[ua], robotsRule{allow: key == "allow", pattern: value})
			}
		}
	}
	if g, ok := groups[agent]; ok {
		return g
	}
	return groups["*"]
}

// robotsAllowed applies the longest matching rule; Allow wins a tie.
func robotsAllowed(rules []robotsRule, path string) bool {
	best, allowed := -1, true
	for _, r := range rules {
		if robotsMatch(r.pattern, path) {
			n := len(r.pattern)
			if n > best || (n == best && r.allow) {
				best, allowed = n, r.allow
			}
		}
	}
	return allowed
}

// robotsMatch matches a robots.txt path pattern: "*" is any text and a final
// "$" anchors the end; otherwise the pattern is a prefix.
func robotsMatch(pattern, path string) bool {
	anchored := strings.HasSuffix(pattern, "$")
	expr := "^" + strings.ReplaceAll(regexp.QuoteMeta(strings.TrimSuffix(pattern, "$")), `\*`, ".*")
	if anchored {
		expr += "$"
	}
	ok, err := regexp.MatchString(expr, path)
	return err == nil && ok
}

// internalRedirects lists links between the site's own pages that redirect.
func internalRedirects(t *scanner.Target, s *site, total int) (scanner.Finding, bool) {
	var items, pages []string
	keys := make([]string, 0, len(s.redirects))
	for k := range s.redirects {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, from := range keys {
		page, linked := s.linkedFrom[from]
		if !linked {
			continue // reached through the sitemap, not a link
		}
		items = append(items, fmt.Sprintf("%s → %s (linked from %s)", shortOrFull(from, t), shortOrFull(s.redirects[from], t), shortURL(page)))
		pages = appendOnce(pages, page)
	}
	if len(items) == 0 {
		return scanner.Finding{}, false
	}
	return siteFinding(ruleInternalRedirects, t, pages, fmt.Sprintf("%d link(s) on %s redirect: %s", len(items), pageList(pages, total), joinLimited(items, 4)), ""), true
}

// shortOrFull shows a path for URLs on the target and the full URL otherwise
// (so http:// vs https:// redirects stay visible).
func shortOrFull(raw string, t *scanner.Target) string {
	u, err := url.Parse(raw)
	if err == nil && u.Scheme == t.URL.Scheme && strings.EqualFold(u.Host, t.URL.Host) {
		return shortURL(raw)
	}
	return raw
}

// duplicateVariants requests variants of crawled URLs and reports those that
// answer 200 with the page instead of redirecting.
func duplicateVariants(ctx context.Context, t *scanner.Target, s *site) (scanner.Finding, bool) {
	if len(s.pages) == 0 {
		return scanner.Finding{}, false
	}
	notFound, _ := t.NotFound(ctx)
	type variant struct{ base, url, kind string }
	var variants []variant
	start := mustURL(s.pages[0].resp.URL)
	for _, suffix := range []string{"index.html", "index.php"} {
		v := *start
		v.Path = strings.TrimSuffix(start.Path, "/") + "/" + suffix
		variants = append(variants, variant{s.pages[0].resp.URL, v.String(), "/" + suffix})
	}
	for _, sp := range s.pages[1:] {
		u := mustURL(sp.resp.URL)
		if u.Path == "" || u.Path == "/" || fileExtPattern.MatchString(u.Path) {
			continue
		}
		slash := *u
		if strings.HasSuffix(u.Path, "/") {
			slash.Path = strings.TrimSuffix(u.Path, "/")
		} else {
			slash.Path = u.Path + "/"
		}
		upper := *u
		upper.Path = strings.ToUpper(u.Path)
		variants = append(variants, variant{sp.resp.URL, slash.String(), "trailing slash"}, variant{sp.resp.URL, upper.String(), "letter case"})
		break // one inner page shows how the server behaves
	}
	var dups []string
	for _, v := range variants {
		r, err := t.Do(ctx, scanner.Request{URL: v.url, NoRedirect: true, MaxBody: pageMaxBody})
		if err != nil || r.StatusCode != 200 || !r.IsHTML() || isSoft404(r, notFound) {
			continue
		}
		vp := parsePage(r.URL, r.Body)
		canonical := false
		for _, l := range vp.linkRel("canonical") {
			if cu, ok := vp.resolve(l.attr("href")); ok && normalizeURL(cu) != normalizeURL(mustURL(v.url)) {
				canonical = true
			}
		}
		if !canonical {
			dups = append(dups, fmt.Sprintf("%s (%s of %s)", shortURL(v.url), v.kind, shortURL(v.base)))
		}
	}
	if len(dups) == 0 {
		return scanner.Finding{}, false
	}
	f := siteFinding(ruleDuplicateVariants, t, nil, fmt.Sprintf("%d variant URL(s) answer 200 without a redirect or canonical: %s", len(dups), strings.Join(dups, ", ")), "")
	if len(dups) > 1 {
		f.Severity = scanner.SeverityMedium
	}
	return f, true
}

func urlStructure(t *scanner.Target, s *site, total int) (scanner.Finding, bool) {
	var issues, pages []string
	for _, sp := range s.pages {
		u := mustURL(sp.resp.URL)
		var why []string
		if upperInPath.MatchString(u.Path) {
			why = append(why, "upper case")
		}
		if strings.Contains(u.Path, "_") {
			why = append(why, "underscores")
		}
		if len(sp.resp.URL) > 115 {
			why = append(why, fmt.Sprintf("%d characters", len(sp.resp.URL)))
		}
		if n := len(u.Query()); n > 2 {
			why = append(why, fmt.Sprintf("%d parameters", n))
		}
		if sessionInURL.MatchString(u.RawQuery + u.Path) {
			why = append(why, "session ID in the URL")
		}
		if len(why) > 0 {
			issues = append(issues, shortURL(sp.resp.URL)+" ("+strings.Join(why, ", ")+")")
			pages = append(pages, sp.resp.URL)
		}
	}
	if len(issues) == 0 {
		return scanner.Finding{}, false
	}
	return siteFinding(ruleURLStructure, t, pages, fmt.Sprintf("%d of %d page URL(s): %s", len(issues), total, joinLimited(issues, 4)), ""), true
}

func thinContent(t *scanner.Target, s *site, total int) (scanner.Finding, bool) {
	var thin []string
	for _, sp := range s.pages {
		if words := len(strings.Fields(sp.page.text())); words < 150 {
			thin = append(thin, sp.resp.URL)
		}
	}
	if len(thin) == 0 {
		return scanner.Finding{}, false
	}
	return siteFinding(ruleThinContent, t, thin, "under 150 words of text on "+pageList(thin, total), ""), true
}

// searchConsole looks for a Google verification meta tag or DNS TXT record.
func searchConsole(ctx context.Context, t *scanner.Target, s *site) (scanner.Finding, bool) {
	host := strings.ToLower(t.URL.Hostname())
	if isLocalHost(host) || isIPAddress(host) || platformSuffix(host) != "" {
		return scanner.Finding{}, false // only meaningful for the real domain
	}
	for _, sp := range s.pages {
		if _, ok := sp.raw.meta("google-site-verification"); ok {
			return scanner.Finding{}, false
		}
	}
	domain := registrableDomain(host)
	txt, err := resolver.LookupTXT(ctx, domain)
	if err != nil && !isNotFound(err) {
		return scanner.Finding{}, false // can't tell
	}
	for _, r := range txt {
		if strings.HasPrefix(strings.TrimSpace(r), "google-site-verification=") {
			return scanner.Finding{}, false
		}
	}
	return scanner.NewFinding(ruleSearchConsole, "dns://"+domain+"/", "no google-site-verification meta tag on the crawled pages and no TXT record on "+domain, ""), true
}
