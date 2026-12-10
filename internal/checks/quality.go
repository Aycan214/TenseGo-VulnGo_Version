package checks

import (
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
	ruleBrokenLink = scanner.Rule{
		ID: "quality.broken-link", Title: "Page links to pages that don't exist", Severity: scanner.SeverityLow,
		Description: "Links on the page lead to 404 or server error pages. Visitors hit dead ends and search engines see a poorly maintained site.",
		Remediation: "Fix or remove the links, or add redirects from old URLs to their new location.",
	}
	ruleBrokenAsset = scanner.Rule{
		ID: "quality.broken-asset", Title: "Page loads files that fail", Severity: scanner.SeverityMedium,
		Description: "Scripts, stylesheets or images referenced by the page return an error, so parts of the page are missing, unstyled or not working.",
		Remediation: "Check the build output and deployment: the referenced files must be uploaded with the same paths (watch out for hashed file names and base paths).",
	}
	ruleMixedContent = scanner.Rule{
		ID: "quality.mixed-content", Title: "HTTPS page loads resources over HTTP", Severity: scanner.SeverityMedium,
		CWE: "CWE-319", OWASP: owaspA02,
		Description: "The page is served over HTTPS but references http:// resources. Browsers block insecure scripts, frames and stylesheets (breaking the page) and warn about insecure images.",
		Remediation: "Load every resource over https:// (or use protocol-relative/relative URLs), and consider `Content-Security-Policy: upgrade-insecure-requests`.",
	}
	ruleDevReference = scanner.Rule{
		ID: "quality.dev-reference", Title: "Production code points to a local or staging server", Severity: scanner.SeverityMedium,
		Description: "The page or its JavaScript contains URLs of localhost or a staging environment, typically an API base URL baked in at build time. Those calls fail for real visitors or send their data to the wrong environment.",
		Remediation: "Configure environment-specific URLs at build/deploy time (e.g. VITE_API_URL / NEXT_PUBLIC_API_URL in the production environment) and rebuild.",
	}
	rulePlaceholder = scanner.Rule{
		ID: "quality.placeholder-text", Title: "Placeholder text left on the page", Severity: scanner.SeverityLow,
		Description: "The page still contains \"lorem ipsum\" filler text from the design or template phase.",
		Remediation: "Replace placeholder text with real content before launch.",
	}
)

const (
	maxLinks  = 40
	maxImages = 20
)

var (
	absURLPattern   = regexp.MustCompile(`(?i)\bhttps?://([a-z0-9-]+(?:\.[a-z0-9-]+)*)(:\d{2,5})?`)
	placeholderText = regexp.MustCompile(`(?i)lorem ipsum`)
	// GET is supposed to be safe, but some apps log out or delete on a link.
	unsafeLinkPattern = regexp.MustCompile(`(?i)log-?out|sign-?out|delete|remove|destroy|unsubscribe|cancel`)
)

type qualityCheck struct{}

// Quality looks for broken links, broken assets and content that should not ship.
func Quality() scanner.Check { return qualityCheck{} }

func (qualityCheck) ID() string                 { return "quality" }
func (qualityCheck) Name() string               { return "Content & links" }
func (qualityCheck) Category() scanner.Category { return scanner.CategoryQuality }
func (qualityCheck) Description() string {
	return "Broken links and assets, mixed content, localhost/staging URLs in production code, placeholder text"
}
func (qualityCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleBrokenLink, ruleBrokenAsset, ruleMixedContent, ruleDevReference, rulePlaceholder}
}

func (qualityCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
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
	var findings []scanner.Finding
	total := len(s.pages)

	// Broken assets: the start page's scripts and stylesheets (shared cache
	// with other checks) and images on every crawled page.
	var brokenAssets []string
	firstBroken := ""
	noteBroken := func(u string, status int) {
		if firstBroken == "" {
			firstBroken = u
		}
		brokenAssets = append(brokenAssets, fmt.Sprintf("%s (%d)", shortURL(u), status))
	}
	for _, u := range p.scripts() {
		if resp, err := t.Fetch(ctx, u, maxScriptBytes); err == nil && resp.StatusCode >= 400 {
			noteBroken(u, resp.StatusCode)
		}
	}
	for _, u := range p.filterSameSite(p.stylesheets(), 10) {
		if resp, err := t.Fetch(ctx, u, assetMaxBody); err == nil && resp.StatusCode >= 400 {
			noteBroken(u, resp.StatusCode)
		}
	}
	var images []string
	seenImg := map[string]bool{}
	for _, sp := range s.pages {
		for _, u := range sp.page.filterSameSite(sp.page.refs("img", "src"), 0) {
			if !seenImg[u] && len(images) < maxImages*2 {
				seenImg[u] = true
				images = append(images, u)
			}
		}
	}
	for u, status := range statusOf(ctx, t, images) {
		if status >= 400 {
			noteBroken(u, status)
		}
	}
	if len(brokenAssets) > 0 {
		slices.Sort(brokenAssets)
		findings = append(findings, scanner.NewFinding(ruleBrokenAsset, firstBroken,
			fmt.Sprintf("%d file(s) failed: %s", len(brokenAssets), joinLimited(brokenAssets, 5)), ""))
	}

	// Broken links: statuses the crawl already saw, plus a small GET for linked
	// pages and files it did not visit.
	status := make(map[string]int, len(s.status))
	for u, st := range s.status {
		status[u] = st
	}
	var unchecked []string
	for _, u := range s.unvisited {
		if _, linked := s.linkedFrom[u]; linked && len(unchecked) < maxLinks {
			unchecked = append(unchecked, u)
		}
	}
	for u, st := range statusOf(ctx, t, unchecked) {
		status[u] = st
	}
	var broken []string
	checked := 0
	for u, from := range s.linkedFrom {
		st, ok := status[u]
		if !ok {
			continue
		}
		checked++
		if st == 404 || st == 410 || st >= 500 {
			broken = append(broken, fmt.Sprintf("%s (%d, linked from %s)", shortURL(u), st, shortURL(from)))
		}
	}
	if len(broken) > 0 {
		slices.Sort(broken)
		findings = append(findings, siteFinding(ruleBrokenLink, t, []string{main.URL},
			fmt.Sprintf("%d of %d checked link(s) are broken: %s", len(broken), checked, joinLimited(broken, 5)), ""))
	}

	findings = append(findings, mixedContent(t, s)...)

	// Localhost / staging URLs in pages and their JavaScript.
	if !isPreviewHost(t.URL.Hostname()) {
		var sources []asset
		var scripts []string
		seenScript := map[string]bool{}
		for _, sp := range s.pages {
			sources = append(sources, asset{url: sp.resp.URL, resp: sp.resp})
			for _, u := range sp.page.scripts() {
				if !seenScript[u] && len(scripts) < maxScripts {
					seenScript[u] = true
					scripts = append(scripts, u)
				}
			}
		}
		pagesCount := len(sources)
		sources = append(sources, fetchAll(ctx, t, scripts, maxScriptBytes)...)
		if refs := devReferences(sources, pagesCount, strings.ToLower(t.URL.Hostname())); len(refs) > 0 {
			findings = append(findings, siteFinding(ruleDevReference, t, []string{main.URL}, "found "+joinLimited(refs, 4), ""))
		}
	}

	var placeholder []string
	for _, sp := range s.pages {
		if placeholderText.MatchString(sp.page.text()) {
			placeholder = append(placeholder, sp.resp.URL)
		}
	}
	if len(placeholder) > 0 {
		findings = append(findings, siteFinding(rulePlaceholder, t, placeholder, `"lorem ipsum" on `+pageList(placeholder, total), ""))
	}
	return findings, ctx.Err()
}

// statusOf GETs each URL (small body) and returns its status code.
func statusOf(ctx context.Context, t *scanner.Target, urls []string) map[string]int {
	out := make(map[string]int, len(urls))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, u := range urls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := t.Do(ctx, scanner.Request{URL: u, MaxBody: 1 << 10})
			if err != nil {
				return
			}
			mu.Lock()
			out[u] = resp.StatusCode
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// mixedContent reports http:// resources on HTTPS pages: scripts, styles and
// frames (blocked by browsers) separately from images and media.
func mixedContent(t *scanner.Target, s *site) []scanner.Finding {
	var active, passive, activePages, passivePages []string
	seen := map[string]bool{}
	for _, sp := range s.pages {
		p := sp.page
		if p.url == nil || p.url.Scheme != "https" {
			continue
		}
		collect := func(us []*url.URL, into, pages *[]string) {
			hit := false
			for _, u := range us {
				if u.Scheme == "http" && !seen[u.String()] {
					seen[u.String()] = true
					*into = append(*into, u.String())
					hit = true
				}
			}
			if hit {
				*pages = append(*pages, sp.resp.URL)
			}
		}
		var a []*url.URL
		a = append(a, p.refs("script", "src")...)
		a = append(a, p.refs("iframe", "src")...)
		a = append(a, p.refs("embed", "src")...)
		a = append(a, p.stylesheets()...)
		collect(a, &active, &activePages)
		var m []*url.URL
		for _, tag := range []string{"img", "video", "audio", "source"} {
			m = append(m, p.refs(tag, "src")...)
		}
		collect(m, &passive, &passivePages)
	}
	var out []scanner.Finding
	if len(active) > 0 {
		out = append(out, siteFinding(ruleMixedContent, t, activePages,
			fmt.Sprintf("%d script/style/frame URL(s) over HTTP (browsers block them): %s", len(active), joinLimited(active, 3)), "active"))
	}
	if len(passive) > 0 {
		f := siteFinding(ruleMixedContent, t, passivePages,
			fmt.Sprintf("%d image/media URL(s) over HTTP: %s", len(passive), joinLimited(passive, 3)), "passive")
		f.Severity = scanner.SeverityLow
		out = append(out, f)
	}
	return out
}

// devReferences finds localhost and staging URLs. In JavaScript, a localhost
// URL must carry a port: libraries commonly use "http://localhost" as a dummy
// base for new URL(), while leaked dev API URLs look like localhost:3000.
func devReferences(sources []asset, pages int, targetHost string) []string {
	seen := make(map[string]bool)
	var out []string
	for i, src := range sources {
		isScript := i >= pages // the first `pages` sources are HTML documents
		for _, m := range absURLPattern.FindAllStringSubmatch(string(src.resp.Body), 200) {
			host, port := strings.ToLower(m[1]), m[2]
			ref := host + port
			switch {
			case host == targetHost || seen[ref]:
				continue
			case host == "localhost" || host == "127.0.0.1" || host == "0.0.0.0":
				if isScript && port == "" {
					continue
				}
			case isStagingHost(host):
			default:
				continue
			}
			seen[ref] = true
			out = append(out, fmt.Sprintf("%s in %s", ref, shortURL(src.url)))
		}
	}
	slices.Sort(out)
	return out
}
