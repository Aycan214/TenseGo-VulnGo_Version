package checks

import (
	"context"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/Errtu0/vulngo/internal/browser"
	"github.com/Errtu0/vulngo/internal/scanner"
)

// The crawl visits same-host HTML pages breadth-first, starting with the
// links on the start page and the URLs in the sitemap, until the page budget
// (--max-pages) is used up. It only sends GET requests, never follows links
// that look like they change state, and never leaves the start page's host.
// Several checks analyse the same crawl (scanner.Target.Memo).

const (
	pageMaxBody    = 2 << 20
	robotsMaxBody  = 64 << 10
	sitemapMaxBody = 1 << 20
	maxCrawlDepth  = 3
	maxSitemapURLs = 200
	crawlBatch     = 8
)

var (
	locPattern = regexp.MustCompile(`(?is)<loc>\s*(.*?)\s*</loc>`)
	// Links to these are files, not pages: their status is checked, but they
	// are not crawled.
	fileExtPattern = regexp.MustCompile(`(?i)\.(?:jpe?g|png|gif|webp|avif|svg|ico|bmp|tiff?|pdf|zip|gz|tgz|rar|7z|mp4|webm|mov|avi|mp3|wav|ogg|woff2?|ttf|eot|otf|css|js|mjs|map|json|xml|txt|csv|xlsx?|docx?|pptx?|odt|apk|exe|dmg|iso|msi)$`)
)

type sitePage struct {
	url  string // as requested
	resp *scanner.Response
	page *page // the rendered DOM when the page was rendered, else the HTML
	raw  *page // the HTML as served (what crawlers without JavaScript see)
	// rendered is the browser render, nil without a browser.
	rendered *browser.Page
	depth    int
}

type site struct {
	pages []sitePage // HTML pages analysed, start page first
	// status holds the status code of every URL fetched by the crawl.
	status map[string]int
	// linkedFrom maps each same-host link to the first page that links to it.
	linkedFrom map[string]string
	// unvisited lists linked pages and files the crawl did not fetch.
	unvisited []string
	// sitemap lists the same-host URLs found in the sitemap(s).
	sitemap      []string
	sitemapFound bool
	// redirects maps crawled URLs that redirected to where they ended up.
	redirects map[string]string
	// truncated is true when the page budget ran out before the crawl
	// visited every page it found.
	truncated bool
}

// siteCrawl returns the crawl of the target, running it on first use.
func siteCrawl(ctx context.Context, t *scanner.Target) (*site, error) {
	v, err := t.Memo("crawl", func() (any, error) { return crawl(ctx, t) })
	if err != nil {
		return nil, err
	}
	return v.(*site), nil
}

func normalizeURL(u *url.URL) string {
	c := *u
	c.Fragment, c.RawFragment = "", ""
	if c.Path == "" {
		c.Path = "/"
	}
	return c.String()
}

func crawl(ctx context.Context, t *scanner.Target) (*site, error) {
	main, err := t.Main(ctx)
	if err != nil {
		return nil, mainPageError(err)
	}
	s := &site{status: make(map[string]int), linkedFrom: make(map[string]string), redirects: make(map[string]string)}
	if !main.IsHTML() {
		return s, nil
	}
	startURL, err := url.Parse(main.URL)
	if err != nil {
		return s, nil
	}
	host := strings.ToLower(startURL.Host)
	start := normalizeURL(startURL)
	s.status[start] = main.StatusCode

	type item struct {
		url   string
		depth int
	}
	var queue []item
	var files []string
	queued := map[string]bool{start: true}
	isPage := map[string]bool{}

	addPage := func(requested string, resp *scanner.Response, depth int, rendered *browser.Page) {
		raw := parsePage(resp.URL, resp.Body)
		p := raw
		if rendered != nil {
			p = parsePage(resp.URL, []byte(rendered.HTML))
		}
		s.pages = append(s.pages, sitePage{url: requested, resp: resp, page: p, raw: raw, rendered: rendered, depth: depth})
		for _, u := range p.refs("a", "href") {
			if strings.ToLower(u.Host) != host || unsafeLinkPattern.MatchString(u.String()) {
				continue
			}
			n := normalizeURL(u)
			if _, seen := s.linkedFrom[n]; !seen {
				s.linkedFrom[n] = requested
			}
			if queued[n] {
				continue
			}
			queued[n] = true
			if fileExtPattern.MatchString(u.Path) {
				files = append(files, n)
			} else if depth+1 <= maxCrawlDepth {
				queue = append(queue, item{n, depth + 1})
			}
		}
	}
	isPage[start] = true
	renderBudget := t.BrowserPages()
	addPage(start, main, 0, renderForCrawl(ctx, t, host, []string{main.URL}, &renderBudget)[0])

	s.sitemap, s.sitemapFound = sitemapURLs(ctx, t, host)
	for _, u := range s.sitemap {
		if !queued[u] {
			queued[u] = true
			queue = append(queue, item{u, 1})
		}
	}

	budget := t.MaxPages()
	fetches := 0
	for len(queue) > 0 && len(s.pages) < budget && fetches < budget*3 && ctx.Err() == nil {
		n := min(len(queue), crawlBatch, budget-len(s.pages))
		batch := queue[:n]
		queue = queue[n:]
		fetches += n

		resps := make([]*scanner.Response, n)
		var wg sync.WaitGroup
		for i, it := range batch {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if r, err := t.Fetch(ctx, it.url, pageMaxBody); err == nil {
					resps[i] = r
				}
			}()
		}
		wg.Wait()

		type accepted struct {
			requested string
			resp      *scanner.Response
			depth     int
		}
		var pages []accepted
		for i, it := range batch {
			r := resps[i]
			if r == nil {
				continue
			}
			s.status[it.url] = r.StatusCode
			if fu, err := url.Parse(r.URL); err == nil && normalizeURL(fu) != it.url {
				s.redirects[it.url] = r.URL
			}
			if r.StatusCode != 200 || !r.IsHTML() || len(s.pages)+len(pages) >= budget {
				continue
			}
			final, err := url.Parse(r.URL)
			if err != nil || strings.ToLower(final.Host) != host || isPage[normalizeURL(final)] {
				continue // redirected off-site or to a page already analysed
			}
			isPage[normalizeURL(final)] = true
			pages = append(pages, accepted{it.url, r, it.depth})
		}
		urls := make([]string, len(pages))
		for i, p := range pages {
			urls[i] = p.resp.URL
		}
		rendered := renderForCrawl(ctx, t, host, urls, &renderBudget)
		for i, p := range pages {
			addPage(p.requested, p.resp, p.depth, rendered[i])
		}
	}
	s.truncated = len(queue) > 0
	for _, it := range queue {
		s.unvisited = append(s.unvisited, it.url)
	}
	s.unvisited = append(s.unvisited, files...)

	urls := make([]string, 0, len(s.pages))
	for _, p := range s.pages {
		urls = append(urls, p.resp.URL)
	}
	t.SetPages(urls)
	return s, nil
}

// sitemapURLs reads the sitemaps named in robots.txt (and /sitemap.xml),
// following sitemap indexes on the same host.
func sitemapURLs(ctx context.Context, t *scanner.Target, host string) ([]string, bool) {
	var candidates []string
	if r, err := t.Fetch(ctx, t.Resolve("/robots.txt"), robotsMaxBody); err == nil && r.StatusCode == 200 && !r.IsHTML() {
		for _, line := range strings.Split(string(r.Body), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
			if ok && strings.EqualFold(strings.TrimSpace(k), "sitemap") {
				candidates = append(candidates, strings.TrimSpace(v))
			}
		}
	}
	candidates = append(candidates, t.Resolve("/sitemap.xml"))

	found := false
	seen := make(map[string]bool)
	var out []string
	for i := 0; i < len(candidates) && i < 6 && len(out) < maxSitemapURLs; i++ {
		u, err := url.Parse(strings.TrimSpace(candidates[i]))
		if err != nil {
			continue
		}
		u = t.URL.ResolveReference(u) // the standard wants absolute URLs; relative ones occur
		if strings.ToLower(u.Host) != host || seen["map:"+u.String()] {
			continue // never fetch sitemaps from other hosts
		}
		seen["map:"+u.String()] = true
		r, err := t.Fetch(ctx, u.String(), sitemapMaxBody)
		if err != nil || r.StatusCode != 200 {
			continue
		}
		body := string(r.Body)
		isIndex := strings.Contains(body, "<sitemapindex")
		if !isIndex && !strings.Contains(body, "<urlset") {
			continue
		}
		found = true
		for _, m := range locPattern.FindAllStringSubmatch(body, maxSitemapURLs) {
			loc, err := url.Parse(html.UnescapeString(m[1]))
			if err != nil || strings.ToLower(loc.Host) != host {
				continue
			}
			if isIndex {
				candidates = append(candidates, loc.String())
				continue
			}
			if n := normalizeURL(loc); !seen[n] {
				seen[n] = true
				out = append(out, n)
				if len(out) >= maxSitemapURLs {
					break
				}
			}
		}
	}
	return out, found
}

// siteFinding builds one finding for a problem seen on several pages. The
// fingerprint is tied to the site root, so it stays stable between scans even
// when the affected pages change; the URL shows the first affected page.
func siteFinding(rule scanner.Rule, t *scanner.Target, pages []string, evidence, key string) scanner.Finding {
	f := scanner.NewFinding(rule, t.Resolve("/"), evidence, key)
	if len(pages) > 0 {
		f.URL = pages[0]
	}
	return f
}

// pageList formats affected pages for evidence ("3 of 12 pages: /a, /b, /c").
func pageList(pages []string, total int) string {
	short := make([]string, len(pages))
	for i, p := range pages {
		short[i] = shortURL(p)
	}
	if total <= 1 {
		return joinLimited(short, 4)
	}
	return fmt.Sprintf("%d of %d pages: %s", len(pages), total, joinLimited(short, 4))
}

// siteScripts returns every <script src> on the crawled pages (third-party
// included) and the same-site ones to download, de-duplicated and capped.
func siteScripts(s *site) (all []string, sameSite []string) {
	seen := map[string]bool{}
	for _, sp := range s.pages {
		for _, u := range sp.page.refs("script", "src") {
			if seen[u.String()] {
				continue
			}
			seen[u.String()] = true
			all = append(all, u.String())
			if sp.page.sameSite(u) && len(sameSite) < maxScripts {
				sameSite = append(sameSite, u.String())
			}
		}
	}
	return all, sameSite
}

// pageSources returns the crawled pages as assets (start page first).
func pageSources(s *site) []asset {
	out := make([]asset, 0, len(s.pages))
	for _, sp := range s.pages {
		out = append(out, asset{url: sp.resp.URL, resp: sp.resp})
	}
	return out
}

// renderForCrawl renders the first pages of the crawl in the headless browser
// (in parallel, within *budget) so SPA routes, their links and their content
// are analysed as visitors see them. Entries stay nil without a browser, past
// the budget, or when the render ended up on another host (a login redirect).
func renderForCrawl(ctx context.Context, t *scanner.Target, host string, urls []string, budget *int) []*browser.Page {
	out := make([]*browser.Page, len(urls))
	if browserFor(t).b == nil {
		return out
	}
	n := min(len(urls), *budget)
	*budget -= n
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := renderPage(ctx, t, urls[i], false)
			if err != nil {
				return
			}
			if u, err := url.Parse(p.URL); err == nil && strings.EqualFold(u.Host, host) {
				out[i] = p
			}
		}()
	}
	wg.Wait()
	return out
}
