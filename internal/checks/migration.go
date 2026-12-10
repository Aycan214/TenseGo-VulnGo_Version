package checks

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/version"
)

var (
	ruleMigrationBroken = scanner.Rule{
		ID: "migration.missing-redirects", Title: "Old URLs are gone on the new site", Severity: scanner.SeverityMedium,
		Description: "Addresses of the old site return an error on the new one instead of answering or redirecting. Every link, bookmark and search result pointing to them breaks, and the rankings and backlinks those pages earned are lost. This is the most common way a relaunch loses search traffic.",
		Remediation: "Add a 301 redirect from every old URL to its closest new page (a redirect map in the web server, framework or CMS), and re-run vulngo with --old-urls until none are missing.",
		References:  []string{"https://developers.google.com/search/docs/crawling-indexing/site-move-with-url-changes"},
	}
	ruleMigrationTemporary = scanner.Rule{
		ID: "migration.temporary-redirects", Title: "Old URLs redirect temporarily (302/307)", Severity: scanner.SeverityMedium,
		Description: "Old addresses redirect with 302 or 307, which tells search engines the move is temporary, so they keep the old URLs indexed and pass ranking signals slowly or not at all.",
		Remediation: "Use permanent redirects (301 or 308) for a site move.",
	}
	ruleMigrationChains = scanner.Rule{
		ID: "migration.redirect-chains", Title: "Old URLs go through redirect chains", Severity: scanner.SeverityLow,
		Description: "Old addresses reach their new page only after several redirects (e.g. http → https → www → new path). Each hop costs time, and search engines may stop following long chains.",
		Remediation: "Point each old URL straight at its final new address with a single 301.",
	}
	ruleMigrationHome = scanner.Rule{
		ID: "migration.homepage-redirects", Title: "Old URLs all redirect to the home page", Severity: scanner.SeverityMedium,
		Description: "Many old addresses redirect to the home page instead of the matching new page. Google treats this as a soft 404: the old pages' rankings are not transferred, and visitors can't find what they came for.",
		Remediation: "Map each old URL to the most relevant new page; let truly removed content answer 404 or 410.",
	}
	ruleMigrationSummary = scanner.Rule{
		ID: "migration.summary", Title: "Old URLs checked on the new site", Severity: scanner.SeverityInfo,
		Description: "How the old site's addresses behave on the new site: kept as they are, redirected, or missing.",
		Remediation: "Keep the old URL list and re-run the check after every redirect change.",
	}
	ruleDNSTTL = scanner.Rule{
		ID: "migration.dns-ttl", Title: "DNS TTL is long for a server switch", Severity: scanner.SeverityLow,
		Description: "The domain's DNS records are cached for a long time. When you point the domain at the new server, visitors and search engines may keep reaching the old server until their cached record expires.",
		Remediation: "At least one TTL period before the switch, lower the TTL of the A/AAAA/CNAME records to 300 seconds; raise it again a few days after the switch.",
	}
)

const (
	maxOldURLs   = 500
	maxRedirects = 5
	longTTL      = 3600
)

type migrationCheck struct{}

// Migration checks a site move: the old site's URLs must keep working on the
// new site (with --old-urls), and the DNS TTL should be short before a server
// switch (with --resolve or --old-urls).
func Migration() scanner.Check { return migrationCheck{} }

func (migrationCheck) ID() string                 { return "migration" }
func (migrationCheck) Name() string               { return "Site migration" }
func (migrationCheck) Category() scanner.Category { return scanner.CategorySEO }
func (migrationCheck) Description() string {
	return "With --old-urls: old URLs that now fail, redirect temporarily, through chains or to the home page; before a server switch (--resolve): DNS TTL"
}
func (migrationCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleMigrationBroken, ruleMigrationTemporary, ruleMigrationChains, ruleMigrationHome, ruleMigrationSummary, ruleDNSTTL}
}

func (migrationCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	source := strings.TrimSpace(t.OldURLs())
	switching := len(t.ResolveMap()) > 0
	if source == "" && !switching {
		return nil, scanner.NotApplicable("no site move to check (pass --old-urls with the old site's URLs, or --resolve before a DNS switch)")
	}
	var findings []scanner.Finding
	if f, ok := dnsTTL(ctx, t); ok {
		findings = append(findings, f)
	}
	if source == "" {
		return findings, ctx.Err()
	}
	paths, err := oldPaths(ctx, source)
	if err != nil {
		return findings, fmt.Errorf("--old-urls: %w", err)
	}
	if len(paths) == 0 {
		return findings, fmt.Errorf("--old-urls: no URLs found in %s", source)
	}
	findings = append(findings, checkOldURLs(ctx, t, paths)...)
	return findings, ctx.Err()
}

// oldPaths reads the old site's URLs (path and query) from a sitemap URL, a
// sitemap file or a plain list of URLs or paths.
func oldPaths(ctx context.Context, source string) ([]string, error) {
	var body []byte
	if strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://") {
		b, err := getExternal(ctx, source, 16<<20)
		if err != nil {
			return nil, err
		}
		body = b
	} else {
		b, err := os.ReadFile(source)
		if err != nil {
			return nil, err
		}
		body = b
	}
	var raw []string
	text := string(body)
	if strings.Contains(text, "<urlset") || strings.Contains(text, "<sitemapindex") {
		locs := locPattern.FindAllStringSubmatch(text, -1)
		for _, m := range locs {
			loc := strings.TrimSpace(m[1])
			if strings.Contains(text, "<sitemapindex") && (strings.HasPrefix(loc, "http://") || strings.HasPrefix(loc, "https://")) {
				if child, err := getExternal(ctx, loc, 16<<20); err == nil {
					for _, c := range locPattern.FindAllStringSubmatch(string(child), -1) {
						raw = append(raw, strings.TrimSpace(c[1]))
					}
				}
				continue
			}
			raw = append(raw, loc)
		}
	} else {
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(strings.SplitN(line, ",", 2)[0]) // also first column of a CSV
			if line != "" && !strings.HasPrefix(line, "#") {
				raw = append(raw, line)
			}
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range raw {
		u, err := url.Parse(r)
		if err != nil {
			continue
		}
		p := u.EscapedPath()
		if p == "" {
			p = "/"
		}
		if !strings.HasPrefix(p, "/") {
			continue
		}
		if u.RawQuery != "" {
			p += "?" + u.RawQuery
		}
		if !seen[p] && len(out) < maxOldURLs {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

func getExternal(ctx context.Context, rawURL string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vulngo/"+version.String()+" (launch preflight scanner)")
	resp, err := externalClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d", rawURL, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, max))
}

// hop is one step of a redirect chain.
type hop struct {
	status int
	url    string
}

// followOld requests an old path on the new site and follows redirects by
// hand, staying on the target host.
func followOld(ctx context.Context, t *scanner.Target, path string) ([]hop, error) {
	current := t.Resolve(path)
	var hops []hop
	for range maxRedirects + 1 {
		r, err := t.Do(ctx, scanner.Request{URL: current, NoRedirect: true, MaxBody: 1 << 10})
		if err != nil {
			return hops, err
		}
		hops = append(hops, hop{r.StatusCode, current})
		if r.StatusCode < 300 || r.StatusCode >= 400 {
			return hops, nil
		}
		next, err := mustURL(current).Parse(r.Header.Get("Location"))
		if err != nil || r.Header.Get("Location") == "" {
			return hops, nil
		}
		if !strings.EqualFold(next.Hostname(), t.URL.Hostname()) {
			hops = append(hops, hop{0, next.String()}) // left the site: not followed
			return hops, nil
		}
		current = next.String()
	}
	return hops, nil
}

func checkOldURLs(ctx context.Context, t *scanner.Target, paths []string) []scanner.Finding {
	results := make([][]hop, len(paths))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, p := range paths {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i], _ = followOld(ctx, t, p)
		}()
	}
	wg.Wait()

	var broken, temporary, chains, home []string
	kept, redirected := 0, 0
	for i, hops := range results {
		p := paths[i]
		if len(hops) == 0 {
			broken = append(broken, p+" (no answer)")
			continue
		}
		last := hops[len(hops)-1]
		switch {
		case last.status == 0:
			redirected++ // to another host
		case last.status >= 400:
			broken = append(broken, fmt.Sprintf("%s (%d)", p, last.status))
			continue
		case len(hops) == 1:
			kept++
			continue
		default:
			redirected++
		}
		for _, h := range hops[:len(hops)-1] {
			if h.status == 302 || h.status == 307 || h.status == 303 {
				temporary = appendOnce(temporary, fmt.Sprintf("%s (%d)", p, h.status))
			}
		}
		if len(hops) > 2 {
			chains = append(chains, fmt.Sprintf("%s (%d redirects)", p, len(hops)-1))
		}
		if final := mustURL(last.url); last.status != 0 && (final.Path == "/" || final.Path == "") && p != "/" && !strings.HasPrefix(p, "/?") {
			home = append(home, p)
		}
	}
	target := t.URL.String()
	findings := []scanner.Finding{scanner.NewFinding(ruleMigrationSummary, target, fmt.Sprintf(
		"%d old URL(s): %d unchanged, %d redirected, %d missing", len(paths), kept, redirected, len(broken)), "")}
	if len(broken) > 0 {
		slices.Sort(broken)
		f := scanner.NewFinding(ruleMigrationBroken, target, fmt.Sprintf("%d of %d old URL(s) fail on the new site: %s", len(broken), len(paths), joinLimited(broken, 6)), "")
		if len(broken)*10 >= len(paths) {
			f.Severity = scanner.SeverityHigh
		}
		findings = append(findings, f)
	}
	if len(temporary) > 0 {
		findings = append(findings, scanner.NewFinding(ruleMigrationTemporary, target, fmt.Sprintf("%d old URL(s): %s", len(temporary), joinLimited(temporary, 5)), ""))
	}
	if len(chains) > 0 {
		findings = append(findings, scanner.NewFinding(ruleMigrationChains, target, fmt.Sprintf("%d old URL(s): %s", len(chains), joinLimited(chains, 5)), ""))
	}
	if len(home) >= 3 || (len(home) > 0 && len(home)*5 >= len(paths)) {
		findings = append(findings, scanner.NewFinding(ruleMigrationHome, target, fmt.Sprintf("%d old URL(s) end on the home page: %s", len(home), joinLimited(home, 5)), ""))
	}
	return findings
}

// dnsTTL reads the TTL of the host's address records through DNS-over-HTTPS.
func dnsTTL(ctx context.Context, t *scanner.Target) (scanner.Finding, bool) {
	host := strings.ToLower(t.URL.Hostname())
	if isLocalHost(host) || isIPAddress(host) {
		return scanner.Finding{}, false
	}
	maxTTL, kind := 0, ""
	for _, typ := range []string{"A", "AAAA", "CNAME"} {
		ans, err := doh(ctx, host, typ)
		if err != nil || ans.Status != 0 {
			continue
		}
		for _, a := range ans.Answer {
			if a.TTL > maxTTL {
				maxTTL, kind = a.TTL, typ
			}
		}
	}
	if maxTTL <= longTTL {
		return scanner.Finding{}, false
	}
	return scanner.NewFinding(ruleDNSTTL, "dns://"+host+"/", fmt.Sprintf("%s record of %s is cached for up to %d s (about %s); lower it to 300 s before switching servers",
		kind, host, maxTTL, humanSeconds(maxTTL)), ""), true
}

func humanSeconds(s int) string {
	switch {
	case s >= 86400:
		return fmt.Sprintf("%.0f day(s)", float64(s)/86400)
	case s >= 3600:
		return fmt.Sprintf("%.0f hour(s)", float64(s)/3600)
	}
	return fmt.Sprintf("%d minute(s)", s/60)
}
