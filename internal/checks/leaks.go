package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/version"
)

var (
	rulePasswordGET = scanner.Rule{
		ID: "leaks.password-get-form", Title: "Password form sends the password in the URL", Severity: scanner.SeverityHigh,
		CWE: "CWE-598", OWASP: owaspA04,
		Description: "A form with a password field uses the GET method (or no method, which defaults to GET), so the password ends up in the address bar, browser history, server and proxy logs, and the Referer header sent to other sites.",
		Remediation: "Add `method=\"post\"` to the form, and make the server reject logins sent with GET.",
		References:  []string{"https://cwe.mitre.org/data/definitions/598.html"},
	}
	ruleTokenInURL = scanner.Rule{
		ID: "leaks.token-in-url", Title: "Tokens or session IDs in URLs", Severity: scanner.SeverityMedium,
		CWE: "CWE-598", OWASP: owaspA04,
		Description: "Links or requests carry secrets in the query string (access tokens, API keys, session IDs, passwords). URLs are stored in browser history and server logs and sent to other sites in the Referer header, so the secret leaks.",
		Remediation: "Send tokens in an Authorization header or a cookie (HttpOnly, Secure) instead of the URL; rotate any token that was exposed this way.",
		References:  []string{"https://owasp.org/www-community/vulnerabilities/Information_exposure_through_query_strings_in_url"},
	}
	ruleCacheablePrivate = scanner.Rule{
		ID: "leaks.cacheable-private-page", Title: "Logged-in pages can be cached and shown to others", Severity: scanner.SeverityMedium,
		CWE: "CWE-524", OWASP: owaspA04,
		Description: "Pages fetched with your login (the -H headers) have no `Cache-Control: private` or `no-store`. A CDN or shared proxy may store one user's personal page and serve it to the next visitor.",
		Remediation: "Send `Cache-Control: private, no-store` on every response that depends on the logged-in user, and make sure the CDN does not cache paths that carry session cookies.",
		References:  []string{"https://developer.mozilla.org/docs/Web/HTTP/Caching#private_caches"},
	}
	rulePublicBucket = scanner.Rule{
		ID: "leaks.public-bucket", Title: "Cloud storage bucket lists its files publicly", Severity: scanner.SeverityHigh,
		CWE: "CWE-284", OWASP: owaspA01,
		Description: "A storage bucket the site loads files from (Amazon S3, Google Cloud Storage, Azure Blob, DigitalOcean Spaces) allows anyone to list every file in it. Buckets often also hold uploads, exports and backups that were never meant to be found.",
		Remediation: "Turn off public listing (S3: Block Public Access, or remove `s3:ListBucket` for everyone; GCS: remove allUsers' list permission; Azure: set the container's access level to Blob, not Container). Serve public files by their exact URL or through a CDN.",
		References:  []string{"https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"},
	}
	ruleGraphQLIntrospection = scanner.Rule{
		ID: "leaks.graphql-introspection", Title: "GraphQL introspection is enabled", Severity: scanner.SeverityMedium,
		CWE: "CWE-200", OWASP: owaspA05,
		Description: "The GraphQL endpoint answers introspection queries, handing anyone the full schema: every query, mutation, type and field, including admin and internal ones. It is the first thing attackers fetch.",
		Remediation: "Disable introspection in production (Apollo Server: `introspection: false`; graphql-yoga/envelop: the disable-introspection plugin; Hasura: disable for non-admin roles) and add query depth and cost limits.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"},
	}
)

var (
	secretParam = regexp.MustCompile(`(?i)^(?:access_?token|id_?token|refresh_?token|auth_?token|token|api_?key|apikey|secret|client_secret|password|passwd|pwd|session_?id|sessid|jsessionid|phpsessid|sid)$`)

	// sessionParam: analytics and widgets use "sid"-style parameters for their
	// own sessions; on third-party URLs they are not the site's secrets.
	sessionParam = regexp.MustCompile(`(?i)^(?:session_?id|sessid|sid)$`)

	s3Virtual   = regexp.MustCompile(`https?://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com`)
	s3Path      = regexp.MustCompile(`https?://s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])/`)
	gcsPath     = regexp.MustCompile(`https?://storage\.googleapis\.com/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])/`)
	gcsVirtual  = regexp.MustCompile(`https?://([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\.storage\.googleapis\.com`)
	azureBlob   = regexp.MustCompile(`https?://([a-z0-9]{3,24})\.blob\.core\.windows\.net/([a-z0-9][a-z0-9-]{1,61}[a-z0-9])/`)
	doSpaces    = regexp.MustCompile(`https?://([a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.([a-z0-9-]+)\.digitaloceanspaces\.com`)
	listingSign = regexp.MustCompile(`<ListBucketResult|<EnumerationResults`)
	listingKey  = regexp.MustCompile(`<Key>|<Name>[^<]+</Name>\s*<Properties>`)

	graphQLPaths = []string{"/graphql", "/api/graphql"}
	maxBuckets   = 5
)

type leaksCheck struct{}

// Leaks looks for secrets and data that escape through URLs, caches, public
// storage listings and GraphQL introspection.
func Leaks() scanner.Check { return leaksCheck{} }

func (leaksCheck) ID() string   { return "leaks" }
func (leaksCheck) Name() string { return "Data leaks (URLs, caches, storage, GraphQL)" }
func (leaksCheck) Description() string {
	return "Password forms sent with GET, tokens and session IDs in URLs, logged-in pages without Cache-Control: private, publicly listable S3/GCS/Azure/Spaces buckets, GraphQL introspection"
}
func (leaksCheck) Rules() []scanner.Rule {
	return []scanner.Rule{rulePasswordGET, ruleTokenInURL, ruleCacheablePrivate, rulePublicBucket, ruleGraphQLIntrospection}
}

func (leaksCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	main, err := t.Main(ctx)
	if err != nil {
		return nil, mainPageError(err)
	}
	var findings []scanner.Finding
	var s *site
	if main.IsHTML() {
		if s, err = siteCrawl(ctx, t); err != nil {
			return nil, err
		}
		total := len(s.pages)
		if f, ok := passwordGETForms(t, s, total); ok {
			findings = append(findings, f)
		}
		if f, ok := tokensInURLs(t, s, total); ok {
			findings = append(findings, f)
		}
		if f, ok := cacheablePrivate(t, s, total); ok {
			findings = append(findings, f)
		}
		findings = append(findings, publicBuckets(ctx, t, s)...)
	}
	if f, ok := graphQLIntrospection(ctx, t); ok {
		findings = append(findings, f)
	}
	return findings, ctx.Err()
}

func passwordGETForms(t *scanner.Target, s *site, total int) (scanner.Finding, bool) {
	var pages, examples []string
	for _, sp := range s.pages {
		for _, form := range formBlocks(sp.page) {
			if !strings.Contains(strings.ToLower(form.inner), `type="password"`) && !strings.Contains(strings.ToLower(form.inner), "type=password") && !strings.Contains(strings.ToLower(form.inner), "type='password'") {
				continue
			}
			if m := strings.ToLower(form.attrs["method"]); m == "" || m == "get" {
				pages = appendOnce(pages, sp.resp.URL)
				action := form.attrs["action"]
				if action == "" {
					action = "(the same page)"
				}
				examples = appendOnce(examples, fmt.Sprintf("form on %s → %s with method=%q", shortURL(sp.resp.URL), action, m))
			}
		}
	}
	if len(pages) == 0 {
		return scanner.Finding{}, false
	}
	return siteFinding(rulePasswordGET, t, pages, fmt.Sprintf("%s on %s", joinLimited(examples, 3), pageList(pages, total)), ""), true
}

var formBlockPattern = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form\s*>`)

// formBlocks returns each form with its attributes and inner HTML.
func formBlocks(p *page) []element {
	var out []element
	for _, m := range formBlockPattern.FindAllStringSubmatch(p.stripped, -1) {
		out = append(out, element{attrs: parseAttrs(m[1]), inner: m[2]})
	}
	return out
}

func tokensInURLs(t *scanner.Target, s *site, total int) (scanner.Finding, bool) {
	var pages, examples []string
	seen := map[string]bool{}
	check := func(raw, page string) {
		u, err := url.Parse(raw)
		if err != nil || u.RawQuery == "" || analyticsPattern.MatchString(u.Host+u.Path) {
			return // analytics collectors carry their own visitor and session IDs
		}
		thirdParty := !strings.EqualFold(u.Host, t.URL.Host)
		for k, vals := range u.Query() {
			if !secretParam.MatchString(k) || len(vals) == 0 || len(vals[0]) < 8 || (thirdParty && sessionParam.MatchString(k)) {
				continue
			}
			ex := fmt.Sprintf("%s?%s=%s", stripQuery(shortOrFull(raw, t)), k, maskSecret(vals[0]))
			if !seen[ex] {
				seen[ex] = true
				examples = append(examples, ex)
				pages = appendOnce(pages, page)
			}
		}
	}
	for _, sp := range s.pages {
		for _, tag := range []struct{ name, attr string }{{"a", "href"}, {"script", "src"}, {"img", "src"}, {"iframe", "src"}, {"link", "href"}} {
			for _, u := range sp.page.refs(tag.name, tag.attr) {
				check(u.String(), sp.resp.URL)
			}
		}
		if sp.rendered != nil {
			for _, r := range sp.rendered.Requests {
				check(r.URL, sp.resp.URL)
			}
		}
	}
	if len(examples) == 0 {
		return scanner.Finding{}, false
	}
	slices.Sort(examples)
	return siteFinding(ruleTokenInURL, t, pages, fmt.Sprintf("%d URL(s) on %s: %s", len(examples), pageList(pages, total), joinLimited(examples, 3)), ""), true
}

// cacheablePrivate applies to authenticated scans: pages fetched with the
// user's login must not be cacheable by shared caches.
func cacheablePrivate(t *scanner.Target, s *site, total int) (scanner.Finding, bool) {
	if !t.Authenticated() {
		return scanner.Finding{}, false
	}
	var pages []string
	for _, sp := range s.pages {
		cc := strings.ToLower(sp.resp.Header.Get("Cache-Control"))
		if sp.resp.StatusCode != 200 || strings.Contains(cc, "private") || strings.Contains(cc, "no-store") {
			continue
		}
		pages = append(pages, sp.resp.URL)
	}
	if len(pages) == 0 {
		return scanner.Finding{}, false
	}
	return siteFinding(ruleCacheablePrivate, t, pages, "no Cache-Control: private or no-store on "+pageList(pages, total)+" (fetched with your login)", ""), true
}

// bucket is a cloud storage bucket and the URL that lists its contents.
type bucket struct{ name, listURL string }

func publicBuckets(ctx context.Context, t *scanner.Target, s *site) []scanner.Finding {
	var buckets []bucket
	seen := map[string]bool{}
	add := func(name, listURL string) {
		if !seen[listURL] && len(buckets) < maxBuckets {
			seen[listURL] = true
			buckets = append(buckets, bucket{name, listURL})
		}
	}
	scan := func(text string) {
		for _, m := range s3Virtual.FindAllStringSubmatch(text, 20) {
			add("S3 "+m[1], "https://s3.amazonaws.com/"+m[1]+"/?max-keys=5")
		}
		for _, m := range s3Path.FindAllStringSubmatch(text, 20) {
			add("S3 "+m[1], "https://s3.amazonaws.com/"+m[1]+"/?max-keys=5")
		}
		for _, m := range gcsPath.FindAllStringSubmatch(text, 20) {
			add("GCS "+m[1], "https://storage.googleapis.com/"+m[1]+"?max-keys=5")
		}
		for _, m := range gcsVirtual.FindAllStringSubmatch(text, 20) {
			add("GCS "+m[1], "https://storage.googleapis.com/"+m[1]+"?max-keys=5")
		}
		for _, m := range azureBlob.FindAllStringSubmatch(text, 20) {
			add("Azure "+m[1]+"/"+m[2], "https://"+m[1]+".blob.core.windows.net/"+m[2]+"?restype=container&comp=list&maxresults=5")
		}
		for _, m := range doSpaces.FindAllStringSubmatch(text, 20) {
			add("Spaces "+m[1], "https://"+m[2]+".digitaloceanspaces.com/"+m[1]+"?max-keys=5")
		}
	}
	for _, sp := range s.pages {
		scan(sp.page.raw + requestURLs(sp))
	}
	_, sameSite := siteScripts(s)
	for _, a := range fetchAll(ctx, t, sameSite, maxScriptBytes) {
		scan(string(a.resp.Body))
	}

	type result struct {
		listed bool
		keys   int
	}
	results := make([]result, len(buckets))
	var wg sync.WaitGroup
	for i, b := range buckets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _, body, err := fetchAnyHost(ctx, t, b.listURL, 64<<10)
			if err == nil && status == 200 && listingSign.Match(body) {
				results[i] = result{listed: true, keys: len(listingKey.FindAll(body, -1))}
			}
		}()
	}
	wg.Wait()
	var listed []string
	for i, r := range results {
		if r.listed {
			listed = append(listed, fmt.Sprintf("%s (listing returned %d object(s) of the first page)", buckets[i].name, r.keys))
		}
	}
	if len(listed) == 0 {
		return nil
	}
	return []scanner.Finding{scanner.NewFinding(rulePublicBucket, t.URL.String(), joinLimited(listed, 3), strings.Join(listed, ","))}
}

// graphQLIntrospection sends one read-only introspection query with GET to
// the GraphQL endpoints the site uses (and the common paths).
func graphQLIntrospection(ctx context.Context, t *scanner.Target) (scanner.Finding, bool) {
	candidates := map[string]bool{}
	for _, p := range graphQLPaths {
		candidates[t.Resolve(p)] = true
	}
	for _, e := range discoverEndpoints(ctx, t).list {
		if strings.Contains(strings.ToLower(e.url), "graphql") {
			candidates[stripQuery(e.url)] = true
		}
	}
	keys := make([]string, 0, len(candidates))
	for k := range candidates {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	q := url.Values{"query": {"{__schema{queryType{name}}}"}}.Encode()
	for _, c := range keys {
		r, err := t.Do(ctx, scanner.Request{URL: c + "?" + q, Header: map[string]string{"Accept": "application/json"}, MaxBody: 64 << 10})
		if err != nil || r.StatusCode != 200 {
			continue
		}
		var doc struct {
			Data struct {
				Schema *struct {
					QueryType struct {
						Name string `json:"name"`
					} `json:"queryType"`
				} `json:"__schema"`
			} `json:"data"`
		}
		if json.Unmarshal(r.Body, &doc) == nil && doc.Data.Schema != nil {
			return scanner.NewFinding(ruleGraphQLIntrospection, c, fmt.Sprintf("GET %s?query={__schema…} returned the schema (query type %q)", shortURL(c), doc.Data.Schema.QueryType.Name), ""), true
		}
	}
	return scanner.Finding{}, false
}

// latestFromAPI fetches a JSON document from a public API with the separate
// client (no user headers); used for WordPress version data.
func latestFromAPI(ctx context.Context, rawURL string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "vulngo/"+version.String())
	resp, err := externalClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d", req.URL.Host, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}
