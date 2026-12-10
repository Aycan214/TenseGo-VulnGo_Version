package checks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleEndpointInventory = scanner.Rule{
		ID: "endpoints.inventory", Title: "API endpoints the site uses", Severity: scanner.SeverityInfo,
		Description: "The API addresses vulngo found in the pages' requests, JavaScript bundles, forms and public API documentation. Every one of them is reachable from the internet and must handle bad input and errors safely.",
		Remediation: "Check that the list matches what you expect to be public, and that each endpoint requires authentication where it should.",
	}
	ruleServerError = scanner.Rule{
		ID: "endpoints.server-error", Title: "Endpoints crash on unexpected input", Severity: scanner.SeverityMedium,
		Description: "An endpoint answers 500 (or another server error) to a harmless malformed request, such as a word where an ID belongs. The application has no global error handling for that case: it may leak internals, fill logs and fail for real visitors who mistype or follow old links.",
		Remediation: "Validate parameters and return 400/404, and add a global error handler (Express error middleware, Next.js error.tsx, Laravel's exception handler, Django/FastAPI exception handlers, a recover middleware in Go) that logs the error and returns a generic message.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html"},
	}
	ruleHTMLErrors = scanner.Rule{
		ID: "endpoints.html-errors", Title: "JSON API answers errors with HTML pages", Severity: scanner.SeverityLow,
		Description: "An endpoint that returns JSON normally answers errors with an HTML page (often the framework's or web server's default). API clients then fail to parse the error, and the page may reveal the server software.",
		Remediation: "Return JSON errors from API routes (e.g. `{\"error\": \"not found\"}`) with the right status code; configure the web server not to replace API error bodies.",
	}
	ruleAPISoft404 = scanner.Rule{
		ID: "endpoints.api-soft-404", Title: "Unknown API routes answer 200", Severity: scanner.SeverityLow,
		Description: "A made-up address under the API prefix returns 200 instead of 404, so clients and monitoring can't tell a typo or a removed endpoint from a working one.",
		Remediation: "Add a catch-all 404 handler for the API prefix.",
	}
	ruleFormAction = scanner.Rule{
		ID: "endpoints.form-action-missing", Title: "A form sends to an address that doesn't exist", Severity: scanner.SeverityMedium,
		Description: "A form's action points to a script file that returns 404, or to a host name that does not exist, so whatever visitors submit (contact requests, orders, sign-ups) is lost.",
		Remediation: "Fix the form's action URL, and test every form once on the production build before launch.",
	}
	ruleDefault404 = scanner.Rule{
		ID: "endpoints.default-404", Title: "The 404 page is the web server's default", Severity: scanner.SeverityLow,
		Description: "Missing pages show the bare default error page of the web server or framework (nginx, Apache, IIS, Express \"Cannot GET\"). It offers visitors no way back to the site and reveals the server software.",
		Remediation: "Add a custom 404 page with your layout, a search box or links to the main sections, and keep the 404 status code.",
	}
	ruleNoMonitoring = scanner.Rule{
		ID: "endpoints.error-monitoring-missing", Title: "No error monitoring found", Severity: scanner.SeverityInfo,
		Description: "No front-end error monitoring (Sentry, Bugsnag, Rollbar, Datadog, LogRocket, New Relic…) was found. After launch, JavaScript errors visitors hit stay invisible unless someone complains. (Server-side monitoring is not visible from the outside.)",
		Remediation: "Add error monitoring before launch; most services have a free tier and a one-line browser snippet.",
	}
)

var (
	// API-looking paths in JavaScript and HTML: quoted, absolute or relative.
	apiPathPattern  = regexp.MustCompile("[\"'`]((?:https?://[a-zA-Z0-9.-]+(?::\\d+)?)?/(?:api|v[0-9]|graphql|rest|ajax|wp-json|backend|services?)(?:/[A-Za-z0-9_\\-.${}:]*)*(?:\\?[A-Za-z0-9_\\-.=&%${}]*)?)[\"'`]")
	templateParam   = regexp.MustCompile(`\$\{[^}]*\}|:[a-zA-Z_][a-zA-Z0-9_]*|\{[a-zA-Z_][a-zA-Z0-9_]*\}`)
	endpointUnsafe  = regexp.MustCompile(`(?i)log-?out|sign-?out|delete|remove|destroy|unsubscribe|cancel|pay|purchase|checkout|confirm|approve|reject|reset|activate|send|transfer|withdraw|refund|charge|vote|follow|invite|import|sync|execute|trigger|webhook|callback|cron`)
	idSegment       = regexp.MustCompile(`^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24})$`)
	monitorPattern  = regexp.MustCompile(`(?i)sentry|bugsnag|rollbar|datadoghq|datadog-rum|logrocket|newrelic|nr-data\.net|raygun|trackjs|honeybadger|appsignal|highlight\.io|elastic-apm|bugfender`)
	default404      = regexp.MustCompile(`(?i)<center>nginx|<address>Apache|The requested URL was not found on this server|Cannot GET /|Whitelabel Error Page|Server Error in '/' Application|HTTP Error 404\.0|<title>404 Not Found</title>|<h1>Not Found</h1>`)
	openAPIPaths    = []string{"/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs", "/swagger/v1/swagger.json"}
	scriptExtension = regexp.MustCompile(`(?i)\.(?:php|asp|aspx|jsp|cgi|pl|py)$`)
	// formUnsafe: form handlers a GET might still run (sloppy scripts that
	// don't check the method could send an empty mail or order).
	formUnsafe = regexp.MustCompile(`(?i)mail|submit|contact|order|register|signup|sign-up|subscribe|newsletter|post|save|update|create|add|upload|message|comment|booking|reserv`)
)

const (
	maxEndpointProbes = 25
	maxFormProbes     = 10
)

// endpoint is an address the site's own code calls.
type endpoint struct {
	url    string // absolute, on the target host
	method string // GET or POST
	source string // browser, script, form, openapi
	json   bool   // known to answer JSON
}

type endpointSet struct {
	list       []endpoint
	otherHosts []string // API hosts on the same domain, listed but not probed
}

// discoverEndpoints collects the API endpoints of the site once per scan.
func discoverEndpoints(ctx context.Context, t *scanner.Target) *endpointSet {
	v, _ := t.Memo("endpoints", func() (any, error) {
		es := &endpointSet{}
		seen := map[string]bool{}
		domain := registrableDomain(strings.ToLower(t.URL.Hostname()))
		add := func(raw, method, source string, isJSON bool) {
			u, err := url.Parse(raw)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
				return
			}
			u.Fragment = ""
			if !strings.EqualFold(u.Host, t.URL.Host) {
				if h := strings.ToLower(u.Hostname()); registrableDomain(h) == domain && !slices.Contains(es.otherHosts, h) {
					es.otherHosts = append(es.otherHosts, h)
				}
				return
			}
			key := method + " " + u.String()
			if seen[key] {
				return
			}
			seen[key] = true
			es.list = append(es.list, endpoint{url: u.String(), method: method, source: source, json: isJSON})
		}

		s, err := siteCrawl(ctx, t)
		if err == nil {
			for _, sp := range s.pages {
				if sp.rendered != nil {
					for _, r := range sp.rendered.Requests {
						if r.Type == "XHR" || r.Type == "Fetch" {
							add(r.URL, strings.ToUpper(r.Method), "browser", strings.Contains(r.MimeType, "json"))
						}
					}
				}
			}
			_, sameSite := siteScripts(s)
			bodies := []struct{ base, body string }{}
			for _, sp := range s.pages {
				bodies = append(bodies, struct{ base, body string }{sp.resp.URL, sp.page.raw})
			}
			for _, a := range fetchAll(ctx, t, sameSite, maxScriptBytes) {
				bodies = append(bodies, struct{ base, body string }{a.url, string(a.resp.Body)})
			}
			for _, b := range bodies {
				base := mustURL(b.base)
				for _, m := range apiPathPattern.FindAllStringSubmatch(b.body, 200) {
					path := templateParam.ReplaceAllString(m[1], "1")
					if strings.ContainsAny(path, " <>") {
						continue
					}
					if ref, err := url.Parse(path); err == nil {
						add(base.ResolveReference(ref).String(), "GET", "script", false)
					}
				}
			}
			for _, sp := range s.pages {
				for _, f := range sp.raw.find("form") {
					action := f.attr("action")
					u, ok := sp.raw.resolve(action)
					if action == "" || !ok {
						continue
					}
					method := strings.ToUpper(f.attr("method"))
					if method != "POST" {
						method = "GET"
					}
					add(u.String(), method, "form", false)
				}
			}
		}
		for _, p := range openAPIPaths {
			r, err := t.Fetch(ctx, t.Resolve(p), 2<<20)
			if err != nil || r.StatusCode != 200 {
				continue
			}
			var doc struct {
				Paths    map[string]map[string]any `json:"paths"`
				BasePath string                    `json:"basePath"`
				Servers  []struct {
					URL string `json:"url"`
				} `json:"servers"`
			}
			if json.Unmarshal(r.Body, &doc) != nil {
				continue
			}
			prefix := strings.TrimSuffix(doc.BasePath, "/")
			if len(doc.Servers) > 0 && strings.HasPrefix(doc.Servers[0].URL, "/") {
				prefix = strings.TrimSuffix(doc.Servers[0].URL, "/")
			}
			paths := make([]string, 0, len(doc.Paths))
			for p := range doc.Paths {
				paths = append(paths, p)
			}
			slices.Sort(paths)
			for _, p := range paths {
				if _, ok := doc.Paths[p]["get"]; ok {
					add(t.Resolve(prefix+templateParam.ReplaceAllString(p, "1")), "GET", "openapi", true)
				}
			}
			break
		}
		order := map[string]int{"browser": 0, "openapi": 1, "script": 2, "form": 3}
		slices.SortStableFunc(es.list, func(a, b endpoint) int { return order[a.source] - order[b.source] })
		slices.Sort(es.otherHosts)
		return es, nil
	})
	return v.(*endpointSet)
}

type endpointsCheck struct{}

// Endpoints finds the API endpoints the site uses and checks how they and
// the site handle errors, using GET requests with harmless input only.
func Endpoints() scanner.Check { return endpointsCheck{} }

func (endpointsCheck) ID() string                 { return "endpoints" }
func (endpointsCheck) Name() string               { return "API endpoints & error handling" }
func (endpointsCheck) Category() scanner.Category { return scanner.CategoryQuality }
func (endpointsCheck) Description() string {
	return "API endpoints from page requests, JS bundles, forms and OpenAPI; 500s on harmless malformed input (GET only), HTML error pages from JSON APIs, unknown API routes answering 200, forms posting to missing scripts, default 404 page, error monitoring"
}
func (endpointsCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleEndpointInventory, ruleServerError, ruleHTMLErrors, ruleAPISoft404, ruleFormAction, ruleDefault404, ruleNoMonitoring}
}

type probeResult struct {
	url, label string
	status     int
	html       bool
	leak       string
}

func (endpointsCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	main, err := t.Main(ctx)
	if err != nil {
		return nil, mainPageError(err)
	}
	es := discoverEndpoints(ctx, t)
	var findings []scanner.Finding

	if len(es.list) > 0 || len(es.otherHosts) > 0 {
		counts := map[string]int{}
		var names []string
		for _, e := range es.list {
			counts[e.source]++
			names = append(names, e.method+" "+shortURL(e.url))
		}
		ev := fmt.Sprintf("%d endpoint(s) (browser %d, OpenAPI %d, scripts %d, forms %d): %s", len(es.list),
			counts["browser"], counts["openapi"], counts["script"], counts["form"], joinLimited(names, 6))
		if len(es.otherHosts) > 0 {
			ev += "; other API hosts: " + strings.Join(es.otherHosts, ", ")
		}
		findings = append(findings, scanner.NewFinding(ruleEndpointInventory, main.URL, ev, ""))
	}

	// Probe: each GET endpoint as is and with a malformed ID or parameter,
	// one made-up route per API prefix, and script-file form actions.
	type job struct {
		url, label  string
		jsonAPI     bool
		unknownProb bool
	}
	var jobs []job
	prefixes := map[string]bool{}
	probed := 0
	for _, e := range es.list {
		if e.method != "GET" || endpointUnsafe.MatchString(e.url) || probed >= maxEndpointProbes {
			continue
		}
		probed++
		jobs = append(jobs, job{url: e.url, label: "GET " + pathQuery(e.url), jsonAPI: e.json})
		if bad, ok := malformed(e.url); ok {
			jobs = append(jobs, job{url: bad, label: "GET " + pathQuery(bad), jsonAPI: e.json})
		}
		if p := apiPrefix(e.url); p != "" && !prefixes[p] {
			prefixes[p] = true
			made := t.Resolve(p + "/vulngo-check-" + randomHex(4))
			jobs = append(jobs, job{url: made, label: "GET " + shortURL(made), jsonAPI: e.json, unknownProb: true})
		}
	}
	results := make([]probeResult, len(jobs))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r, err := t.Do(ctx, scanner.Request{URL: j.url, NoRedirect: true, MaxBody: 32 << 10})
			if err != nil {
				return
			}
			res := probeResult{url: j.url, label: j.label, status: r.StatusCode, html: r.IsHTML()}
			for _, sig := range leakSignatures {
				if sig.pattern.Match(r.Body) {
					res.leak = sig.name
					break
				}
			}
			results[i] = res
		}()
	}
	wg.Wait()

	var crashes, htmlErrs, soft []string
	worst := scanner.SeverityMedium
	jsonSeen := map[string]bool{} // API prefixes that answered JSON at least once
	for i, r := range results {
		if r.status == 0 {
			continue
		}
		if !r.html && r.status < 400 {
			jsonSeen[apiPrefix(jobs[i].url)] = true
		}
	}
	for i, r := range results {
		if r.status == 0 {
			continue
		}
		j := jobs[i]
		switch {
		case r.status >= 500:
			ev := fmt.Sprintf("%s → %d", r.label, r.status)
			if r.leak != "" {
				ev += " (" + r.leak + ")"
				worst = scanner.SeverityHigh
			}
			crashes = append(crashes, ev)
		case j.unknownProb && r.status == 200:
			soft = append(soft, r.label+" → 200")
		}
		if r.status >= 400 && r.html && (j.jsonAPI || jsonSeen[apiPrefix(j.url)]) {
			htmlErrs = append(htmlErrs, fmt.Sprintf("%s → %d text/html", r.label, r.status))
		}
	}
	if len(crashes) > 0 {
		f := scanner.NewFinding(ruleServerError, main.URL, fmt.Sprintf("%d of %d request(s): %s", len(crashes), len(jobs), joinLimited(crashes, 4)), "")
		f.Severity = worst
		findings = append(findings, f)
	}
	if len(htmlErrs) > 0 {
		findings = append(findings, scanner.NewFinding(ruleHTMLErrors, main.URL, joinLimited(htmlErrs, 4), ""))
	}
	if len(soft) > 0 {
		findings = append(findings, scanner.NewFinding(ruleAPISoft404, main.URL, joinLimited(soft, 3), ""))
	}
	if f, ok := netlifyForms(ctx, t, main); ok {
		findings = append(findings, f)
	}
	if f, ok := formActions(ctx, t, es); ok {
		findings = append(findings, f)
	}

	if main.IsHTML() {
		if nf, err := t.NotFound(ctx); err == nil && nf.StatusCode == 404 && default404.Match(nf.Body) {
			findings = append(findings, scanner.NewFinding(ruleDefault404, nf.URL, "a missing page shows the server's default error page ("+truncateRunes(firstMatch(default404, nf.Body), 40)+")", ""))
		}
		if s, err := siteCrawl(ctx, t); err == nil && len(s.pages) > 0 {
			monitored := false
			for _, sp := range s.pages {
				if monitorPattern.MatchString(sp.page.raw + requestURLs(sp)) {
					monitored = true
					break
				}
			}
			if !monitored {
				findings = append(findings, scanner.NewFinding(ruleNoMonitoring, main.URL, fmt.Sprintf("no error monitoring script or request on %d crawled page(s)", len(s.pages)), ""))
			}
		}
	}
	return findings, ctx.Err()
}

// formActions reports forms whose action is a missing script file or a host
// that does not resolve. Routes without an extension are not judged: many
// frameworks answer GET on a POST-only route with 404.
var netlifyForm = regexp.MustCompile(`(?i)<form\b[^>]*\b(?:data-netlify\s*=\s*["']?true|netlify\b)`)

// netlifyForms finds Netlify Forms markup on a site that Netlify doesn't
// serve: those submissions go nowhere (a common leftover after moving hosts).
func netlifyForms(ctx context.Context, t *scanner.Target, main *scanner.Response) (scanner.Finding, bool) {
	if main.Header.Get("X-Nf-Request-Id") != "" || strings.Contains(strings.ToLower(main.Header.Get("Server")), "netlify") || strings.HasSuffix(t.URL.Hostname(), ".netlify.app") {
		return scanner.Finding{}, false
	}
	s, err := siteCrawl(ctx, t)
	if err != nil {
		return scanner.Finding{}, false
	}
	var pages []string
	for _, sp := range s.pages {
		if netlifyForm.MatchString(sp.page.raw) {
			pages = append(pages, sp.resp.URL)
		}
	}
	if len(pages) == 0 {
		return scanner.Finding{}, false
	}
	return siteFinding(ruleFormAction, t, pages, "Netlify Forms markup (data-netlify) on "+pageList(pages, len(s.pages))+", but the site is not served by Netlify, so submissions are not collected", "netlify"), true
}

func formActions(ctx context.Context, t *scanner.Target, es *endpointSet) (scanner.Finding, bool) {
	var missing []string
	n := 0
	for _, e := range es.list {
		if e.source != "form" || n >= maxFormProbes {
			continue
		}
		u := mustURL(e.url)
		if !scriptExtension.MatchString(u.Path) || endpointUnsafe.MatchString(u.Path) || formUnsafe.MatchString(u.Path) {
			continue
		}
		n++
		r, err := t.Do(ctx, scanner.Request{URL: u.Scheme + "://" + u.Host + u.Path, NoRedirect: true, MaxBody: 1 << 10})
		if err == nil && (r.StatusCode == 404 || r.StatusCode == 410) {
			missing = append(missing, fmt.Sprintf("%s %s (%d)", e.method, shortURL(e.url), r.StatusCode))
		}
	}
	if len(missing) == 0 {
		return scanner.Finding{}, false
	}
	return scanner.NewFinding(ruleFormAction, t.URL.String(), joinLimited(missing, 4), ""), true
}

// malformed replaces the last ID-like path segment, or every query value,
// with a harmless word, to see whether bad input is handled.
func malformed(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	segs := strings.Split(u.Path, "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if idSegment.MatchString(segs[i]) {
			segs[i] = "abc"
			u.Path = strings.Join(segs, "/")
			return u.String(), true
		}
	}
	if q := u.Query(); len(q) > 0 {
		for k := range q {
			q.Set(k, "abc")
		}
		u.RawQuery = q.Encode()
		return u.String(), true
	}
	return "", false
}

// apiPrefix is the first path segment of an API URL ("/api", "/v1").
func apiPrefix(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	segs := strings.SplitN(strings.TrimPrefix(u.Path, "/"), "/", 2)
	if len(segs) < 2 || segs[0] == "" {
		return ""
	}
	return "/" + segs[0]
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func firstMatch(re *regexp.Regexp, b []byte) string {
	return strings.TrimSpace(anyTagPattern.ReplaceAllString(string(re.Find(b)), " "))
}

// pathQuery shows a URL's path with its query string.
func pathQuery(raw string) string {
	u := mustURL(raw)
	if u.RawQuery == "" {
		return u.Path
	}
	return u.Path + "?" + u.RawQuery
}
