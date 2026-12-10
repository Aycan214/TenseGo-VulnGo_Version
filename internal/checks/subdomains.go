package checks

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/version"
)

var (
	ruleTakeover = scanner.Rule{
		ID: "subdomains.takeover", Title: "Subdomain can be taken over", Severity: scanner.SeverityHigh,
		CWE: "CWE-284", OWASP: owaspA05,
		Description: "A DNS record still points a subdomain at a third-party service (GitHub Pages, S3, Azure, Heroku…) where the site, app or bucket no longer exists. Anyone can claim that name on the service and serve their own content under your domain: phishing pages, malware, or reading cookies scoped to your domain.",
		Remediation: "Delete the DNS record if the subdomain is no longer used, or re-create the resource on the service. When you retire a cloud resource, remove its DNS record first.",
		References:  []string{"https://github.com/EdOverflow/can-i-take-over-xyz", "https://developer.mozilla.org/docs/Web/Security/Subdomain_takeovers"},
	}
	ruleDanglingDNS = scanner.Rule{
		ID: "subdomains.dangling-cname", Title: "Subdomain points to a host that no longer exists", Severity: scanner.SeverityMedium,
		CWE: "CWE-284", OWASP: owaspA05,
		Description: "A CNAME record points a subdomain at a third-party host name that does not resolve any more. If someone can register that name, they control the subdomain.",
		Remediation: "Remove the CNAME record, or point it at a host you control.",
		References:  []string{"https://developer.mozilla.org/docs/Web/Security/Subdomain_takeovers"},
	}
	ruleStagingExposed = scanner.Rule{
		ID: "subdomains.staging-exposed", Title: "Staging or development site is public", Severity: scanner.SeverityMedium,
		CWE: "CWE-668", OWASP: owaspA05,
		Description: "A staging, development or test subdomain answers anyone without a login. These environments often run in debug mode, with test accounts, weaker settings and unreleased features, and search engines can index them as a duplicate of your site.",
		Remediation: "Put non-production environments behind authentication (HTTP basic auth, your SSO, Cloudflare Access, Vercel / Netlify password protection) or an IP allowlist, and send `X-Robots-Tag: noindex`.",
	}
	ruleSubdomainInventory = scanner.Rule{
		ID: "subdomains.inventory", Title: "Subdomains visible in public certificate logs", Severity: scanner.SeverityInfo,
		CWE:         "CWE-200",
		Description: "Every TLS certificate is published in Certificate Transparency logs, so these subdomains are public knowledge, and attackers look there first. Make sure each one is still needed, maintained and patched.",
		Remediation: "Retire subdomains you no longer use (DNS record and server), and keep the rest on the same security baseline as the main site.",
		References:  []string{"https://certificate.transparency.dev/"},
	}
)

// takeoverService describes a hosting service on which a dangling subdomain
// can be claimed by someone else (after can-i-take-over-xyz).
type takeoverService struct {
	name     string
	suffixes []string // CNAME targets on this service
	body     string   // response text when the resource is gone
	nxdomain bool     // a CNAME target that does not resolve is enough
	edge     bool     // takeover is possible only under conditions: medium
}

var takeoverServices = []takeoverService{
	{name: "GitHub Pages", suffixes: []string{"github.io"}, body: "There isn't a GitHub Pages site here"},
	{name: "AWS S3", suffixes: []string{"amazonaws.com"}, body: "NoSuchBucket"},
	{name: "AWS Elastic Beanstalk", suffixes: []string{"elasticbeanstalk.com"}, nxdomain: true},
	{name: "Microsoft Azure", suffixes: []string{"azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net",
		"blob.core.windows.net", "azure-api.net", "azureedge.net", "azurecontainer.io", "azurestaticapps.net"}, nxdomain: true},
	{name: "Bitbucket", suffixes: []string{"bitbucket.io"}, body: "Repository not found"},
	{name: "Pantheon", suffixes: []string{"pantheonsite.io"}, body: "The gods are wise"},
	{name: "Surge.sh", suffixes: []string{"surge.sh"}, body: "project not found"},
	{name: "Read the Docs", suffixes: []string{"readthedocs.io"}, body: "unknown to Read the Docs"},
	{name: "Help Scout", suffixes: []string{"helpscoutdocs.com"}, body: "No settings were found for this company"},
	{name: "Agile CRM", suffixes: []string{"agilecrm.com"}, body: "Sorry, this page is no longer available"},
	{name: "WordPress.com", suffixes: []string{"wordpress.com"}, body: "Do you want to register"},
	{name: "Heroku", suffixes: []string{"herokuapp.com", "herokudns.com", "herokussl.com"}, body: "no-such-app", edge: true},
	{name: "Shopify", suffixes: []string{"myshopify.com"}, body: "Sorry, this shop is currently unavailable", edge: true},
	{name: "Fastly", suffixes: []string{"fastly.net"}, body: "Fastly error: unknown domain", edge: true},
	{name: "Netlify", suffixes: []string{"netlify.app", "netlify.com"}, body: "Not Found - Request ID", edge: true},
	{name: "Tumblr", suffixes: []string{"domains.tumblr.com"}, body: "Whatever you were looking for doesn't currently exist at this address", edge: true},
	{name: "Zendesk", suffixes: []string{"zendesk.com"}, body: "Help Center Closed", edge: true},
	{name: "Unbounce", suffixes: []string{"unbouncepages.com"}, body: "The requested URL was not found on this server", edge: true},
}

func serviceFor(cname string) *takeoverService {
	for i := range takeoverServices {
		for _, s := range takeoverServices[i].suffixes {
			if cname == s || strings.HasSuffix(cname, "."+s) {
				return &takeoverServices[i]
			}
		}
	}
	return nil
}

// sharedPlatformSuffixes are hosting domains shared by many customers.
// A site on myapp.vercel.app does not own vercel.app: its subdomains and email
// records belong to the platform and must not be scanned.
var sharedPlatformSuffixes = []string{
	"vercel.app", "netlify.app", "github.io", "gitlab.io", "herokuapp.com", "pages.dev", "workers.dev", "web.app",
	"firebaseapp.com", "azurewebsites.net", "azurestaticapps.net", "cloudfront.net", "amazonaws.com", "appspot.com",
	"onrender.com", "fly.dev", "railway.app", "surge.sh", "glitch.me", "replit.app", "repl.co", "replit.dev",
	"lovable.app", "webflow.io", "wixsite.com", "myshopify.com", "blogspot.com", "wordpress.com", "ngrok.io",
	"ngrok-free.app", "ngrok.app", "trycloudflare.com", "deno.dev", "bubbleapps.io", "framer.website", "framer.app",
	"carrd.co", "squarespace.com", "pythonanywhere.com", "koyeb.app", "ondigitalocean.app", "netlify.com",
}

func platformSuffix(host string) string {
	for _, s := range sharedPlatformSuffixes {
		if host == s || strings.HasSuffix(host, "."+s) {
			return s
		}
	}
	return ""
}

// hostResolver is the subset of *net.Resolver used here (replaced in tests).
type hostResolver interface {
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

var (
	hostLookup     hostResolver = net.DefaultResolver
	ctLogURL                    = "https://crt.sh/"
	certSpotterURL              = "https://api.certspotter.com/v1/issuances"
	ctSource                    = ctSubdomains
	// externalClient talks to third parties (crt.sh) and probeClient to other
	// subdomains. Neither is the target's client, so the user's -H headers are
	// never sent to them.
	externalClient = &http.Client{Timeout: 15 * time.Second}
	probeClient    = &http.Client{
		Timeout: 8 * time.Second,
		// Only a fingerprint is read and nothing is sent, so a certificate
		// mismatch (typical for a dangling subdomain) must not hide the page.
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, Proxy: http.ProxyFromEnvironment}, //nolint:gosec
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
)

// commonSubdomains are looked up in DNS when certificate logs miss them (for
// example sites behind a wildcard certificate).
var commonSubdomains = []string{
	"www", "staging", "stage", "stg", "dev", "test", "qa", "uat", "preview", "beta", "demo", "old", "legacy",
	"new", "admin", "api", "app", "blog", "shop", "store", "cdn", "static", "docs", "help", "support",
	"status", "portal", "dashboard", "mail", "panel",
}

const (
	maxSubdomains    = 150
	maxProbes        = 40
	subdomainWorkers = 10
	ctMaxBody        = 16 << 20
	probeMaxBody     = 64 << 10
)

var noindexMeta = regexp.MustCompile(`(?i)<meta[^>]+name\s*=\s*["']?robots["']?[^>]+noindex`)

type subdomainsCheck struct{}

// Subdomains finds subdomains in Certificate Transparency logs and DNS and
// looks for takeovers and public staging environments.
func Subdomains() scanner.Check { return subdomainsCheck{} }

func (subdomainsCheck) ID() string   { return "subdomains" }
func (subdomainsCheck) Name() string { return "Subdomains" }
func (subdomainsCheck) Description() string {
	return "Subdomains from certificate transparency logs (crt.sh) and DNS: takeovers of dangling records, public staging/dev sites, inventory"
}
func (subdomainsCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleTakeover, ruleDanglingDNS, ruleStagingExposed, ruleSubdomainInventory}
}

type subProbe struct {
	name     string
	cname    string
	service  *takeoverService
	dangling bool // the CNAME target does not resolve
	url      string
	status   int
	body     string
	noindex  bool
}

func (subdomainsCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	host := strings.ToLower(strings.TrimSuffix(t.URL.Hostname(), "."))
	if isLocalHost(host) || isIPAddress(host) || !strings.Contains(host, ".") {
		return nil, scanner.NotApplicable("needs a public domain name")
	}
	if p := platformSuffix(host); p != "" {
		return nil, scanner.NotApplicable("the site runs on the shared platform domain " + p + ", whose subdomains belong to other customers")
	}
	domain := registrableDomain(host)

	names, ctErr := ctSource(ctx, domain)
	candidates := map[string]bool{}
	for _, n := range names {
		if len(candidates) >= maxSubdomains {
			break
		}
		candidates[n] = true
	}
	if !wildcardDNS(ctx, domain) {
		for _, label := range commonSubdomains {
			candidates[label+"."+domain] = true
		}
	}
	delete(candidates, host) // the target itself is scanned by the other checks
	list := make([]string, 0, len(candidates))
	for n := range candidates {
		list = append(list, n)
	}
	slices.Sort(list)

	probes := probeAll(ctx, list, host)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	var findings []scanner.Finding
	var live []string
	for _, p := range probes {
		live = append(live, p.name)
		switch {
		case p.service != nil && p.dangling && p.service.nxdomain:
			findings = append(findings, takeoverFinding(p, fmt.Sprintf("%s → CNAME %s (%s), which no longer exists", p.name, p.cname, p.service.name)))
		case p.service != nil && p.service.body != "" && strings.Contains(p.body, p.service.body):
			findings = append(findings, takeoverFinding(p, fmt.Sprintf("%s → CNAME %s (%s), which answers %q", p.name, p.cname, p.service.name, p.service.body)))
		case p.dangling && registrableDomain(p.cname) != domain:
			findings = append(findings, scanner.NewFinding(ruleDanglingDNS, "dns://"+p.name+"/",
				fmt.Sprintf("%s → CNAME %s, which does not resolve", p.name, p.cname), p.name))
		}
		if isStagingHost(p.name) && p.status == http.StatusOK {
			ev := p.name + " answers 200 without a login"
			if !p.noindex {
				ev += " and has no noindex, so search engines can index it"
			}
			findings = append(findings, scanner.NewFinding(ruleStagingExposed, p.url, ev, p.name))
		}
	}

	if len(live) > 0 || ctErr != nil {
		ev := fmt.Sprintf("%d subdomain(s) of %s: %s", len(live), domain, joinLimited(live, 15))
		if len(live) == 0 {
			ev = "no subdomains found"
		}
		if ctErr != nil {
			ev += " (certificate logs could not be read, so only common names were checked)"
		}
		findings = append(findings, scanner.NewFinding(ruleSubdomainInventory, "dns://"+domain+"/", ev, ""))
	}
	return findings, ctx.Err()
}

func takeoverFinding(p subProbe, evidence string) scanner.Finding {
	loc := p.url
	if loc == "" {
		loc = "dns://" + p.name + "/"
	}
	f := scanner.NewFinding(ruleTakeover, loc, evidence, p.name)
	if p.service.edge {
		f.Severity = scanner.SeverityMedium
		f.Evidence += "; on this service a takeover is possible only under some conditions, verify it"
	}
	return f
}

// probeAll resolves every candidate and fetches the ones worth a look (a CNAME
// to a takeover-prone service, or a staging-like name). Names that do not
// exist in DNS are dropped.
func probeAll(ctx context.Context, names []string, target string) []subProbe {
	var (
		mu      sync.Mutex
		out     []subProbe
		fetched int
		wg      sync.WaitGroup
	)
	jobs := make(chan string)
	for range subdomainWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range jobs {
				p, ok := resolveSubdomain(ctx, name)
				if !ok {
					continue
				}
				wantHTTP := !p.dangling && ((p.service != nil && p.service.body != "") || isStagingHost(name))
				mu.Lock()
				if wantHTTP && fetched < maxProbes {
					fetched++
				} else {
					wantHTTP = false
				}
				mu.Unlock()
				if wantHTTP {
					fetchSubdomain(ctx, &p)
				}
				mu.Lock()
				out = append(out, p)
				mu.Unlock()
			}
		}()
	}
	for _, n := range names {
		if ctx.Err() != nil {
			break
		}
		jobs <- n
	}
	close(jobs)
	wg.Wait()
	slices.SortFunc(out, func(a, b subProbe) int { return strings.Compare(a.name, b.name) })
	return out
}

func resolveSubdomain(ctx context.Context, name string) (subProbe, bool) {
	p := subProbe{name: name}
	cname, err := hostLookup.LookupCNAME(ctx, name)
	if err != nil {
		return p, false
	}
	cname = strings.ToLower(strings.TrimSuffix(cname, "."))
	if cname == "" || cname == name {
		return p, true
	}
	p.cname = cname
	p.service = serviceFor(cname)
	if _, err := hostLookup.LookupHost(ctx, cname); err != nil && isNotFound(err) {
		p.dangling = true
	}
	return p, true
}

func fetchSubdomain(ctx context.Context, p *subProbe) {
	for _, scheme := range []string{"https", "http"} {
		u := scheme + "://" + p.name + "/"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return
		}
		req.Header.Set("User-Agent", "vulngo/"+version.String()+" (launch preflight scanner)")
		resp, err := probeClient.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, probeMaxBody))
		resp.Body.Close()
		p.url, p.status, p.body = u, resp.StatusCode, string(body)
		p.noindex = strings.Contains(strings.ToLower(resp.Header.Get("X-Robots-Tag")), "noindex") || noindexMeta.Match(body)
		return
	}
}

// wildcardDNS reports whether every name under domain resolves, in which case
// guessing common names proves nothing.
func wildcardDNS(ctx context.Context, domain string) bool {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	_, err := hostLookup.LookupHost(ctx, "vulngo-"+hex.EncodeToString(b)+"."+domain)
	return err == nil
}

// ctSubdomains reads host names under domain from Certificate Transparency
// logs. Cert Spotter and crt.sh are asked in parallel because crt.sh is often
// overloaded; whatever answers in time is merged.
func ctSubdomains(ctx context.Context, domain string) ([]string, error) {
	type result struct {
		names []string
		err   error
	}
	sources := []func(context.Context, string) ([]string, error){certSpotterNames, crtShNames}
	results := make(chan result, len(sources))
	for _, src := range sources {
		go func() {
			names, err := src(ctx, domain)
			results <- result{names, err}
		}()
	}
	seen := map[string]bool{}
	var errs []error
	for range sources {
		r := <-results
		if r.err != nil {
			errs = append(errs, r.err)
			continue
		}
		for _, n := range r.names {
			seen[n] = true
		}
	}
	if len(errs) == len(sources) {
		return nil, errors.Join(errs...)
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	slices.Sort(out)
	return out, nil
}

// certSpotterNames uses the Cert Spotter API (current certificates).
func certSpotterNames(ctx context.Context, domain string) ([]string, error) {
	q := url.Values{"domain": {domain}, "include_subdomains": {"true"}, "expand": {"dns_names"}}
	return ctQuery(ctx, certSpotterURL+"?"+q.Encode(), domain, 10*time.Second, func(dec *json.Decoder) ([]string, error) {
		var e struct {
			DNSNames []string `json:"dns_names"`
		}
		err := dec.Decode(&e)
		return e.DNSNames, err
	})
}

// crtShNames uses crt.sh, which also lists expired certificates.
func crtShNames(ctx context.Context, domain string) ([]string, error) {
	q := url.Values{"q": {"%." + domain}, "output": {"json"}}
	return ctQuery(ctx, ctLogURL+"?"+q.Encode(), domain, 9*time.Second, func(dec *json.Decoder) ([]string, error) {
		var e struct {
			Names string `json:"name_value"`
			CN    string `json:"common_name"`
		}
		err := dec.Decode(&e)
		return strings.Fields(e.Names + "\n" + e.CN), err
	})
}

// ctQuery reads a JSON array of certificate entries and keeps the host names
// under domain. A truncated answer still yields the names read so far.
func ctQuery(ctx context.Context, u, domain string, timeout time.Duration, entry func(*json.Decoder) ([]string, error)) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "vulngo/"+version.String())
	resp, err := externalClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d", req.URL.Host, resp.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, ctMaxBody))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return nil, fmt.Errorf("%s returned an unexpected answer", req.URL.Host)
	}
	var out []string
	for dec.More() {
		names, err := entry(dec)
		if err != nil {
			break
		}
		for _, n := range names {
			n = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(n), "*."), ".")
			if n != domain && strings.HasSuffix(n, "."+domain) && !strings.ContainsAny(n, "*@/: ") {
				out = append(out, n)
			}
		}
	}
	return out, nil
}
