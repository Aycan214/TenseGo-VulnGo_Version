package checks

import (
	"context"
	"encoding/base64"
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
	ruleSecretExposed = scanner.Rule{
		ID: "frontend.secret-exposed", Title: "Secret key exposed in frontend code", Severity: scanner.SeverityCritical,
		CWE: "CWE-798", OWASP: owaspA07,
		Description: "A server-side secret (payment, cloud, source control or AI provider key) is shipped to every visitor's browser. Anyone can extract it from the page or JavaScript bundle.",
		Remediation: "Revoke and rotate the key now, then move the call that needs it to your backend. Only publishable keys (e.g. Stripe pk_live_) belong in frontend code; check that build-time env vars with prefixes like NEXT_PUBLIC_ / VITE_ / REACT_APP_ never hold secrets.",
	}
	ruleGoogleKey = scanner.Rule{
		ID: "frontend.google-api-key", Title: "Google API key in frontend code", Severity: scanner.SeverityInfo,
		CWE: "CWE-798", OWASP: owaspA07,
		Description: "Google API keys for Maps/Firebase are designed to be public, but an unrestricted key can be abused on your bill or for other Google APIs.",
		Remediation: "In Google Cloud Console, restrict the key to your HTTP referrers and to the specific APIs it needs.",
	}
	ruleSourceMap = scanner.Rule{
		ID: "frontend.sourcemap-exposed", Title: "JavaScript source maps are publicly accessible", Severity: scanner.SeverityMedium,
		CWE: "CWE-540", OWASP: owaspA05,
		Description: "Source maps reconstruct your original, unminified source code (with comments and file structure), revealing internal logic, API routes and sometimes secrets.",
		Remediation: "Don't deploy .map files to production, or upload them only to your error tracker. Vite: `build.sourcemap: false` (or 'hidden'); webpack: `devtool: false` or 'hidden-source-map'; Next.js: `productionBrowserSourceMaps: false`.",
	}
)

type secretPattern struct {
	name     string
	re       *regexp.Regexp
	severity scanner.Severity
}

var secretPatterns = []secretPattern{
	{"Stripe live secret key", regexp.MustCompile(`\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b`), scanner.SeverityCritical},
	{"GitHub token", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b`), scanner.SeverityCritical},
	{"GitHub fine-grained token", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{60,}\b`), scanner.SeverityCritical},
	{"Private key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----`), scanner.SeverityCritical},
	{"AWS access key ID", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), scanner.SeverityHigh},
	{"Slack token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`), scanner.SeverityHigh},
	{"SendGrid API key", regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`), scanner.SeverityHigh},
	{"OpenAI API key", regexp.MustCompile(`\bsk-proj-[A-Za-z0-9_-]{40,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b`), scanner.SeverityHigh},
	{"Anthropic API key", regexp.MustCompile(`\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}`), scanner.SeverityHigh},
	// A JWT is only reported when its payload says role=service_role (see
	// secretValidators): the Supabase anon key is meant to be public.
	{"Supabase service_role key", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}`), scanner.SeverityCritical},
	{"Supabase secret key", regexp.MustCompile(`\bsb_secret_[A-Za-z0-9_-]{20,}`), scanner.SeverityCritical},
	{"Database URL with password", regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^\s:'"@/]{1,64}:[^\s'"@/]{3,128}@[^\s'"/]{3,255}`), scanner.SeverityCritical},
	{"GitLab token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`), scanner.SeverityCritical},
	{"npm token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`), scanner.SeverityCritical},
	{"Shopify access token", regexp.MustCompile(`\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b`), scanner.SeverityCritical},
	{"DigitalOcean token", regexp.MustCompile(`\bdo[opr]_v1_[a-f0-9]{64}\b`), scanner.SeverityCritical},
	{"PayPal / Braintree access token", regexp.MustCompile(`access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}`), scanner.SeverityCritical},
	{"Square access token", regexp.MustCompile(`\bsq0(?:atp|csp)-[0-9A-Za-z_-]{22,43}\b`), scanner.SeverityCritical},
	{"Mailgun API key", regexp.MustCompile(`\bkey-[0-9a-zA-Z]{32}\b`), scanner.SeverityHigh},
	{"Mailchimp API key", regexp.MustCompile(`\b[0-9a-f]{32}-us\d{1,2}\b`), scanner.SeverityHigh},
	{"Telegram bot token", regexp.MustCompile(`\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b`), scanner.SeverityHigh},
	{"Slack webhook URL", regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{24}`), scanner.SeverityHigh},
	{"Discord webhook URL", regexp.MustCompile(`https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{60,}`), scanner.SeverityMedium},
	{"Mapbox secret token", regexp.MustCompile(`\bsk\.eyJ[A-Za-z0-9_-]{50,}\.[A-Za-z0-9_-]{20,}`), scanner.SeverityHigh},
	{"Hugging Face token", regexp.MustCompile(`\bhf_[A-Za-z0-9]{34,}\b`), scanner.SeverityHigh},
	{"Replicate API token", regexp.MustCompile(`\br8_[A-Za-z0-9]{37}\b`), scanner.SeverityHigh},
	{"Groq API key", regexp.MustCompile(`\bgsk_[A-Za-z0-9]{52}\b`), scanner.SeverityHigh},
	{"xAI API key", regexp.MustCompile(`\bxai-[A-Za-z0-9]{80}\b`), scanner.SeverityHigh},
}

// secretValidators reject matches that have the shape of a secret but are not
// one (a public JWT, a placeholder connection string).
var secretValidators = map[string]func(string) bool{
	"Supabase service_role key":  isServiceRoleJWT,
	"Database URL with password": isRealDatabaseURL,
}

func isServiceRoleJWT(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return false
	}
	var claims struct {
		Role string `json:"role"`
	}
	return json.Unmarshal(payload, &claims) == nil && claims.Role == "service_role"
}

var placeholderDBPart = regexp.MustCompile(`(?i)^(?:password|passwd|pass|pwd|secret|changeme|example|xxx+|\*+|<[^>]*>|\$\{[^}]*\}|%[^%]*%|\{\{[^}]*\}\})$`)

func isRealDatabaseURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return false
	}
	pw, _ := u.User.Password()
	host := strings.ToLower(u.Hostname())
	if pw == "" || placeholderDBPart.MatchString(pw) || placeholderDBPart.MatchString(u.User.Username()) {
		return false
	}
	return !(host == "host" || host == "hostname" || strings.Contains(host, "example") || strings.HasPrefix(host, "<") || strings.HasPrefix(host, "$"))
}

var (
	googleKeyPattern = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)
	sourceMapComment = regexp.MustCompile(`//[#@]\s*sourceMappingURL=([^\s'"*]+)`)
)

const (
	maxGuessedMaps   = 5
	maxSourceMapBody = 64 << 10
)

type frontendCheck struct{}

// Frontend scans the page and its same-site JavaScript for secrets and source maps.
func Frontend() scanner.Check { return frontendCheck{} }

func (frontendCheck) ID() string   { return "frontend" }
func (frontendCheck) Name() string { return "Frontend secrets & source maps" }
func (frontendCheck) Description() string {
	return "API keys and private keys in HTML/JS bundles, publicly downloadable source maps"
}
func (frontendCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleSecretExposed, ruleGoogleKey, ruleSourceMap}
}

type secretHit struct {
	pattern  secretPattern
	location string
	masked   string
}

func (frontendCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	main, err := t.Main(ctx)
	if err != nil {
		return nil, mainPageError(err)
	}

	type source struct {
		url  string
		body string
		resp *scanner.Response
	}
	sources := []source{{url: main.URL, body: string(main.Body), resp: main}}

	if main.IsHTML() {
		// Every crawled page and the same-site scripts they load: route-level
		// bundles often hold keys the start page never loads.
		s, err := siteCrawl(ctx, t)
		if err != nil {
			return nil, err
		}
		var extra []source
		for _, a := range pageSources(s)[1:] {
			extra = append(extra, source{url: a.url, body: string(a.resp.Body), resp: a.resp})
		}
		_, scripts := siteScripts(s)
		for _, a := range fetchAll(ctx, t, scripts, maxScriptBytes) {
			extra = append(extra, source{url: a.url, body: string(a.resp.Body), resp: a.resp})
		}
		// Keep the start page first and sort the rest so results (and which
		// .map files get guessed) are stable.
		slices.SortFunc(extra, func(a, b source) int { return strings.Compare(a.url, b.url) })
		sources = append(sources, extra...)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	var findings []scanner.Finding
	seenSecret := make(map[string]bool)
	var mapCandidates []string
	guessed := 0

	for _, src := range sources {
		for _, p := range secretPatterns {
			for _, m := range p.re.FindAllString(src.body, 20) {
				if valid := secretValidators[p.name]; valid != nil && !valid(m) {
					continue
				}
				masked := maskSecret(m)
				if p.name == "Private key" {
					masked = m // the PEM header itself is not secret
				}
				key := p.name + "|" + masked
				if seenSecret[key] {
					continue
				}
				seenSecret[key] = true
				f := scanner.NewFinding(ruleSecretExposed, src.url, p.name+": "+masked, key)
				f.Severity = p.severity
				f.Title = p.name + " exposed in frontend code"
				findings = append(findings, f)
			}
		}
		for _, m := range googleKeyPattern.FindAllString(src.body, 3) {
			key := "google|" + maskSecret(m)
			if !seenSecret[key] {
				seenSecret[key] = true
				findings = append(findings, scanner.NewFinding(ruleGoogleKey, src.url, "Google API key: "+maskSecret(m), key))
			}
		}

		if src.url == main.URL {
			continue // source maps only for JavaScript files
		}
		if ref := sourceMapRef(src.body, src.resp); ref != "" {
			if abs := resolveRef(src.url, ref); abs != "" {
				mapCandidates = append(mapCandidates, abs)
			}
		} else if guessed < maxGuessedMaps {
			// Many builds strip the comment but still deploy the .map file.
			guessed++
			mapCandidates = append(mapCandidates, stripQuery(src.url)+".map")
		}
	}

	if exposed := exposedSourceMaps(ctx, t, mapCandidates); len(exposed) > 0 {
		evidence := fmt.Sprintf("%d source map(s) downloadable: %s", len(exposed), strings.Join(exposed[:min(3, len(exposed))], ", "))
		if len(exposed) > 3 {
			evidence += fmt.Sprintf(" and %d more", len(exposed)-3)
		}
		findings = append(findings, scanner.NewFinding(ruleSourceMap, exposed[0], evidence, ""))
	}
	return findings, ctx.Err()
}

func sourceMapRef(body string, resp *scanner.Response) string {
	if resp != nil {
		for _, h := range []string{"SourceMap", "X-SourceMap"} {
			if v := strings.TrimSpace(resp.Header.Get(h)); v != "" {
				return v
			}
		}
	}
	matches := sourceMapComment.FindAllStringSubmatch(body, -1)
	if len(matches) == 0 {
		return ""
	}
	ref := matches[len(matches)-1][1]
	if strings.HasPrefix(ref, "data:") {
		return "" // inline maps are part of the bundle itself
	}
	return ref
}

func resolveRef(baseURL, ref string) string {
	base, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return base.ResolveReference(r).String()
}

func stripQuery(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		return u[:i]
	}
	return u
}

func exposedSourceMaps(ctx context.Context, t *scanner.Target, candidates []string) []string {
	seen := make(map[string]bool)
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out []string
	)
	for _, c := range candidates {
		if seen[c] {
			continue
		}
		seen[c] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := t.Do(ctx, scanner.Request{URL: c, NoRedirect: true, MaxBody: maxSourceMapBody})
			if err != nil || resp.StatusCode != 200 {
				return
			}
			body := strings.TrimSpace(string(resp.Body))
			if strings.HasPrefix(body, "{") && strings.Contains(body, `"mappings"`) && strings.Contains(body, `"sources"`) {
				mu.Lock()
				out = append(out, c)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	slices.Sort(out)
	return out
}
