package checks

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleVulnerableLibrary = scanner.Rule{
		ID: "libraries.vulnerable", Title: "JavaScript library with known vulnerabilities", Severity: scanner.SeverityMedium,
		CWE: "CWE-1395", OWASP: owaspA06,
		Description: "The page loads a version of a popular JavaScript library with publicly known vulnerabilities (CVEs). Exploits for these are documented and automated scanners look for them.",
		Remediation: "Upgrade the library to the fixed version (or later) and re-test the pages that use it. Prefer installing it through npm so `npm audit` keeps watching it.",
	}
	ruleEOLLibrary = scanner.Rule{
		ID: "libraries.end-of-life", Title: "JavaScript library is no longer maintained", Severity: scanner.SeverityMedium,
		CWE: "CWE-1104", OWASP: owaspA06,
		Description: "The page uses a library version that reached end of life. New vulnerabilities in it will not be fixed.",
		Remediation: "Plan a migration to a supported major version or a maintained alternative.",
	}
)

var cvePattern = regexp.MustCompile(`CVE-\d{4}-\d+`)

type libVuln struct {
	from, below string // affected range [from, below); empty from = all older versions
	ids         string
	what        string
	severity    scanner.Severity
}

type jsLibrary struct {
	name     string
	urlRe    *regexp.Regexp // version from the script URL (CDN paths, ?ver=)
	bodyRe   *regexp.Regexp // version from the file's license banner
	fixed    string
	vulns    []libVuln
	eolBelow string // versions below this are end of life
	eolNote  string
}

// A small, curated table of the libraries most often found outdated on
// production sites. Versions come from the projects' advisories.
var jsLibraries = []jsLibrary{
	{
		name:   "jQuery",
		urlRe:  regexp.MustCompile(`(?i)jquery(?:[-@/]v?|(?:\.min)?\.js\?ver=)(\d+\.\d+\.\d+)`),
		bodyRe: regexp.MustCompile(`/\*!\s*jQuery v(\d+\.\d+\.\d+)|jQuery JavaScript Library v(\d+\.\d+\.\d+)`),
		fixed:  "3.5.0",
		vulns: []libVuln{
			{below: "1.9.0", ids: "CVE-2012-6708", what: "XSS via selector strings"},
			{below: "3.0.0", ids: "CVE-2015-9251", what: "XSS via cross-domain AJAX responses"},
			{below: "3.4.0", ids: "CVE-2019-11358", what: "prototype pollution in jQuery.extend"},
			{below: "3.5.0", ids: "CVE-2020-11022, CVE-2020-11023", what: "XSS when passing HTML to DOM manipulation methods"},
		},
	},
	{
		name:   "jQuery UI",
		urlRe:  regexp.MustCompile(`(?i)jquery-?ui[-@/]v?(\d+\.\d+\.\d+)|code\.jquery\.com/ui/(\d+\.\d+\.\d+)`),
		bodyRe: regexp.MustCompile(`jQuery UI - v(\d+\.\d+\.\d+)`),
		fixed:  "1.13.2",
		vulns: []libVuln{
			{below: "1.13.0", ids: "CVE-2021-41182, CVE-2021-41183, CVE-2021-41184", what: "XSS in datepicker and position options"},
			{below: "1.13.2", ids: "CVE-2022-31160", what: "XSS in checkboxradio labels"},
		},
	},
	{
		name:   "Bootstrap",
		urlRe:  regexp.MustCompile(`(?i)bootstrap[-@/]v?(\d+\.\d+\.\d+)`),
		bodyRe: regexp.MustCompile(`(?m)^\s*\*\s*Bootstrap v(\d+\.\d+\.\d+) \(https?://getbootstrap\.com`),
		fixed:  "5.x (or at least 3.4.1 / 4.3.1)",
		vulns: []libVuln{
			{from: "3.0.0", below: "3.4.0", ids: "CVE-2018-14040, CVE-2018-14042", what: "XSS in collapse and tooltip data attributes"},
			{from: "3.0.0", below: "3.4.1", ids: "CVE-2019-8331", what: "XSS in tooltip/popover data-template"},
			{from: "4.0.0", below: "4.1.2", ids: "CVE-2018-14040, CVE-2018-14041, CVE-2018-14042", what: "XSS in collapse, scrollspy and tooltip data attributes"},
			{from: "4.0.0", below: "4.3.1", ids: "CVE-2019-8331", what: "XSS in tooltip/popover data-template"},
		},
		eolBelow: "5.0.0",
		eolNote:  "Bootstrap 3 and 4 reached end of life and no longer receive security fixes",
	},
	{
		name:     "AngularJS",
		urlRe:    regexp.MustCompile(`(?i)angular(?:js|\.js)?[-@/](1\.\d+\.\d+)`),
		bodyRe:   regexp.MustCompile(`AngularJS v(1\.\d+\.\d+)`),
		eolBelow: "2.0.0",
		eolNote:  "AngularJS (1.x) reached end of life on 31 December 2021; known XSS issues will not be fixed",
	},
	{
		name:  "Lodash",
		urlRe: regexp.MustCompile(`(?i)lodash(?:\.js)?[-@/]v?(\d+\.\d+\.\d+)`),
		// Full build: VERSION is followed by LARGE_ARRAY_SIZE; minified builds
		// keep the same constants next to each other ("4.17.15",o=200,f="Unsupported core-js use…").
		bodyRe: regexp.MustCompile(`var VERSION = '(4\.\d+\.\d+)';\s+/\*\* Used as the size to enable large array|"(4\.\d+\.\d+)",\w{1,3}=200,\w{1,3}="Unsupported core-js use`),
		fixed:  "4.17.21",
		vulns: []libVuln{
			{below: "4.17.12", ids: "CVE-2019-10744", what: "prototype pollution in defaultsDeep"},
			{below: "4.17.21", ids: "CVE-2021-23337", what: "command injection through template"},
		},
	},
	{
		name:   "Moment.js",
		urlRe:  regexp.MustCompile(`(?i)moment(?:\.js)?[-@/]v?(\d+\.\d+\.\d+)`),
		bodyRe: regexp.MustCompile(`(?m)^//! moment\.js\s*\n//! version : (\d+\.\d+\.\d+)`),
		fixed:  "2.29.4",
		vulns: []libVuln{
			{from: "2.18.0", below: "2.29.4", ids: "CVE-2022-31129", what: "ReDoS when parsing user-supplied dates", severity: scanner.SeverityLow},
		},
	},
}

type librariesCheck struct{}

// Libraries detects outdated JavaScript libraries with known vulnerabilities.
func Libraries() scanner.Check { return librariesCheck{} }

func (librariesCheck) ID() string   { return "libraries" }
func (librariesCheck) Name() string { return "Outdated JS libraries" }
func (librariesCheck) Description() string {
	return "jQuery, jQuery UI, Bootstrap, AngularJS, Lodash and Moment.js versions with known CVEs or end of life, scripts from compromised CDNs (polyfill.io), CDN files without Subresource Integrity"
}
func (librariesCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleVulnerableLibrary, ruleEOLLibrary, ruleCompromisedCDN, ruleSRIMissing}
}

type detection struct {
	lib     *jsLibrary
	version string
	source  string
}

func (librariesCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	_, p, err := mainPage(ctx, t)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errNotHTML
	}
	found := make(map[string]detection)
	record := func(lib *jsLibrary, version, source string) {
		if _, dup := found[lib.name]; !dup && version != "" {
			found[lib.name] = detection{lib: lib, version: version, source: source}
		}
	}

	// Every script URL on every crawled page, third-party CDNs included: the
	// version is in the URL, so no request to the CDN is needed.
	s, err := siteCrawl(ctx, t)
	if err != nil {
		return nil, err
	}
	allScripts, sameSite := siteScripts(s)
	for _, u := range allScripts {
		for i := range jsLibraries {
			if m := jsLibraries[i].urlRe.FindStringSubmatch(u); m != nil {
				record(&jsLibraries[i], firstGroup(m), u)
			}
		}
	}
	// Pages and same-site scripts (and bundles) carry the library's license banner.
	sources := append(pageSources(s), fetchAll(ctx, t, sameSite, maxScriptBytes)...)
	for _, src := range sources {
		for i := range jsLibraries {
			if m := jsLibraries[i].bodyRe.FindSubmatch(src.resp.Body); m != nil {
				record(&jsLibraries[i], firstGroupBytes(m), src.url)
			}
		}
	}

	// Every library version found is checked against OSV's npm advisories;
	// the curated table still reports end-of-life versions, and stands in
	// for OSV when it can't be asked (--offline, no network).
	var findings []scanner.Finding
	var checked map[string]bool
	osvOK := false
	if !t.Offline() {
		var osvFindings []scanner.Finding
		osvFindings, checked, osvOK = osvLibraryFindings(ctx, mergeCurated(siteLibraries(allScripts, sources), found))
		findings = append(findings, osvFindings...)
	}
	for _, d := range found {
		f, ok := assessLibrary(d)
		if !ok || (osvOK && f.RuleID == ruleVulnerableLibrary.ID && checked[curatedNpm[d.lib.name]]) {
			continue
		}
		findings = append(findings, f)
	}
	slices.SortFunc(findings, func(a, b scanner.Finding) int { return strings.Compare(a.Title, b.Title) })
	findings = append(findings, supplyChain(t, s)...)
	return findings, ctx.Err()
}

func assessLibrary(d detection) (scanner.Finding, bool) {
	var ids []string
	sev := scanner.SeverityInfo
	for _, v := range d.lib.vulns {
		if (v.from == "" || compareVersions(d.version, v.from) >= 0) && compareVersions(d.version, v.below) < 0 {
			ids = append(ids, v.ids+" ("+v.what+")")
			vs := v.severity
			if vs == scanner.SeverityInfo {
				vs = scanner.SeverityMedium
			}
			sev = max(sev, vs)
		}
	}
	where := shortURL(d.source)
	if len(ids) > 0 {
		// Upgrade target first: evidence is truncated in reports.
		f := scanner.NewFinding(ruleVulnerableLibrary, d.source,
			fmt.Sprintf("%s %s (upgrade to %s): %s", d.lib.name, d.version, d.lib.fixed, strings.Join(ids, "; ")), d.lib.name)
		f.Title = fmt.Sprintf("%s %s has known vulnerabilities", d.lib.name, d.version)
		f.Severity = sev
		for _, id := range cvePattern.FindAllString(strings.Join(ids, " "), 3) {
			f.References = append(f.References, "https://nvd.nist.gov/vuln/detail/"+id)
		}
		return f, true
	}
	if d.lib.eolBelow != "" && compareVersions(d.version, d.lib.eolBelow) < 0 {
		f := scanner.NewFinding(ruleEOLLibrary, d.source, fmt.Sprintf("%s %s in %s: %s", d.lib.name, d.version, where, d.lib.eolNote), d.lib.name)
		f.Title = fmt.Sprintf("%s %s is end of life", d.lib.name, d.version)
		return f, true
	}
	return scanner.Finding{}, false
}

// compareVersions compares dotted numeric versions ("3.4.1" < "3.10.0").
func compareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(pa), len(pb)) {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func firstGroup(m []string) string {
	for _, g := range m[1:] {
		if g != "" {
			return g
		}
	}
	return ""
}

func firstGroupBytes(m [][]byte) string {
	for _, g := range m[1:] {
		if len(g) > 0 {
			return string(g)
		}
	}
	return ""
}

var (
	ruleCompromisedCDN = scanner.Rule{
		ID: "libraries.compromised-cdn", Title: "Script loaded from a compromised CDN", Severity: scanner.SeverityCritical,
		CWE: "CWE-829", OWASP: owaspA08,
		Description: "The page loads JavaScript from a domain that was taken over and used to inject malware into visitors' browsers (the polyfill.io supply-chain attack of 2024 hit more than 100,000 sites; bootcss / bootcdn / staticfile belong to the same operator). Whoever controls the domain controls your page.",
		Remediation: "Remove the script tag now. Modern browsers rarely need polyfills; if you do, self-host the file or use a trusted mirror (e.g. cdnjs.cloudflare.com/polyfill), and add Subresource Integrity to third-party files.",
		References:  []string{"https://sansec.io/research/polyfill-supply-chain-attack"},
	}
	ruleSRIMissing = scanner.Rule{
		ID: "libraries.sri-missing", Title: "CDN files loaded without integrity check", Severity: scanner.SeverityLow,
		CWE: "CWE-353", OWASP: owaspA08,
		Description: "Fixed-version files from public CDNs (cdnjs, jsDelivr, unpkg, code.jquery.com…) are loaded without an `integrity` attribute. If the CDN or the package is compromised, the browser runs the modified code on your site without complaint.",
		Remediation: "Add Subresource Integrity: `<script src=\"…\" integrity=\"sha384-…\" crossorigin=\"anonymous\">`. cdnjs and jsDelivr show the hash next to each file; or self-host the file.",
		References:  []string{"https://developer.mozilla.org/docs/Web/Security/Subresource_Integrity"},
	}
)

// Domains that served malware in the 2024 polyfill.io supply-chain attack.
var compromisedCDNs = []string{"polyfill.io", "polyfill.com", "bootcss.com", "bootcdn.net", "staticfile.org", "staticfile.net", "polyfillcache.com", "polyfill.site"}

// Static, versioned file CDNs: here a file never changes, so SRI is practical.
// Dynamic third-party scripts (analytics, Stripe.js, tag managers) change by
// design and are deliberately not flagged.
var staticCDNs = []string{"cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "code.jquery.com", "stackpath.bootstrapcdn.com",
	"maxcdn.bootstrapcdn.com", "ajax.googleapis.com", "ajax.aspnetcdn.com", "cdn.datatables.net", "cdn.skypack.dev", "esm.sh"}

func hostIn(host string, domains []string) bool {
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// supplyChain looks at the third-party scripts and stylesheets of every page.
func supplyChain(t *scanner.Target, s *site) []scanner.Finding {
	var compromised, noSRI, noSRIPages []string
	seen := map[string]bool{}
	for _, sp := range s.pages {
		var tags []htmlTag
		tags = append(tags, sp.page.find("script")...)
		for _, l := range sp.page.find("link") {
			if strings.Contains(strings.ToLower(l.attr("rel")), "stylesheet") {
				tags = append(tags, l)
			}
		}
		for _, tag := range tags {
			ref := tag.attr("src")
			if tag.name == "link" {
				ref = tag.attr("href")
			}
			u, ok := sp.page.resolve(ref)
			if !ok || ref == "" {
				continue
			}
			host := strings.ToLower(u.Hostname())
			key := u.String()
			switch {
			case hostIn(host, compromisedCDNs):
				if !seen["c|"+key] {
					seen["c|"+key] = true
					compromised = append(compromised, key)
				}
			case hostIn(host, staticCDNs) && strings.TrimSpace(tag.attr("integrity")) == "":
				if !seen["s|"+key] {
					seen["s|"+key] = true
					noSRI = append(noSRI, shortURL(key))
					if len(noSRIPages) == 0 || noSRIPages[len(noSRIPages)-1] != sp.resp.URL {
						noSRIPages = append(noSRIPages, sp.resp.URL)
					}
				}
			}
		}
	}
	var findings []scanner.Finding
	if len(compromised) > 0 {
		findings = append(findings, siteFinding(ruleCompromisedCDN, t, []string{s.pages[0].resp.URL}, joinLimited(compromised, 3), ""))
	}
	if len(noSRI) > 0 {
		findings = append(findings, siteFinding(ruleSRIMissing, t, noSRIPages,
			fmt.Sprintf("%d CDN file(s) without integrity: %s", len(noSRI), joinLimited(noSRI, 3)), ""))
	}
	return findings
}

// curatedNpm names the curated libraries' npm packages.
var curatedNpm = map[string]string{"jQuery": "jquery", "jQuery UI": "jquery-ui", "Bootstrap": "bootstrap", "AngularJS": "angular", "Lodash": "lodash", "Moment.js": "moment"}

// mergeCurated adds the curated table's detections to the generic ones.
func mergeCurated(generic map[string]detectedLib, curated map[string]detection) map[string]detectedLib {
	for name, d := range curated {
		if npm := curatedNpm[name]; npm != "" {
			if _, ok := generic[npm]; !ok {
				generic[npm] = detectedLib{version: d.version, source: d.source}
			}
		}
	}
	return generic
}
