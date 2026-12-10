package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Errtu0/vulngo/internal/codebase"
	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/version"
)

var (
	// osvAPI and depsDevAPI are variables so tests can point them at a stub.
	osvAPI     = "https://api.osv.dev"
	depsDevAPI = "https://api.deps.dev"
)

const (
	maxOSVDetails    = 400
	maxLicenseLookup = 400
	osvBatchSize     = 1000
)

var (
	ruleDepsVulnerable = scanner.Rule{
		ID: "deps.vulnerable", Title: "Dependency with known vulnerabilities", Severity: scanner.SeverityHigh, CWE: "CWE-1395", OWASP: "A06:2021",
		Description: "A package pinned in a lockfile has published vulnerabilities (CVE / GitHub advisories, from the OSV database). Attackers scan for exactly these versions because the exploit is public.",
		Remediation: "Upgrade to the fixed version shown (npm update / npm audit fix, composer update, pip install -U, go get, bundle update), run the tests, and commit the new lockfile.",
		References:  []string{"https://osv.dev/"},
	}
	ruleDepsMalicious = scanner.Rule{
		ID: "deps.malicious", Title: "Known malicious package", Severity: scanner.SeverityCritical, CWE: "CWE-506", OWASP: "A08:2021",
		Description: "A package in the lockfile is listed as malicious in the OSV database (OpenSSF Malicious Packages): typosquats and hijacked packages that steal environment variables, keys and crypto wallets, often while being installed. It is dangerous even as a development dependency, because it runs on developer machines and in CI.",
		Remediation: "Remove the package and reinstall from a clean lockfile; treat every machine and CI runner that installed it as compromised: rotate the secrets they had access to (npm, GitHub, cloud and API tokens, .env values).",
		References:  []string{"https://github.com/ossf/malicious-packages"},
	}
	ruleDepsUnlocked = scanner.Rule{
		ID: "deps.no-lockfile", Title: "Dependencies are not pinned", Severity: scanner.SeverityLow, CWE: "CWE-1357", OWASP: "A06:2021",
		Description: "A manifest has no lockfile (or requirements without exact versions), so every install can pull different, possibly compromised or vulnerable versions, and vulnerabilities can't be checked precisely.",
		Remediation: "Commit the lockfile your package manager creates (package-lock.json, yarn.lock, pnpm-lock.yaml, composer.lock, poetry.lock, Gemfile.lock) or pin exact versions.",
	}
	ruleDepsSummary = scanner.Rule{
		ID: "deps.summary", Title: "Dependencies checked", Severity: scanner.SeverityInfo,
		Description: "Which lockfiles were read and how many packages were checked against the OSV vulnerability database.",
		Remediation: "No action needed.",
	}

	ruleLicenseRestrictive = scanner.Rule{
		ID: "licenses.restrictive", Title: "Dependency with a restrictive license", Severity: scanner.SeverityMedium,
		Description: "A runtime dependency is licensed under AGPL, SSPL, BUSL, Elastic or a non-commercial license. These can require you to publish your own source code when you offer the software over a network, or forbid commercial use.",
		Remediation: "Check the license with your lawyer; replace the package with a permissively licensed alternative or buy a commercial license from its authors.",
		References:  []string{"https://choosealicense.com/appendix/"},
	}
	ruleLicenseCopyleft = scanner.Rule{
		ID: "licenses.copyleft", Title: "Dependency with a copyleft (GPL) license", Severity: scanner.SeverityLow,
		Description: "A runtime dependency is licensed under the GPL or a similar copyleft license. If you distribute the software (JavaScript in the browser bundle, a mobile or desktop app, an on-premise installation), your code may have to be released under the same license.",
		Remediation: "Confirm how the package is used; for distributed code, replace it or obtain a commercial license.",
	}
	ruleLicenseUnknown = scanner.Rule{
		ID: "licenses.unknown", Title: "Dependencies without license information", Severity: scanner.SeverityInfo,
		Description: "No license was found for some runtime dependencies. Without a license, you have no right to use the code.",
		Remediation: "Look the packages up and replace any that have no license.",
	}
	ruleLicenseSummary = scanner.Rule{
		ID: "licenses.summary", Title: "Dependency licenses checked", Severity: scanner.SeverityInfo,
		Description: "The project's own license and how many runtime dependencies were checked.",
		Remediation: "No action needed.",
	}
)

// projectPackages parses the lockfiles once for the deps and licenses checks.
func projectPackages(t *scanner.Target, r *codebase.Repo) ([]codebase.Package, codebase.Lockfiles) {
	type result struct {
		pkgs []codebase.Package
		info codebase.Lockfiles
	}
	v, _ := t.Memo("code:packages", func() (any, error) {
		p, i := r.Packages()
		return result{p, i}, nil
	})
	res, _ := v.(result)
	return res.pkgs, res.info
}

// queryable reports whether a package may be sent to OSV / deps.dev: the
// project's own scoped npm packages stay private.
func queryable(p codebase.Package, ownScope string) bool {
	return !(ownScope != "" && p.Ecosystem == "npm" && strings.HasPrefix(p.Name, ownScope+"/"))
}

type depsCheck struct{ codeMarker }

// Deps checks lockfile packages against the OSV vulnerability database.
func Deps() scanner.Check { return depsCheck{} }

func (depsCheck) ID() string   { return "deps" }
func (depsCheck) Name() string { return "Vulnerable dependencies" }
func (depsCheck) Description() string {
	return "Packages in npm, yarn, pnpm, pip/poetry/uv/Pipfile, Composer, Go, Ruby, Cargo, Maven/Gradle and NuGet lockfiles with known CVEs (OSV database: package names and versions are sent to api.osv.dev unless --offline), manifests without a lockfile"
}
func (depsCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleDepsMalicious, ruleDepsVulnerable, ruleDepsUnlocked, ruleDepsSummary}
}

func (depsCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	pkgs, info := projectPackages(t, r)
	var findings []scanner.Finding
	for _, m := range info.Unlocked {
		file, _, _ := strings.Cut(m, " (")
		findings = append(findings, scanner.NewCodeFinding(ruleDepsUnlocked, file, 0, m, ""))
	}
	if len(pkgs) == 0 {
		if len(info.Read) == 0 && len(info.Unlocked) == 0 {
			return nil, scanner.NotApplicable("no dependency manifests or lockfiles found")
		}
		return findings, nil
	}
	summary := fmt.Sprintf("%d package version(s) in %s", len(pkgs), joinLimited(info.Read, 4))
	if t.Offline() {
		findings = append(findings, scanner.NewFinding(ruleDepsSummary, ".", summary+"; not checked for vulnerabilities (--offline)", ""))
		return findings, nil
	}
	own := r.OwnScope()
	var queried []codebase.Package
	for _, p := range pkgs {
		if queryable(p, own) {
			queried = append(queried, p)
		}
	}
	ids, err := osvQuery(ctx, queried)
	if err != nil {
		return findings, fmt.Errorf("OSV: %w", err)
	}
	details, truncated := osvDetails(ctx, ids)
	vulnerable := 0
	var vulnFindings []scanner.Finding
	for i, p := range queried {
		if len(ids[i]) == 0 {
			continue
		}
		if f, ok := maliciousFinding(p, ids[i], details); ok {
			vulnerable++
			vulnFindings = append(vulnFindings, f)
			continue
		}
		f, ok := packageFinding(p, ids[i], details)
		if !ok {
			continue
		}
		vulnerable++
		vulnFindings = append(vulnFindings, f)
	}
	slices.SortStableFunc(vulnFindings, func(a, b scanner.Finding) int { return int(b.Severity - a.Severity) })
	findings = append(findings, vulnFindings...)
	summary += fmt.Sprintf("; %d checked against OSV, %d vulnerable", len(queried), vulnerable)
	if truncated {
		summary += fmt.Sprintf(" (details of only the first %d advisories were read)", maxOSVDetails)
	}
	findings = append(findings, scanner.NewFinding(ruleDepsSummary, ".", summary, ""))
	return findings, ctx.Err()
}

// osvQuery returns, for each package, the IDs of advisories that affect it.
func osvQuery(ctx context.Context, pkgs []codebase.Package) ([][]string, error) {
	out := make([][]string, len(pkgs))
	for start := 0; start < len(pkgs); start += osvBatchSize {
		end := min(start+osvBatchSize, len(pkgs))
		type query struct {
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Version string `json:"version"`
		}
		var body struct {
			Queries []query `json:"queries"`
		}
		for _, p := range pkgs[start:end] {
			var q query
			q.Package.Name, q.Package.Ecosystem, q.Version = p.Name, p.Ecosystem, p.Version
			body.Queries = append(body.Queries, q)
		}
		raw, _ := json.Marshal(body)
		var resp struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
			} `json:"results"`
		}
		if err := apiJSON(ctx, http.MethodPost, osvAPI+"/v1/querybatch", raw, &resp); err != nil {
			return nil, err
		}
		for i, res := range resp.Results {
			if start+i >= len(out) {
				break
			}
			for _, v := range res.Vulns {
				out[start+i] = append(out[start+i], v.ID)
			}
		}
	}
	return out, nil
}

type osvVuln struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Aliases   []string `json:"aliases"`
	Withdrawn string   `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	} `json:"affected"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

// osvDetails fetches advisories by ID (at most maxOSVDetails).
func osvDetails(ctx context.Context, ids [][]string) (map[string]*osvVuln, bool) {
	var unique []string
	seen := map[string]bool{}
	for _, list := range ids {
		for _, id := range list {
			if !seen[id] {
				seen[id] = true
				unique = append(unique, id)
			}
		}
	}
	truncated := len(unique) > maxOSVDetails
	if truncated {
		unique = unique[:maxOSVDetails]
	}
	out := map[string]*osvVuln{}
	var mu sync.Mutex
	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup
	for _, id := range unique {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var v osvVuln
			if apiJSON(ctx, http.MethodGet, osvAPI+"/v1/vulns/"+url.PathEscape(id), nil, &v) == nil && v.Withdrawn == "" {
				mu.Lock()
				out[id] = &v
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out, truncated
}

func apiJSON(ctx context.Context, method, rawURL string, body []byte, into any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "vulngo/"+version.String()+" (launch preflight scanner)")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := externalClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d", req.URL.Host, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(into)
}

// maliciousFinding reports a package that OSV lists as malicious (MAL-).
func maliciousFinding(p codebase.Package, ids []string, details map[string]*osvVuln) (scanner.Finding, bool) {
	for _, id := range ids {
		if !strings.HasPrefix(id, "MAL-") {
			continue
		}
		ev := fmt.Sprintf("%s %s is a known malicious package (%s", p.Name, p.Version, id)
		if v := details[id]; v != nil && v.Summary != "" {
			ev += ": " + truncateText(v.Summary, 80)
		}
		ev += ")"
		if p.Dev {
			ev += "; it is a dev dependency, but it runs on every machine that installs it"
		}
		f := scanner.NewCodeFinding(ruleDepsMalicious, p.File, p.Line, ev, p.Ecosystem+"|"+p.Name+"|"+p.Version)
		f.Title = fmt.Sprintf("Malicious package: %s %s", p.Name, p.Version)
		f.References = []string{"https://osv.dev/vulnerability/" + id}
		return f, true
	}
	return scanner.Finding{}, false
}

// packageFinding summarises the advisories of one package.
func packageFinding(p codebase.Package, ids []string, details map[string]*osvVuln) (scanner.Finding, bool) {
	type adv struct {
		name string
		sev  scanner.Severity
		fix  string
		sum  string
	}
	var advs []adv
	seen := map[string]bool{}
	for _, id := range ids {
		v := details[id]
		if v == nil {
			continue
		}
		name := displayID(v)
		dup := seen[name] || seen[v.ID]
		for _, a := range v.Aliases {
			dup = dup || seen[a]
		}
		if dup {
			continue
		}
		seen[name], seen[v.ID] = true, true
		for _, a := range v.Aliases {
			seen[a] = true
		}
		advs = append(advs, adv{name: name, sev: osvSeverity(v, p), fix: fixedVersion(v, p), sum: v.Summary})
	}
	if len(advs) == 0 {
		return scanner.Finding{}, false
	}
	slices.SortStableFunc(advs, func(a, b adv) int { return int(b.sev - a.sev) })
	worst, fix, unfixed := advs[0].sev, "", 0
	for _, a := range advs {
		if a.fix == "" {
			unfixed++
		} else if fix == "" || compareDepVersions(a.fix, fix) > 0 {
			fix = a.fix
		}
	}
	// The upgrade advice comes first: evidence is cut at 240 characters.
	evidence := fmt.Sprintf("%s %s: %d known vulnerabilit%s", p.Name, p.Version, len(advs), plural(len(advs), "y", "ies"))
	switch {
	case fix != "" && unfixed == 0:
		evidence += ", upgrade to " + fix
	case fix != "":
		evidence += fmt.Sprintf(", upgrade to %s (%d without a fix yet)", fix, unfixed)
	default:
		evidence += ", no fixed version yet"
	}
	if p.Dev {
		evidence += " (dev dependency, not shipped)"
		worst = max(worst-1, scanner.SeverityLow)
	}
	var parts []string
	for i, a := range advs {
		if i == 3 {
			parts = append(parts, fmt.Sprintf("+%d more", len(advs)-3))
			break
		}
		s := a.name + " " + a.sev.String()
		if a.sum != "" {
			s += " (" + truncateText(a.sum, 40) + ")"
		}
		parts = append(parts, s)
	}
	evidence += ": " + strings.Join(parts, "; ")
	f := scanner.NewCodeFinding(ruleDepsVulnerable, p.File, p.Line, evidence, p.Ecosystem+"|"+p.Name+"|"+p.Version)
	f.Severity = worst
	f.Title = fmt.Sprintf("Vulnerable dependency: %s %s", p.Name, p.Version)
	f.References = []string{"https://osv.dev/vulnerability/" + url.PathEscape(advsID(ids, details))}
	return f, true
}

func advsID(ids []string, details map[string]*osvVuln) string {
	for _, id := range ids {
		if details[id] != nil {
			return id
		}
	}
	return ids[0]
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func truncateText(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-3]) + "..."
	}
	return s
}

// displayID prefers the CVE alias, then the GitHub advisory ID.
func displayID(v *osvVuln) string {
	for _, a := range v.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	if strings.HasPrefix(v.ID, "CVE-") || strings.HasPrefix(v.ID, "GHSA-") {
		return v.ID
	}
	for _, a := range v.Aliases {
		if strings.HasPrefix(a, "GHSA-") {
			return a
		}
	}
	return v.ID
}

func samePackage(eco, name string, p codebase.Package) bool {
	if !strings.EqualFold(eco, p.Ecosystem) {
		return false
	}
	if p.Ecosystem == "PyPI" || p.Ecosystem == "Packagist" || p.Ecosystem == "NuGet" {
		return pyName(name) == pyName(p.Name)
	}
	return name == p.Name
}

var pyNameSep = regexp.MustCompile(`[-_.]+`)

func pyName(s string) string { return strings.ToLower(pyNameSep.ReplaceAllString(s, "-")) }

// osvSeverity maps an advisory to vulngo's scale: the GitHub severity, else
// the CVSS v3 base score, else medium.
func osvSeverity(v *osvVuln, p codebase.Package) scanner.Severity {
	label := v.DatabaseSpecific.Severity
	for _, a := range v.Affected {
		if a.DatabaseSpecific.Severity != "" && samePackage(a.Package.Ecosystem, a.Package.Name, p) {
			label = a.DatabaseSpecific.Severity
		}
	}
	switch strings.ToUpper(label) {
	case "CRITICAL":
		return scanner.SeverityCritical
	case "HIGH":
		return scanner.SeverityHigh
	case "MODERATE", "MEDIUM":
		return scanner.SeverityMedium
	case "LOW":
		return scanner.SeverityLow
	}
	for _, s := range v.Severity {
		if s.Type == "CVSS_V3" {
			if score, ok := cvss3Score(s.Score); ok {
				return severityFromScore(score)
			}
		}
	}
	return scanner.SeverityMedium
}

func severityFromScore(score float64) scanner.Severity {
	switch {
	case score >= 9:
		return scanner.SeverityCritical
	case score >= 7:
		return scanner.SeverityHigh
	case score >= 4:
		return scanner.SeverityMedium
	case score > 0:
		return scanner.SeverityLow
	}
	return scanner.SeverityInfo
}

// cvss3Score computes the CVSS 3.x base score of a vector string.
func cvss3Score(vector string) (float64, bool) {
	m := map[string]string{}
	for _, part := range strings.Split(vector, "/") {
		if k, v, ok := strings.Cut(part, ":"); ok {
			m[k] = v
		}
	}
	weights := map[string]map[string]float64{
		"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
		"AC": {"L": 0.77, "H": 0.44},
		"UI": {"N": 0.85, "R": 0.62},
		"C":  {"H": 0.56, "L": 0.22, "N": 0},
		"I":  {"H": 0.56, "L": 0.22, "N": 0},
		"A":  {"H": 0.56, "L": 0.22, "N": 0},
	}
	val := map[string]float64{}
	for k, w := range weights {
		x, ok := w[m[k]]
		if !ok {
			return 0, false
		}
		val[k] = x
	}
	changed := m["S"] == "C"
	if m["S"] != "C" && m["S"] != "U" {
		return 0, false
	}
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	prv, ok := pr[m["PR"]]
	if !ok {
		return 0, false
	}
	iss := 1 - (1-val["C"])*(1-val["I"])*(1-val["A"])
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0, true
	}
	exploit := 8.22 * val["AV"] * val["AC"] * prv * val["UI"]
	score := impact + exploit
	if changed {
		score *= 1.08
	}
	return roundUp1(math.Min(score, 10)), true
}

// roundUp1 rounds up to one decimal as the CVSS 3.1 specification defines.
func roundUp1(x float64) float64 {
	i := int(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return (math.Floor(float64(i)/10000) + 1) / 10
}

// fixedVersion returns the lowest fixed version above the installed one.
func fixedVersion(v *osvVuln, p codebase.Package) string {
	best := ""
	for _, a := range v.Affected {
		if !samePackage(a.Package.Ecosystem, a.Package.Name, p) {
			continue
		}
		for _, rg := range a.Ranges {
			if rg.Type == "GIT" {
				continue
			}
			for _, ev := range rg.Events {
				fix := ev["fixed"]
				if fix == "" || compareDepVersions(fix, p.Version) <= 0 {
					continue
				}
				if best == "" || compareDepVersions(fix, best) < 0 {
					best = fix
				}
			}
		}
	}
	return best
}

// compareDepVersions compares package versions numerically where it can
// ("1.10.0" > "1.9.3"); pre-release suffixes sort before the release.
func compareDepVersions(a, b string) int {
	split := func(s string) []string {
		s = strings.TrimPrefix(strings.TrimSpace(s), "v")
		return strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' || r == '+' || r == '_' })
	}
	pa, pb := split(a), split(b)
	for i := 0; i < max(len(pa), len(pb)); i++ {
		switch {
		case i >= len(pa):
			if _, err := strconv.Atoi(pb[i]); err != nil {
				return 1 // "1.0" > "1.0-beta"
			}
			return -1
		case i >= len(pb):
			if _, err := strconv.Atoi(pa[i]); err != nil {
				return -1
			}
			return 1
		}
		na, ea := strconv.Atoi(pa[i])
		nb, eb := strconv.Atoi(pb[i])
		switch {
		case ea == nil && eb == nil:
			if na != nb {
				return cmpInt(na, nb)
			}
		case ea == nil:
			return 1
		case eb == nil:
			return -1
		default:
			if c := strings.Compare(pa[i], pb[i]); c != 0 {
				return c
			}
		}
	}
	return 0
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// ---- licenses (2.17) --------------------------------------------------------

type licensesCheck struct{ codeMarker }

// Licenses flags runtime dependencies whose license can conflict with a
// closed-source or commercial product.
func Licenses() scanner.Check { return licensesCheck{} }

func (licensesCheck) ID() string   { return "licenses" }
func (licensesCheck) Name() string { return "Dependency licenses" }
func (licensesCheck) Description() string {
	return "Runtime dependencies under AGPL, SSPL, BUSL or non-commercial licenses, GPL dependencies, packages without a license (from lockfiles; otherwise deps.dev unless --offline)"
}
func (licensesCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleLicenseRestrictive, ruleLicenseCopyleft, ruleLicenseUnknown, ruleLicenseSummary}
}

func (licensesCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	pkgs, _ := projectPackages(t, r)
	own := r.OwnScope()
	var runtime []codebase.Package
	for _, p := range pkgs {
		if !p.Dev && queryable(p, own) && p.Name != "stdlib" {
			runtime = append(runtime, p)
		}
	}
	if len(runtime) == 0 {
		return nil, scanner.NotApplicable("no runtime dependencies pinned in a lockfile")
	}
	projLicense, projNote := projectLicense(r)
	if level, _ := licenseRisk(projLicense); level >= 1 {
		return []scanner.Finding{scanner.NewFinding(ruleLicenseSummary, ".", fmt.Sprintf("project license %s: copyleft dependencies are compatible", projLicense), "")}, nil
	}

	licenses := map[string]string{}
	var lookup []codebase.Package
	for _, p := range runtime {
		if p.License != "" {
			licenses[p.Key()] = p.License
		} else if depsDevSystem(p.Ecosystem) != "" {
			lookup = append(lookup, p)
		}
	}
	notLooked := 0
	if t.Offline() {
		notLooked = len(lookup)
		lookup = nil
	} else if len(lookup) > maxLicenseLookup {
		notLooked = len(lookup) - maxLicenseLookup
		lookup = lookup[:maxLicenseLookup]
	}
	var mu sync.Mutex
	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup
	for _, p := range lookup {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if l := depsDevLicense(ctx, p); l != "" {
				mu.Lock()
				licenses[p.Key()] = l
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	var restrictive, copyleft []codeHitPkg
	var unknown []string
	checked := 0
	for _, p := range runtime {
		l, ok := licenses[p.Key()]
		if !ok {
			if depsDevSystem(p.Ecosystem) == "" || !t.Offline() {
				unknown = append(unknown, p.Name)
			}
			continue
		}
		checked++
		switch level, name := licenseRisk(l); level {
		case 2:
			restrictive = append(restrictive, codeHitPkg{p, name})
		case 1:
			copyleft = append(copyleft, codeHitPkg{p, name})
		case -1:
			unknown = append(unknown, p.Name+" ("+l+")")
		}
	}
	var findings []scanner.Finding
	findings = append(findings, licenseFindings(ruleLicenseRestrictive, restrictive, projNote)...)
	findings = append(findings, licenseFindings(ruleLicenseCopyleft, copyleft, projNote)...)
	if len(unknown) > 0 {
		slices.Sort(unknown)
		findings = append(findings, scanner.NewFinding(ruleLicenseUnknown, ".", fmt.Sprintf("%d runtime package(s): %s", len(unknown), joinLimited(unknown, 8)), ""))
	}
	summary := fmt.Sprintf("%s; %d of %d runtime package(s) have a known license", projNote, checked, len(runtime))
	if notLooked > 0 {
		if t.Offline() {
			summary += fmt.Sprintf("; %d not looked up (--offline)", notLooked)
		} else {
			summary += fmt.Sprintf("; %d not looked up (limit %d)", notLooked, maxLicenseLookup)
		}
	}
	findings = append(findings, scanner.NewFinding(ruleLicenseSummary, ".", summary, ""))
	return findings, ctx.Err()
}

type codeHitPkg struct {
	pkg     codebase.Package
	license string
}

func licenseFindings(rule scanner.Rule, list []codeHitPkg, projNote string) []scanner.Finding {
	var out []scanner.Finding
	for i, h := range list {
		if i == maxHitsPerRule {
			out[len(out)-1].Evidence += fmt.Sprintf(" (+%d more package(s))", len(list)-maxHitsPerRule)
			break
		}
		f := scanner.NewCodeFinding(rule, h.pkg.File, h.pkg.Line, fmt.Sprintf("%s %s: %s (%s)", h.pkg.Name, h.pkg.Version, h.license, projNote), h.pkg.Ecosystem+"|"+h.pkg.Name)
		f.Title = fmt.Sprintf("%s: %s license", h.pkg.Name, h.license)
		out = append(out, f)
	}
	return out
}

func depsDevSystem(eco string) string {
	switch eco {
	case "npm":
		return "npm"
	case "PyPI":
		return "pypi"
	case "Go":
		return "go"
	case "Maven":
		return "maven"
	case "crates.io":
		return "cargo"
	case "NuGet":
		return "nuget"
	case "RubyGems":
		return "rubygems"
	}
	return ""
}

func depsDevLicense(ctx context.Context, p codebase.Package) string {
	v, name := p.Version, p.Name
	switch p.Ecosystem {
	case "Go":
		v = "v" + v
	case "PyPI":
		name = pyName(name) // deps.dev uses normalized PyPI names
	}
	var resp struct {
		Licenses []string `json:"licenses"`
	}
	u := fmt.Sprintf("%s/v3/systems/%s/packages/%s/versions/%s", depsDevAPI, depsDevSystem(p.Ecosystem), url.PathEscape(name), url.PathEscape(v))
	if apiJSON(ctx, http.MethodGet, u, nil, &resp) != nil {
		return ""
	}
	return strings.Join(resp.Licenses, " AND ")
}

var (
	restrictiveLicense = regexp.MustCompile(`(?i)\bAGPL|\bSSPL|\bBUSL|BUSINESS[ -]SOURCE|ELASTIC-2|COMMONS[ -]CLAUSE|CC-BY-NC|NON-?COMMERCIAL|POLYFORM-(?:NONCOMMERCIAL|SMALL|STRICT|SHIELD)`)
	copyleftLicense    = regexp.MustCompile(`(?i)(?:^|[^L])GPL|\bEUPL|\bOSL-|\bCPAL|SLEEPYCAT|\bRPL-|\bCC-BY-SA|\bODBL`)
	permissiveLicense  = regexp.MustCompile(`(?i)\bMIT\b|\bISC\b|BSD|APACHE|LGPL|MPL|EPL|CDDL|UNLICENSE|CC0|ZLIB|PYTHON|PSF|BSL-1\.0|BOOST|WTFPL|CC-BY-[0-9]|ARTISTIC|OFL|BLUEOAK|POSTGRESQL|X11|HPND|PUBLIC[ -]DOMAIN|\bRUBY\b|0BSD|NCSA|W3C|UNICODE|MIT-0|JSON\b|BEERWARE|AFL-|UPL-|MS-PL|IJG|LIBPNG|CURL|OPENSSL|SSLEAY|EDL|ECL-|PHP-|ZPL`)
)

var (
	licenseOr = regexp.MustCompile(`(?i)\s+OR\s+|\s*/\s*`)
	// "X WITH exception" stays one part: the exception (Classpath, ...)
	// changes what the license requires.
	licenseAnd      = regexp.MustCompile(`(?i)\s+AND\s+|\s*,\s*`)
	lesserGPL       = regexp.MustCompile(`(?i)LGPL|CLASSPATH`)
	manifestLicense = regexp.MustCompile(`(?m)^license\s*=\s*(?:\{\s*text\s*=\s*)?"([^"]+)"`)
)

// licenseRisk classifies an SPDX-like license expression: 2 restrictive
// (AGPL, SSPL, ...), 1 copyleft (GPL), 0 fine, -1 unknown. An OR expression
// is fine when one alternative is; otherwise the mildest known alternative
// counts.
func licenseRisk(expr string) (int, string) {
	e := strings.TrimSpace(strings.NewReplacer("(", " ", ")", " ").Replace(expr))
	switch u := strings.ToUpper(e); {
	case e == "", u == "UNKNOWN", u == "UNLICENSED", u == "NOASSERTION", strings.HasPrefix(u, "SEE LICENSE"):
		return -1, strings.TrimSpace(expr)
	}
	result := -1
	for _, alt := range licenseOr.Split(e, -1) {
		level, known := 0, false
		for _, part := range licenseAnd.Split(alt, -1) {
			switch {
			case restrictiveLicense.MatchString(part):
				level, known = max(level, 2), true
			case copyleftLicense.MatchString(part):
				known = true
				if !lesserGPL.MatchString(part) {
					level = max(level, 1)
				}
			case permissiveLicense.MatchString(part):
				known = true
			}
		}
		if !known {
			continue
		}
		if level == 0 {
			return 0, strings.TrimSpace(expr)
		}
		if result == -1 || level < result {
			result = level
		}
	}
	return result, strings.TrimSpace(expr)
}

var licenseFiles = []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "LICENCE.md", "COPYING", "COPYING.md", "LICENSE-MIT"}

// projectLicense identifies the project's own license; without one the
// project is treated as closed source (the usual case for a product).
func projectLicense(r *codebase.Repo) (string, string) {
	for _, name := range licenseFiles {
		f := r.File(name)
		if f == nil {
			continue
		}
		text := strings.ToUpper(f.Text())
		switch {
		case strings.Contains(text, "GNU AFFERO GENERAL PUBLIC LICENSE"):
			return "AGPL", "project license AGPL (" + name + ")"
		case strings.Contains(text, "GNU LESSER GENERAL PUBLIC LICENSE"):
			return "LGPL", "project license LGPL (" + name + ")"
		case strings.Contains(text, "GNU GENERAL PUBLIC LICENSE"):
			return "GPL", "project license GPL (" + name + ")"
		case strings.Contains(text, "ALL RIGHTS RESERVED") || strings.Contains(text, "PROPRIETARY") || strings.Contains(text, "CONFIDENTIAL"):
			return "proprietary", "closed-source project (" + name + ")"
		case strings.Contains(text, "PERMISSION IS HEREBY GRANTED, FREE OF CHARGE"):
			return "MIT", "project license MIT (" + name + ")"
		case strings.Contains(text, "APACHE LICENSE"):
			return "Apache-2.0", "project license Apache-2.0 (" + name + ")"
		case strings.Contains(text, "MOZILLA PUBLIC LICENSE"):
			return "MPL-2.0", "project license MPL-2.0 (" + name + ")"
		case strings.Contains(text, "REDISTRIBUTION AND USE IN SOURCE AND BINARY FORMS"):
			return "BSD", "project license BSD (" + name + ")"
		}
	}
	for _, manifest := range []string{"package.json", "composer.json"} {
		if f := r.File(manifest); f != nil {
			var doc struct {
				License json.RawMessage `json:"license"`
				Private bool            `json:"private"`
			}
			if json.Unmarshal([]byte(f.Text()), &doc) == nil {
				if l := codebaseLicense(doc.License); l != "" && !strings.EqualFold(l, "UNLICENSED") && !strings.HasPrefix(strings.ToUpper(l), "SEE LICENSE") {
					return l, "project license " + l + " (" + manifest + ")"
				}
			}
		}
	}
	for _, name := range []string{"pyproject.toml", "Cargo.toml"} {
		if f := r.File(name); f != nil {
			if m := manifestLicense.FindStringSubmatch(f.Text()); m != nil {
				return m[1], "project license " + m[1] + " (" + path.Base(name) + ")"
			}
		}
	}
	return "proprietary", "no license file: treated as closed source"
}

// codebaseLicense reads a manifest license field (string, object or list).
func codebaseLicense(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return strings.Join(list, " OR ")
	}
	return ""
}
