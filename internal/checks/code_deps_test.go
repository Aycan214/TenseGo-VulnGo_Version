package checks

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Errtu0/vulngo/internal/codebase"
	"github.com/Errtu0/vulngo/internal/scanner"
)

func TestCVSS3Score(t *testing.T) {
	for vector, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": 5.5,
		"CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": 5.9,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	} {
		if got, ok := cvss3Score(vector); !ok || got != want {
			t.Errorf("%s = %v (%v), want %v", vector, got, ok, want)
		}
	}
	if _, ok := cvss3Score("CVSS:3.1/AV:N"); ok {
		t.Error("an incomplete vector must be rejected")
	}
}

func TestLicenseRisk(t *testing.T) {
	for expr, want := range map[string]int{
		"MIT": 0, "Apache-2.0": 0, "(MIT OR GPL-3.0)": 0, "GPL-3.0-or-later": 1, "GPL-2.0 AND MIT": 1, "LGPL-3.0": 0,
		"AGPL-3.0": 2, "SSPL-1.0": 2, "BUSL-1.1": 2, "CC-BY-NC-4.0": 2, "AGPL-3.0 OR GPL-3.0": 1, "": -1, "SEE LICENSE IN LICENSE": -1,
		"BSL-1.0": 0, "GPL-2.0 WITH Classpath-exception-2.0": 0, "Custom-Weird": -1,
	} {
		if got, _ := licenseRisk(expr); got != want {
			t.Errorf("licenseRisk(%q) = %d, want %d", expr, got, want)
		}
	}
}

func TestCompareDepVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"1.10.0", "1.9.3", 1}, {"4.17.21", "4.17.21", 0}, {"1.0.0-beta", "1.0.0", -1}, {"v2.0", "1.9", 1}, {"0.21.1", "0.21.2", -1}} {
		if got := compareDepVersions(c.a, c.b); got != c.want {
			t.Errorf("compare(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// osvStub answers OSV and deps.dev requests and records the queried names.
func osvStub(t *testing.T) (*httptest.Server, *[]string) {
	var mu sync.Mutex
	var queried []string
	vulns := map[string]string{
		"GHSA-lodash-1": `{"id":"GHSA-lodash-1","summary":"Command injection in template","aliases":["CVE-2021-23337"],"database_specific":{"severity":"HIGH"},
			"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`,
		"CVE-2021-23337": `{"id":"CVE-2021-23337","aliases":["GHSA-lodash-1"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}]}`,
		"GHSA-lodash-2": `{"id":"GHSA-lodash-2","summary":"Prototype pollution","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
			"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.19"}]}]}]}`,
		"GHSA-jest-1": `{"id":"GHSA-jest-1","summary":"ReDoS","database_specific":{"severity":"MODERATE"},
			"affected":[{"package":{"ecosystem":"npm","name":"jest"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"29.1.0"}]}]}]}`,
		"PYSEC-1": `{"id":"PYSEC-1","summary":"SQL injection","aliases":["CVE-2022-1"],"affected":[{"package":{"ecosystem":"PyPI","name":"django"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.2.14"}]}]}]}`,
		"OLD-1":   `{"id":"OLD-1","withdrawn":"2024-01-01T00:00:00Z"}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			var body struct {
				Queries []struct {
					Package struct{ Name, Ecosystem string }
					Version string
				}
			}
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &body)
			var results []string
			for _, q := range body.Queries {
				mu.Lock()
				queried = append(queried, q.Package.Name)
				mu.Unlock()
				ids := map[string]string{
					"lodash": `{"id":"GHSA-lodash-1"},{"id":"CVE-2021-23337"},{"id":"GHSA-lodash-2"},{"id":"OLD-1"}`,
					"jest":   `{"id":"GHSA-jest-1"}`, "Django": `{"id":"PYSEC-1"}`,
				}[q.Package.Name]
				results = append(results, `{"vulns":[`+ids+`]}`)
			}
			fmt.Fprintf(w, `{"results":[%s]}`, strings.Join(results, ","))
		case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			body, ok := vulns[strings.TrimPrefix(r.URL.Path, "/v1/vulns/")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, body)
		case strings.HasPrefix(r.URL.Path, "/v3/systems/pypi/packages/django/"):
			fmt.Fprint(w, `{"licenses":["BSD-3-Clause"]}`)
		case strings.HasPrefix(r.URL.Path, "/v3/systems/npm/packages/mongodb-memory-server/"):
			fmt.Fprint(w, `{"licenses":["SSPL-1.0"]}`)
		case strings.HasPrefix(r.URL.Path, "/v3/systems/npm/packages/"):
			fmt.Fprint(w, `{"licenses":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	return srv, &queried
}

func TestDepsAndLicenses(t *testing.T) {
	srv, queried := osvStub(t)
	defer srv.Close()
	oldOSV, oldDD := osvAPI, depsDevAPI
	osvAPI, depsDevAPI = srv.URL, srv.URL
	defer func() { osvAPI, depsDevAPI = oldOSV, oldDD }()

	dir := writeRepo(t, map[string]string{
		"package.json": `{"name":"@acme/shop","dependencies":{"lodash":"4","readline-gpl":"1","mongodb-memory-server":"9","@acme/ui":"1"},"devDependencies":{"jest":"29"}}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{
  "": {"name":"@acme/shop"},
  "node_modules/lodash": {"version":"4.17.15","license":"MIT"},
  "node_modules/readline-gpl": {"version":"1.0.0","license":"GPL-3.0"},
  "node_modules/mongodb-memory-server": {"version":"9.1.1"},
  "node_modules/@acme/ui": {"version":"1.0.0"},
  "node_modules/jest": {"version":"29.0.0","dev":true}
}}`,
		"api/requirements.txt": "Django==3.2.0\n",
		"api/manage.py":        "print(1)\n",
	})
	target, err := scanner.NewCodeTarget(scanner.Options{Repo: dir})
	if err != nil {
		t.Fatal(err)
	}
	var all []scanner.Finding
	for _, c := range []scanner.Check{Deps(), Licenses()} {
		fs, err := c.Run(t.Context(), target)
		if err != nil {
			t.Fatalf("%s: %v", c.ID(), err)
		}
		all = append(all, fs...)
	}
	got := byRule(all)

	vuln := map[string]scanner.Finding{}
	for _, f := range got["deps.vulnerable"] {
		vuln[strings.Fields(f.Evidence)[0]] = f
	}
	lodash := vuln["lodash"]
	if lodash.Severity != scanner.SeverityCritical || lodash.Location() != "package-lock.json:3" ||
		!strings.Contains(lodash.Evidence, "2 known vulnerabilities") || !strings.Contains(lodash.Evidence, "CVE-2021-23337 high") ||
		!strings.Contains(lodash.Evidence, "upgrade to 4.17.21") || lodash.Title != "Vulnerable dependency: lodash 4.17.15" {
		t.Errorf("lodash: %s %s %q", lodash.Severity, lodash.Location(), lodash.Evidence)
	}
	if jest := vuln["jest"]; jest.Severity != scanner.SeverityLow || !strings.Contains(jest.Evidence, "dev dependency") {
		t.Errorf("a dev dependency is lowered: %s %q", jest.Severity, jest.Evidence)
	}
	if dj := vuln["Django"]; dj.Severity != scanner.SeverityMedium || dj.URL != "api/requirements.txt" || !strings.Contains(dj.Evidence, "CVE-2022-1") {
		t.Errorf("django: %s %s %q", dj.Severity, dj.URL, dj.Evidence)
	}
	for _, name := range *queried {
		if name == "@acme/ui" {
			t.Error("the project's own scoped package must not be sent to OSV")
		}
	}
	if sum := got["deps.summary"]; len(sum) != 1 || !strings.Contains(sum[0].Evidence, "3 vulnerable") {
		t.Errorf("deps summary: %v", sum)
	}

	if r := got["licenses.restrictive"]; len(r) != 1 || !strings.Contains(r[0].Evidence, "mongodb-memory-server 9.1.1: SSPL-1.0") || !strings.Contains(r[0].Evidence, "closed source") {
		t.Errorf("restrictive: %v", r)
	}
	if c := got["licenses.copyleft"]; len(c) != 1 || !strings.Contains(c[0].Evidence, "readline-gpl") {
		t.Errorf("copyleft: %v", c)
	}
	if len(got["licenses.unknown"]) != 0 {
		t.Errorf("all licenses are known here: %v", got["licenses.unknown"])
	}

	// --offline: nothing leaves the machine.
	*queried = nil
	offline, _ := scanner.NewCodeTarget(scanner.Options{Repo: dir, Offline: true})
	fs, err := Deps().Run(t.Context(), offline)
	if err != nil || len(*queried) != 0 || !strings.Contains(fs[len(fs)-1].Evidence, "--offline") {
		t.Errorf("offline: %v %v queried=%v", fs, err, *queried)
	}
	_ = codebase.MaxFiles
}

func TestMaliciousPackage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			fmt.Fprint(w, `{"results":[{"vulns":[{"id":"MAL-2025-4242"}]},{}]}`)
		case strings.HasSuffix(r.URL.Path, "/MAL-2025-4242"):
			fmt.Fprint(w, `{"id":"MAL-2025-4242","summary":"Malicious code in evil-colors (npm)"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := osvAPI
	osvAPI = srv.URL
	defer func() { osvAPI = old }()
	dir := writeRepo(t, map[string]string{
		"package.json":      `{"devDependencies":{"evil-colors":"1.0.1","left-pad":"1.3.0"}}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{"":{},"node_modules/evil-colors":{"version":"1.0.1","dev":true},"node_modules/left-pad":{"version":"1.3.0","dev":true}}}`,
	})
	target, _ := scanner.NewCodeTarget(scanner.Options{Repo: dir})
	fs, err := Deps().Run(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	got := byRule(fs)
	m := got["deps.malicious"]
	if len(m) != 1 || m[0].Severity != scanner.SeverityCritical || !strings.Contains(m[0].Evidence, "evil-colors 1.0.1 is a known malicious package (MAL-2025-4242") || !strings.Contains(m[0].Evidence, "dev dependency") {
		t.Errorf("malicious package: %v", m)
	}
	if len(got["deps.vulnerable"]) != 0 {
		t.Errorf("a malicious package is not also an ordinary vulnerability: %v", got["deps.vulnerable"])
	}
}

func TestSiteLibrariesFromOSV(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			var body struct {
				Queries []struct {
					Package struct{ Name string }
					Version string
				}
			}
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &body)
			var results []string
			for _, q := range body.Queries {
				switch q.Package.Name {
				case "lodash":
					results = append(results, `{"vulns":[{"id":"GHSA-lodash-1"}]}`)
				case "dompurify":
					results = append(results, `{"vulns":[{"id":"GHSA-purify-1"}]}`)
				default:
					results = append(results, `{}`)
				}
			}
			fmt.Fprintf(w, `{"results":[%s]}`, strings.Join(results, ","))
		case strings.HasSuffix(r.URL.Path, "/GHSA-lodash-1"):
			fmt.Fprint(w, `{"id":"GHSA-lodash-1","aliases":["CVE-2021-23337"],"summary":"Command injection","database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`)
		case strings.HasSuffix(r.URL.Path, "/GHSA-purify-1"):
			fmt.Fprint(w, `{"id":"GHSA-purify-1","summary":"mXSS","database_specific":{"severity":"MODERATE"},"affected":[{"package":{"ecosystem":"npm","name":"dompurify"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.17"}]}]}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer stub.Close()
	old := osvAPI
	osvAPI = stub.URL
	defer func() { osvAPI = old }()

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><title>x</title><script src="https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js"></script><script src="/app.js"></script></head><body>hi</body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, "/*! @license DOMPurify 2.0.8 | (c) Cure53 */\n/*! Copyright 2020 Acme Inc */\nvar x=1;")
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	target, _ := scanner.NewTarget(site.URL, scanner.Options{Timeout: 5 * time.Second})
	rep := scanner.Run(t.Context(), target, []scanner.Check{Libraries()}, scanner.RunOptions{})
	var titles []string
	for _, f := range rep.Findings {
		if f.RuleID == "libraries.vulnerable" {
			titles = append(titles, f.Title+" | "+f.Evidence)
		}
	}
	got := strings.Join(titles, "\n")
	if !strings.Contains(got, "lodash 4.17.15 has known vulnerabilities") || !strings.Contains(got, "upgrade to 4.17.21") || !strings.Contains(got, "dompurify 2.0.8 has known vulnerabilities") {
		t.Errorf("OSV library findings:\n%s", got)
	}
	if strings.Contains(strings.ToLower(got), "acme") {
		t.Errorf("unknown banner names must not be looked up:\n%s", got)
	}
}
