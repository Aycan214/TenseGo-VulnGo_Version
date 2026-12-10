package checks

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/Errtu0/vulngo/internal/codebase"
	"github.com/Errtu0/vulngo/internal/scanner"
)

// Libraries found on the site are checked against OSV's npm advisories, so
// every published vulnerability counts, not only the curated table's.

// cdnLibrary reads package and version from CDN URLs.
var cdnLibrary = []struct {
	re   *regexp.Regexp
	name string // fixed package name when the URL has none
}{
	{regexp.MustCompile(`cdn\.jsdelivr\.net/npm/((?:@[\w.-]+/)?[\w.-]+)@(\d+\.\d+\.\d+[\w.+-]*)`), ""},
	{regexp.MustCompile(`unpkg\.com/((?:@[\w.-]+/)?[\w.-]+)@(\d+\.\d+\.\d+[\w.+-]*)`), ""},
	{regexp.MustCompile(`cdnjs\.cloudflare\.com/ajax/libs/([\w.-]+)/(\d+\.\d+\.\d+[\w.+-]*)/`), ""},
	{regexp.MustCompile(`ajax\.googleapis\.com/ajax/libs/([\w.-]+)/(\d+\.\d+\.\d+)/`), ""},
	{regexp.MustCompile(`code\.jquery\.com/jquery-(\d+\.\d+\.\d+)`), "jquery"},
	{regexp.MustCompile(`code\.jquery\.com/ui/(\d+\.\d+\.\d+)/`), "jquery-ui"},
	{regexp.MustCompile(`bootstrapcdn\.com/(?:twitter-)?bootstrap/(\d+\.\d+\.\d+)/`), "bootstrap"},
}

// cdnAliases maps CDN and banner names to npm package names.
var cdnAliases = map[string]string{
	"twitter-bootstrap": "bootstrap", "lodash.js": "lodash", "moment.js": "moment", "underscore.js": "underscore",
	"angular.js": "angular", "angularjs": "angular", "handlebars.js": "handlebars", "jqueryui": "jquery-ui", "jquery ui": "jquery-ui",
	"vue.js": "vue", "chart.js": "chart.js", "jquery-validate": "jquery-validation", "dompurify": "dompurify", "jquery": "jquery",
	"bootstrap": "bootstrap", "vue": "vue", "lodash": "lodash", "moment": "moment", "handlebars": "handlebars", "underscore": "underscore",
	"select2": "select2", "highlight.js": "highlight.js", "axios": "axios", "d3": "d3", "swiper": "swiper", "tinymce": "tinymce",
	"ckeditor": "ckeditor4", "datatables": "datatables.net", "jquery-migrate": "jquery-migrate", "knockout": "knockout",
	"backbone.js": "backbone", "backbone": "backbone", "ember.js": "ember-source", "mustache.js": "mustache", "marked": "marked",
	"socket.io": "socket.io-client", "pdf.js": "pdfjs-dist", "video.js": "video.js", "plyr": "plyr", "sweetalert2": "sweetalert2",
	"angular": "angular", "jquery-ui": "jquery-ui", "dropzone": "dropzone", "summernote": "summernote", "froala": "froala-editor",
}

// bannerLibrary reads "/*! Name v1.2.3" style license banners of the
// libraries in cdnAliases.
var bannerLibrary = regexp.MustCompile(`(?:/\*\*?!?|//!)\s*(?:\*\s*)?(?:@license\s+)?([A-Za-z][\w.]*(?: UI| JS|\.js)?)\s*(?:-\s*)?v?(\d+\.\d+\.\d+)\b`)

// npmName returns the npm package for a CDN or banner name, or "" for names
// outside the known list (unknown names are never sent to OSV).
func npmName(name string, fromURL bool) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if alias, ok := cdnAliases[n]; ok {
		return alias
	}
	if fromURL && (strings.HasPrefix(n, "@") || strings.Count(n, "/") == 0) {
		return n // jsDelivr and unpkg URLs name the npm package itself
	}
	return ""
}

// siteLibraries finds library versions on the crawled site.
func siteLibraries(allScripts []string, sources []asset) map[string]detectedLib {
	found := map[string]detectedLib{}
	add := func(name, version, src string) {
		if name == "" || version == "" {
			return
		}
		if _, ok := found[name]; !ok {
			found[name] = detectedLib{version: version, source: src}
		}
	}
	for _, u := range allScripts {
		for _, c := range cdnLibrary {
			m := c.re.FindStringSubmatch(u)
			if m == nil {
				continue
			}
			if c.name != "" {
				add(c.name, m[1], u)
			} else {
				add(npmName(m[1], strings.Contains(u, "jsdelivr") || strings.Contains(u, "unpkg")), m[2], u)
			}
		}
	}
	for _, src := range sources {
		body := src.resp.Body
		if len(body) > 4<<20 {
			body = body[:4<<20]
		}
		for _, m := range bannerLibrary.FindAllSubmatch(body, 50) {
			add(npmName(string(m[1]), false), string(m[2]), src.url)
		}
	}
	return found
}

type detectedLib struct {
	version, source string
}

// osvLibraryFindings queries OSV for the detected libraries. ok is false when
// OSV could not be asked (offline, network error): the curated table is used.
func osvLibraryFindings(ctx context.Context, found map[string]detectedLib) ([]scanner.Finding, map[string]bool, bool) {
	if len(found) == 0 {
		return nil, nil, true
	}
	var pkgs []codebase.Package
	for name, d := range found {
		pkgs = append(pkgs, codebase.Package{Ecosystem: "npm", Name: name, Version: d.version})
	}
	ids, err := osvQuery(ctx, pkgs)
	if err != nil {
		return nil, nil, false
	}
	details, _ := osvDetails(ctx, ids)
	var out []scanner.Finding
	checked := map[string]bool{}
	for i, p := range pkgs {
		checked[p.Name] = true
		if len(ids[i]) == 0 {
			continue
		}
		cf, ok := maliciousFinding(p, ids[i], details)
		if !ok {
			cf, ok = packageFinding(p, ids[i], details)
		}
		if !ok {
			continue
		}
		src := found[p.Name].source
		f := scanner.NewFinding(ruleVulnerableLibrary, src, cf.Evidence+" (loaded from "+shortURL(src)+")", p.Name)
		f.Severity = cf.Severity
		f.Title = fmt.Sprintf("%s %s has known vulnerabilities", p.Name, p.Version)
		if strings.HasPrefix(cf.Title, "Malicious") {
			f.Title = cf.Title
		}
		f.References = cf.References
		out = append(out, f)
	}
	return out, checked, true
}
