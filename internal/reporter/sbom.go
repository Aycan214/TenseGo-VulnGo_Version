package reporter

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Errtu0/vulngo/internal/codebase"
	"github.com/Errtu0/vulngo/internal/version"
)

// CycloneDX writes a software bill of materials (CycloneDX 1.5 JSON) for the
// packages pinned in the project's lockfiles. Buyers, auditors and the EU
// Cyber Resilience Act increasingly ask for one.
func CycloneDX(project string, pkgs []codebase.Package, now time.Time) ([]byte, error) {
	type license struct {
		License    *struct{ ID, Name string } `json:"license,omitempty"`
		Expression string                     `json:"expression,omitempty"`
	}
	type component struct {
		Type     string    `json:"type"`
		BOMRef   string    `json:"bom-ref"`
		Group    string    `json:"group,omitempty"`
		Name     string    `json:"name"`
		Version  string    `json:"version"`
		Scope    string    `json:"scope"`
		PURL     string    `json:"purl"`
		Licenses []license `json:"licenses,omitempty"`
	}
	var comps []component
	seen := map[string]bool{}
	for _, p := range pkgs {
		purl := PackageURL(p)
		if purl == "" || seen[purl] {
			continue
		}
		seen[purl] = true
		c := component{Type: "library", BOMRef: purl, Name: p.Name, Version: p.Version, Scope: "required", PURL: purl}
		if p.Dev {
			c.Scope = "optional"
		}
		if p.Ecosystem == "Maven" {
			if g, a, ok := strings.Cut(p.Name, ":"); ok {
				c.Group, c.Name = g, a
			}
		}
		if l := strings.TrimSpace(p.License); l != "" {
			switch {
			case strings.Contains(l, " OR ") || strings.Contains(l, " AND ") || strings.Contains(l, " WITH "):
				c.Licenses = []license{{Expression: l}}
			case spdxID.MatchString(l):
				c.Licenses = []license{{License: &struct{ ID, Name string }{ID: l}}}
			default:
				c.Licenses = []license{{License: &struct{ ID, Name string }{Name: l}}}
			}
		}
		comps = append(comps, c)
	}
	sort.Slice(comps, func(i, j int) bool { return comps[i].PURL < comps[j].PURL })
	doc := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.5",
		"serialNumber": "urn:uuid:" + uuid4(),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": now.UTC().Format(time.RFC3339),
			"tools":     map[string]any{"components": []map[string]string{{"type": "application", "name": "vulngo", "version": version.String()}}},
			"component": map[string]string{"type": "application", "bom-ref": "project", "name": project},
		},
		"components": comps,
	}
	return json.MarshalIndent(doc, "", "  ")
}

// spdxID roughly recognises a single SPDX license identifier.
var spdxID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]*$`)

// PackageURL returns the purl of a package (https://github.com/package-url/purl-spec).
func PackageURL(p codebase.Package) string {
	esc := func(s string) string { return url.PathEscape(s) }
	switch p.Ecosystem {
	case "npm":
		if strings.HasPrefix(p.Name, "@") {
			scope, name, _ := strings.Cut(p.Name, "/")
			// the purl spec percent-encodes the scope's "@"
			return "pkg:npm/%40" + esc(strings.TrimPrefix(scope, "@")) + "/" + esc(name) + "@" + esc(p.Version)
		}
		return "pkg:npm/" + esc(p.Name) + "@" + esc(p.Version)
	case "PyPI":
		return "pkg:pypi/" + esc(strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(p.Name))) + "@" + esc(p.Version)
	case "Packagist":
		vendor, name, _ := strings.Cut(p.Name, "/")
		return "pkg:composer/" + esc(vendor) + "/" + esc(name) + "@" + esc(p.Version)
	case "Go":
		if p.Name == "stdlib" {
			return "pkg:golang/stdlib@" + esc(p.Version)
		}
		return "pkg:golang/" + p.Name + "@v" + esc(p.Version)
	case "RubyGems":
		return "pkg:gem/" + esc(p.Name) + "@" + esc(p.Version)
	case "crates.io":
		return "pkg:cargo/" + esc(p.Name) + "@" + esc(p.Version)
	case "Maven":
		g, a, _ := strings.Cut(p.Name, ":")
		return "pkg:maven/" + esc(g) + "/" + esc(a) + "@" + esc(p.Version)
	case "NuGet":
		return "pkg:nuget/" + esc(p.Name) + "@" + esc(p.Version)
	}
	return ""
}

func uuid4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
