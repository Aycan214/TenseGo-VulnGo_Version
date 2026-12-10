package codebase

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// gitignore is a small subset of .gitignore matching, used only when git
// itself is not available: plain names, globs, directory patterns and
// anchored paths. Negations are ignored.
type gitignore struct {
	patterns []ignorePattern
}

type ignorePattern struct {
	glob     string
	dirOnly  bool
	anchored bool
}

func loadGitignore(p string) gitignore {
	b, err := os.ReadFile(p)
	if err != nil {
		return gitignore{}
	}
	var g gitignore
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		ip := ignorePattern{}
		if strings.HasSuffix(line, "/") {
			ip.dirOnly = true
			line = strings.TrimSuffix(line, "/")
		}
		if strings.HasPrefix(line, "/") || strings.Contains(line, "/") {
			ip.anchored = true
			line = strings.TrimPrefix(line, "/")
		}
		ip.glob = strings.TrimPrefix(line, "**/")
		g.patterns = append(g.patterns, ip)
	}
	return g
}

func (g gitignore) match(rel string, isDir bool) bool {
	for _, p := range g.patterns {
		if p.dirOnly && !isDir {
			// a file inside an ignored directory is skipped with the directory
			continue
		}
		if p.anchored {
			if ok, _ := path.Match(p.glob, rel); ok {
				return true
			}
			continue
		}
		if ok, _ := path.Match(p.glob, path.Base(rel)); ok {
			return true
		}
	}
	return false
}

// normalizeName makes package names comparable within an ecosystem.
func normalizeName(ecosystem, name string) string {
	name = strings.TrimSpace(name)
	switch ecosystem {
	case "pypi":
		return strings.ToLower(pypiSep.ReplaceAllString(name, "-"))
	case "composer", "nuget", "gem":
		return strings.ToLower(name)
	}
	return name
}

var (
	pypiSep         = regexp.MustCompile(`[-_.]+`)
	requirementName = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)
	pyprojectDep    = regexp.MustCompile(`(?m)^\s*"([A-Za-z0-9][A-Za-z0-9._-]*)`)
	pyprojectPoetry = regexp.MustCompile(`(?m)^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=`)
	goRequire       = regexp.MustCompile(`(?m)^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]{2,}/[^\s]+)\s+v[0-9]`)
	gemLine         = regexp.MustCompile(`(?m)^\s*gem\s+['"]([^'"]+)['"]`)
	mavenArtifact   = regexp.MustCompile(`<artifactId>\s*([^<\s]+)\s*</artifactId>`)
	gradleDep       = regexp.MustCompile(`['"]([\w.-]+):([\w.-]+)(?::[^'"]*)?['"]`)
	nugetRef        = regexp.MustCompile(`<PackageReference\s+Include="([^"]+)"`)
)

// manifestDeps collects declared dependency names from the project's
// manifests (not lockfiles: those carry versions and are read separately).
func (r *Repo) manifestDeps() map[string]bool {
	deps := map[string]bool{}
	add := func(eco, name string) {
		if name != "" {
			deps[eco+":"+normalizeName(eco, name)] = true
		}
	}
	for _, f := range r.Files {
		if f.Generated || f.Test {
			continue
		}
		base := strings.ToLower(path.Base(f.Path))
		switch {
		case base == "package.json":
			var pj struct {
				Dependencies, DevDependencies, PeerDependencies, OptionalDependencies map[string]string
			}
			if json.Unmarshal([]byte(f.Text()), &pj) == nil {
				for _, m := range []map[string]string{pj.Dependencies, pj.DevDependencies, pj.PeerDependencies, pj.OptionalDependencies} {
					for name := range m {
						add("npm", name)
					}
				}
			}
		case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
			for _, line := range strings.Split(f.Text(), "\n") {
				if m := requirementName.FindStringSubmatch(line); m != nil && !strings.HasPrefix(strings.TrimSpace(line), "-") {
					add("pypi", m[1])
				}
			}
		case base == "pyproject.toml":
			for _, m := range pyprojectDep.FindAllStringSubmatch(f.Text(), -1) {
				add("pypi", m[1])
			}
			for _, m := range pyprojectPoetry.FindAllStringSubmatch(f.Text(), -1) {
				add("pypi", m[1])
			}
		case base == "pipfile":
			for _, m := range pyprojectPoetry.FindAllStringSubmatch(f.Text(), -1) {
				add("pypi", m[1])
			}
		case base == "composer.json":
			var cj struct {
				Require    map[string]string `json:"require"`
				RequireDev map[string]string `json:"require-dev"`
			}
			if json.Unmarshal([]byte(f.Text()), &cj) == nil {
				for name := range cj.Require {
					add("composer", name)
				}
				for name := range cj.RequireDev {
					add("composer", name)
				}
			}
		case base == "go.mod":
			for _, m := range goRequire.FindAllStringSubmatch(f.Text(), -1) {
				add("go", m[1])
			}
		case base == "gemfile":
			for _, m := range gemLine.FindAllStringSubmatch(f.Text(), -1) {
				add("gem", m[1])
			}
		case base == "pom.xml":
			for _, m := range mavenArtifact.FindAllStringSubmatch(f.Text(), -1) {
				add("maven", m[1])
			}
		case base == "build.gradle" || base == "build.gradle.kts":
			for _, m := range gradleDep.FindAllStringSubmatch(f.Text(), -1) {
				add("maven", m[2])
			}
		case strings.HasSuffix(base, ".csproj"):
			for _, m := range nugetRef.FindAllStringSubmatch(f.Text(), -1) {
				add("nuget", m[1])
			}
		}
	}
	return deps
}

// Frameworks lists the web frameworks the project declares, by short name.
func (r *Repo) Frameworks() []string {
	known := []struct{ name, eco, pkg string }{
		{"express", "npm", "express"}, {"next", "npm", "next"}, {"nestjs", "npm", "@nestjs/core"},
		{"fastify", "npm", "fastify"}, {"koa", "npm", "koa"}, {"hono", "npm", "hono"},
		{"nuxt", "npm", "nuxt"}, {"sveltekit", "npm", "@sveltejs/kit"}, {"remix", "npm", "@remix-run/node"},
		{"adonis", "npm", "@adonisjs/core"}, {"django", "pypi", "django"}, {"flask", "pypi", "flask"},
		{"fastapi", "pypi", "fastapi"}, {"laravel", "composer", "laravel/framework"}, {"symfony", "composer", "symfony/framework-bundle"},
		{"rails", "gem", "rails"}, {"spring", "maven", "spring-boot-starter-web"}, {"gin", "go", "github.com/gin-gonic/gin"},
		{"echo", "go", "github.com/labstack/echo/v4"}, {"fiber", "go", "github.com/gofiber/fiber/v2"}, {"chi", "go", "github.com/go-chi/chi/v5"},
		{"aspnet", "nuget", "Microsoft.AspNetCore.App"},
	}
	var out []string
	for _, k := range known {
		if r.HasDep(k.eco, k.pkg) {
			out = append(out, k.name)
		}
	}
	if len(out) == 0 && r.goNetHTTP() {
		out = append(out, "go-net-http")
	}
	return out
}

func (r *Repo) goNetHTTP() bool {
	for _, f := range r.Source("go") {
		if strings.Contains(f.Code(), `"net/http"`) && strings.Contains(f.Code(), "ListenAndServe") {
			return true
		}
	}
	return false
}

// Abs returns the absolute path of a slash-separated repository path.
func (r *Repo) Abs(p string) string { return filepath.Join(r.Root, filepath.FromSlash(p)) }
