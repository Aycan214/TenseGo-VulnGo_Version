package codebase

import (
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Package is a dependency pinned in a lockfile.
type Package struct {
	// Ecosystem uses OSV's names: npm, PyPI, Packagist, Go, RubyGems,
	// crates.io, Maven, NuGet.
	Ecosystem string
	Name      string
	Version   string
	// Dev is true for development-only dependencies, which don't ship.
	Dev bool
	// License is the license the lockfile records, if any (npm, Composer).
	License string
	// File and Line locate the entry in the lockfile.
	File string
	Line int
}

// Key identifies a package version.
func (p Package) Key() string { return p.Ecosystem + "|" + p.Name + "|" + p.Version }

// Lockfiles describes which dependency files were read.
type Lockfiles struct {
	// Read lists the lockfiles parsed.
	Read []string
	// Unlocked lists manifests whose versions aren't pinned by a lockfile
	// (package.json without a lockfile, unpinned requirements, ...).
	Unlocked []string
}

var lockNames = map[string]bool{
	"package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true, "pnpm-lock.yaml": true, "bun.lock": true,
	"poetry.lock": true, "uv.lock": true, "pdm.lock": true, "pipfile.lock": true, "composer.lock": true,
	"go.mod": true, "gemfile.lock": true, "cargo.lock": true, "pom.xml": true, "packages.lock.json": true, "gradle.lockfile": true,
}

// Packages parses every lockfile of the project (third-party and test
// directories excluded) and returns the pinned packages, deduplicated.
func (r *Repo) Packages() ([]Package, Lockfiles) {
	var pkgs []Package
	var info Lockfiles
	lockDirs := map[string]bool{}
	for _, f := range r.Files {
		base := strings.ToLower(path.Base(f.Path))
		if !lockNames[base] && !(strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")) || f.Test || f.Generated {
			continue
		}
		var got []Package
		switch base {
		case "package-lock.json", "npm-shrinkwrap.json":
			got = parseNpmLock(f)
		case "yarn.lock":
			got = parseYarnLock(f, r.npmDevNames(path.Dir(f.Path)))
		case "pnpm-lock.yaml":
			got = parsePnpmLock(f)
		case "poetry.lock", "uv.lock", "pdm.lock":
			got = parseTomlPackages(f, "PyPI")
		case "cargo.lock":
			got = parseTomlPackages(f, "crates.io")
		case "pipfile.lock":
			got = parsePipfileLock(f)
		case "composer.lock":
			got = parseComposerLock(f)
		case "go.mod":
			got = parseGoMod(f)
		case "gemfile.lock":
			got = parseGemfileLock(f)
		case "pom.xml":
			got = parsePom(f)
		case "packages.lock.json":
			got = parseNugetLock(f)
		case "gradle.lockfile":
			got = parseGradleLock(f)
		default: // requirements*.txt
			var unpinned int
			got, unpinned = parseRequirements(f)
			if unpinned > 0 {
				info.Unlocked = append(info.Unlocked, f.Path+" ("+itoa(unpinned)+" unpinned)")
			}
		}
		if len(got) > 0 || base != "pom.xml" {
			info.Read = append(info.Read, f.Path)
		}
		if base != "go.mod" && base != "pom.xml" && !strings.HasPrefix(base, "requirements") {
			lockDirs[path.Dir(f.Path)] = true
		}
		pkgs = append(pkgs, got...)
	}
	// Manifests that should have a lockfile next to them or above them.
	for _, f := range r.Files {
		base := strings.ToLower(path.Base(f.Path))
		if f.Test || f.Generated {
			continue
		}
		needs := false
		switch base {
		case "package.json":
			needs = r.hasRuntimeNpmDeps(f)
		case "composer.json", "gemfile", "pipfile":
			needs = true
		case "pyproject.toml":
			needs = strings.Contains(f.Text(), "[tool.poetry") || strings.Contains(f.Text(), "dependencies")
		}
		if needs && !r.lockedBy(lockDirs, f.Path, base) {
			info.Unlocked = append(info.Unlocked, f.Path)
		}
	}
	// Deduplicate: the same version in several lockfiles counts once, and a
	// package used both as dev and runtime dependency is runtime.
	seen := map[string]int{}
	var out []Package
	for _, p := range pkgs {
		if p.Name == "" || p.Version == "" {
			continue
		}
		if i, ok := seen[p.Key()]; ok {
			if !p.Dev {
				out[i].Dev = false
			}
			continue
		}
		seen[p.Key()] = len(out)
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out, info
}

// lockedBy reports whether a manifest is covered by a lockfile: one in its
// own directory, or for npm and Python a workspace root above it that
// includes it.
func (r *Repo) lockedBy(lockDirs map[string]bool, manifest, base string) bool {
	own := path.Dir(manifest)
	if lockDirs[own] {
		return true
	}
	if base != "package.json" && base != "pyproject.toml" {
		return false
	}
	for dir := path.Dir(own); ; dir = path.Dir(dir) {
		if lockDirs[dir] && r.workspaceIncludes(dir, own) {
			return true
		}
		if dir == "." || dir == "/" || dir == "" {
			return false
		}
	}
}

// workspaceIncludes reports whether the workspace rooted at dir covers sub.
func (r *Repo) workspaceIncludes(dir, sub string) bool {
	join := func(name string) string {
		if dir == "." {
			return name
		}
		return dir + "/" + name
	}
	rel := strings.TrimPrefix(sub, dir+"/")
	if dir == "." {
		rel = sub
	}
	if r.File(join("pnpm-workspace.yaml")) != nil || r.File(join("lerna.json")) != nil || r.File(join("nx.json")) != nil {
		return true
	}
	if pj := r.File(join("package.json")); pj != nil && strings.Contains(pj.Text(), `"workspaces"`) {
		return true
	}
	if py := r.File(join("pyproject.toml")); py != nil && strings.Contains(py.Text(), "[tool.uv.workspace]") {
		return true
	}
	for _, lock := range []string{"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "uv.lock", "poetry.lock"} {
		if f := r.File(join(lock)); f != nil && strings.Contains(f.Text(), rel) {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// lineOf returns the line of the first occurrence of needle, or 0.
func lineOf(f *File, needle string) int {
	if i := strings.Index(f.Text(), needle); i >= 0 {
		return f.Line(i)
	}
	return 0
}

func registryVersion(v string) bool {
	return v != "" && !strings.ContainsAny(v, ":/") && !strings.HasPrefix(v, "file") && !strings.HasPrefix(v, "link")
}

// ---- npm --------------------------------------------------------------------

func parseNpmLock(f *File) []Package {
	var doc struct {
		Packages map[string]struct {
			Name     string          `json:"name"`
			Version  string          `json:"version"`
			Resolved string          `json:"resolved"`
			Dev      bool            `json:"dev"`
			DevOpt   bool            `json:"devOptional"`
			Link     bool            `json:"link"`
			License  json.RawMessage `json:"license"`
		} `json:"packages"`
		Dependencies map[string]npmV1Dep `json:"dependencies"`
	}
	if json.Unmarshal([]byte(f.Text()), &doc) != nil {
		return nil
	}
	var out []Package
	if len(doc.Packages) > 0 {
		for key, p := range doc.Packages {
			i := strings.LastIndex(key, "node_modules/")
			if i < 0 || p.Link || !registryVersion(p.Version) || strings.HasPrefix(p.Resolved, "file:") {
				continue
			}
			name := key[i+len("node_modules/"):]
			if p.Name != "" && p.Name != name {
				name = p.Name // an alias: "alias": "npm:real@version" installs real
			}
			out = append(out, Package{Ecosystem: "npm", Name: name, Version: p.Version, Dev: p.Dev || p.DevOpt,
				License: licenseString(p.License), File: f.Path, Line: lineOf(f, `"`+key+`"`)})
		}
		return out
	}
	var walk func(map[string]npmV1Dep)
	walk = func(deps map[string]npmV1Dep) {
		for name, d := range deps {
			if registryVersion(d.Version) {
				out = append(out, Package{Ecosystem: "npm", Name: name, Version: d.Version, Dev: d.Dev, File: f.Path, Line: lineOf(f, `"`+name+`": {`)})
			}
			walk(d.Dependencies)
		}
	}
	walk(doc.Dependencies)
	return out
}

type npmV1Dep struct {
	Version      string              `json:"version"`
	Dev          bool                `json:"dev"`
	Dependencies map[string]npmV1Dep `json:"dependencies"`
}

// licenseString reads a license field that is a string, an object with a
// type, or a list of either.
func licenseString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var obj struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &obj) == nil && obj.Type != "" {
		return obj.Type
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) == nil {
		var parts []string
		for _, item := range list {
			if l := licenseString(item); l != "" {
				parts = append(parts, l)
			}
		}
		return strings.Join(parts, " OR ")
	}
	return ""
}

// npmDevNames returns the package.json devDependencies (not also runtime
// dependencies) of the directory, to mark direct dev packages in lockfiles
// that don't record it.
func (r *Repo) npmDevNames(dir string) map[string]bool {
	pj := r.File(path.Join(dir, "package.json"))
	if dir == "." {
		pj = r.File("package.json")
	}
	if pj == nil {
		return nil
	}
	var doc struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if json.Unmarshal([]byte(pj.Text()), &doc) != nil {
		return nil
	}
	out := map[string]bool{}
	for n := range doc.DevDependencies {
		if _, rt := doc.Dependencies[n]; !rt {
			out[n] = true
		}
	}
	return out
}

func (r *Repo) hasRuntimeNpmDeps(f *File) bool {
	var doc struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	return json.Unmarshal([]byte(f.Text()), &doc) == nil && len(doc.Dependencies) > 0
}

var (
	yarnVersion = regexp.MustCompile(`^\s+version:?\s+"?([^"\s]+)"?`)
	pnpmVersion = regexp.MustCompile(`(?m)^lockfileVersion:\s*'?"?([0-9.]+)`)
)

func parseYarnLock(f *File, devNames map[string]bool) []Package {
	var out []Package
	var names []string
	header := 0
	for i, line := range strings.Split(f.Text(), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") && strings.HasSuffix(strings.TrimRight(line, "\r"), ":") {
			names, header = yarnNames(strings.TrimSuffix(strings.TrimRight(line, "\r"), ":")), i+1
			continue
		}
		if m := yarnVersion.FindStringSubmatch(line); m != nil && len(names) > 0 && strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    ") {
			for _, n := range names {
				out = append(out, Package{Ecosystem: "npm", Name: n, Version: m[1], Dev: devNames[n], File: f.Path, Line: header})
			}
			names = nil
		}
	}
	return out
}

// yarnNames extracts package names from a yarn.lock entry header such as
// `"@babel/core@^7.0.0", "@babel/core@npm:^7.1.0"`. Workspace, link, file,
// git and patch entries are skipped.
func yarnNames(header string) []string {
	seen := map[string]bool{}
	var out []string
	for _, spec := range strings.Split(header, ",") {
		spec = strings.Trim(strings.TrimSpace(spec), `"`)
		at := strings.LastIndex(spec, "@")
		if at <= 0 {
			continue
		}
		name, rng := spec[:at], strings.TrimPrefix(spec[at+1:], "npm:")
		if i := strings.Index(name, "@npm:"); i > 0 {
			name = name[i+len("@npm:"):] // alias@npm:real@range installs real
		}
		if strings.ContainsAny(rng, "/#") && !strings.HasPrefix(rng, "^") || strings.HasPrefix(rng, "workspace:") || strings.HasPrefix(rng, "link:") ||
			strings.HasPrefix(rng, "file:") || strings.HasPrefix(rng, "portal:") || strings.Contains(spec, "@patch:") || strings.HasPrefix(rng, "git") {
			continue
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

func parsePnpmLock(f *File) []Package {
	text := f.Text()
	v5 := false
	if m := pnpmVersion.FindStringSubmatch(text); m != nil && strings.HasPrefix(m[1], "5") {
		v5 = true
	}
	var out []Package
	inPackages := false
	var cur *Package
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if !strings.HasPrefix(line, " ") && line != "" {
			inPackages = line == "packages:"
			cur = nil
			continue
		}
		if !inPackages {
			continue
		}
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") && strings.HasSuffix(line, ":") {
			key := strings.Trim(strings.TrimSuffix(strings.TrimSpace(line), ":"), `'"`)
			key = strings.TrimPrefix(key, "/")
			if p := strings.IndexByte(key, '('); p > 0 {
				key = key[:p] // peer dependency suffix
			}
			var name, version string
			if v5 {
				if s := strings.LastIndex(key, "/"); s > 0 {
					name, version = key[:s], key[s+1:]
				}
			} else if a := strings.LastIndex(key, "@"); a > 0 {
				name, version = key[:a], key[a+1:]
			}
			if name != "" && registryVersion(version) {
				out = append(out, Package{Ecosystem: "npm", Name: name, Version: version, File: f.Path, Line: i + 1})
				cur = &out[len(out)-1]
			} else {
				cur = nil
			}
			continue
		}
		if cur != nil && strings.TrimSpace(line) == "dev: true" {
			cur.Dev = true
		}
	}
	return out
}

// ---- Python, Rust (TOML lockfiles) -----------------------------------------

var tomlKV = regexp.MustCompile(`^(\w+)\s*=\s*(.+)$`)

// parseTomlPackages reads [[package]] tables (poetry.lock, uv.lock,
// pdm.lock, Cargo.lock).
func parseTomlPackages(f *File, eco string) []Package {
	var out []Package
	var cur *Package
	local := false
	flush := func() {
		if cur != nil && !local && cur.Name != "" && cur.Version != "" {
			out = append(out, *cur)
		}
		cur, local = nil, false
	}
	for i, line := range strings.Split(f.Text(), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			if line == "[[package]]" {
				flush()
				cur = &Package{Ecosystem: eco, File: f.Path, Line: i + 1}
				if eco == "crates.io" {
					local = true // until a registry source is seen
				}
			} else if cur != nil && !strings.HasPrefix(line, "[package.") {
				flush()
			}
			continue
		}
		if cur == nil {
			continue
		}
		m := tomlKV.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		val := strings.Trim(m[2], `"`)
		switch m[1] {
		case "name":
			cur.Name = val
		case "version":
			cur.Version = val
		case "category":
			cur.Dev = val == "dev"
		case "source":
			if eco == "crates.io" {
				local = !strings.Contains(val, "registry+")
			} else if strings.Contains(m[2], "editable") || strings.Contains(m[2], "virtual") || strings.Contains(m[2], "directory") || strings.Contains(m[2], "path") {
				local = true
			}
		}
	}
	flush()
	return out
}

var requirementPin = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9._+!-]+)`)

func parseRequirements(f *File) (pkgs []Package, unpinned int) {
	for i, line := range strings.Split(f.Text(), "\n") {
		trimmed := strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if trimmed == "" || strings.HasPrefix(trimmed, "-") || strings.Contains(trimmed, "://") || strings.HasPrefix(trimmed, ".") {
			continue
		}
		if m := requirementPin.FindStringSubmatch(trimmed); m != nil {
			pkgs = append(pkgs, Package{Ecosystem: "PyPI", Name: m[1], Version: m[2], Dev: strings.Contains(strings.ToLower(f.Path), "dev") || strings.Contains(strings.ToLower(f.Path), "test"), File: f.Path, Line: i + 1})
		} else if requirementName.MatchString(trimmed) {
			unpinned++
		}
	}
	return pkgs, unpinned
}

func parsePipfileLock(f *File) []Package {
	var doc map[string]map[string]struct {
		Version string `json:"version"`
	}
	if json.Unmarshal([]byte(f.Text()), &doc) != nil {
		return nil
	}
	var out []Package
	for section, deps := range doc {
		if section != "default" && section != "develop" {
			continue
		}
		for name, d := range deps {
			if v := strings.TrimPrefix(d.Version, "=="); v != "" && v != d.Version {
				out = append(out, Package{Ecosystem: "PyPI", Name: name, Version: v, Dev: section == "develop", File: f.Path, Line: lineOf(f, `"`+name+`": {`)})
			}
		}
	}
	return out
}

// ---- PHP --------------------------------------------------------------------

func parseComposerLock(f *File) []Package {
	type entry struct {
		Name    string          `json:"name"`
		Version string          `json:"version"`
		License json.RawMessage `json:"license"`
	}
	var doc struct {
		Packages    []entry `json:"packages"`
		PackagesDev []entry `json:"packages-dev"`
	}
	if json.Unmarshal([]byte(f.Text()), &doc) != nil {
		return nil
	}
	var out []Package
	add := func(list []entry, dev bool) {
		for _, e := range list {
			v := strings.TrimPrefix(e.Version, "v")
			if strings.HasPrefix(v, "dev-") || strings.HasSuffix(v, "-dev") {
				continue
			}
			out = append(out, Package{Ecosystem: "Packagist", Name: e.Name, Version: v, Dev: dev, License: licenseString(e.License),
				File: f.Path, Line: lineOf(f, `"name": "`+e.Name+`"`)})
		}
	}
	add(doc.Packages, false)
	add(doc.PackagesDev, true)
	return out
}

// ---- Go -----------------------------------------------------------------------

var goModLine = regexp.MustCompile(`^\s*(?:require\s+)?([^\s()]+\.[^\s()]+)\s+(v[0-9][^\s]*)`)

func parseGoMod(f *File) []Package {
	var out []Package
	inRequire := false
	for i, line := range strings.Split(f.Text(), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "require ("):
			inRequire = true
			continue
		case trimmed == ")":
			inRequire = false
			continue
		case strings.HasPrefix(trimmed, "toolchain go"):
			out = append(out, Package{Ecosystem: "Go", Name: "stdlib", Version: strings.TrimPrefix(trimmed, "toolchain go"), File: f.Path, Line: i + 1})
			continue
		}
		if !inRequire && !strings.HasPrefix(trimmed, "require ") {
			continue
		}
		if m := goModLine.FindStringSubmatch(trimmed); m != nil {
			out = append(out, Package{Ecosystem: "Go", Name: m[1], Version: strings.TrimPrefix(m[2], "v"), File: f.Path, Line: i + 1})
		}
	}
	return out
}

// ---- Ruby -------------------------------------------------------------------

var gemSpec = regexp.MustCompile(`^    ([A-Za-z0-9_.-]+) \(([0-9][^)\s-]*)(?:-[^)]*)?\)$`)

func parseGemfileLock(f *File) []Package {
	var out []Package
	inGem := false
	for i, line := range strings.Split(f.Text(), "\n") {
		line = strings.TrimRight(line, "\r")
		if !strings.HasPrefix(line, " ") {
			inGem = line == "GEM"
			continue
		}
		if inGem {
			if m := gemSpec.FindStringSubmatch(line); m != nil {
				out = append(out, Package{Ecosystem: "RubyGems", Name: m[1], Version: m[2], File: f.Path, Line: i + 1})
			}
		}
	}
	return out
}

// ---- JVM --------------------------------------------------------------------

var (
	pomDependency = regexp.MustCompile(`(?s)<dependency>(.*?)</dependency>`)
	pomTag        = func(tag string) *regexp.Regexp {
		return regexp.MustCompile(`<` + tag + `>\s*([^<]+?)\s*</` + tag + `>`)
	}
	pomGroup      = pomTag("groupId")
	pomArtifact   = pomTag("artifactId")
	pomVersionTag = pomTag("version")
	pomScope      = pomTag("scope")
	pomProperties = regexp.MustCompile(`(?s)<properties>(.*?)</properties>`)
	pomProperty   = regexp.MustCompile(`<([\w.-]+)>\s*([^<]+?)\s*</[\w.-]+>`)
)

func parsePom(f *File) []Package {
	text := f.Text()
	props := map[string]string{}
	if m := pomProperties.FindStringSubmatch(text); m != nil {
		for _, p := range pomProperty.FindAllStringSubmatch(m[1], -1) {
			props[p[1]] = p[2]
		}
	}
	var out []Package
	for _, loc := range pomDependency.FindAllStringSubmatchIndex(text, -1) {
		block := text[loc[2]:loc[3]]
		g, a, v := pomGroup.FindStringSubmatch(block), pomArtifact.FindStringSubmatch(block), pomVersionTag.FindStringSubmatch(block)
		if g == nil || a == nil || v == nil {
			continue
		}
		version := v[1]
		if strings.HasPrefix(version, "${") {
			version = props[strings.TrimSuffix(strings.TrimPrefix(version, "${"), "}")]
		}
		if version == "" || strings.ContainsAny(version, "$[(,") {
			continue
		}
		scope := ""
		if s := pomScope.FindStringSubmatch(block); s != nil {
			scope = s[1]
		}
		out = append(out, Package{Ecosystem: "Maven", Name: g[1] + ":" + a[1], Version: version, Dev: scope == "test" || scope == "provided",
			File: f.Path, Line: f.Line(loc[0])})
	}
	return out
}

func parseGradleLock(f *File) []Package {
	var out []Package
	for i, line := range strings.Split(f.Text(), "\n") {
		coords, confs, ok := strings.Cut(strings.TrimSpace(line), "=")
		parts := strings.Split(coords, ":")
		if !ok || len(parts) != 3 || strings.HasPrefix(line, "#") {
			continue
		}
		dev := !strings.Contains(confs, "runtimeClasspath") && !strings.Contains(confs, "compileClasspath")
		out = append(out, Package{Ecosystem: "Maven", Name: parts[0] + ":" + parts[1], Version: parts[2], Dev: dev, File: f.Path, Line: i + 1})
	}
	return out
}

// ---- .NET -------------------------------------------------------------------

func parseNugetLock(f *File) []Package {
	var doc struct {
		Dependencies map[string]map[string]struct {
			Type     string `json:"type"`
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if json.Unmarshal([]byte(f.Text()), &doc) != nil {
		return nil
	}
	var out []Package
	for _, deps := range doc.Dependencies {
		for name, d := range deps {
			if d.Resolved != "" && d.Type != "Project" {
				out = append(out, Package{Ecosystem: "NuGet", Name: name, Version: d.Resolved, File: f.Path, Line: lineOf(f, `"`+name+`": {`)})
			}
		}
	}
	return out
}

// OwnScope returns the npm scope of the root package ("@acme"), whose
// packages are the project's own and are never sent to outside databases.
func (r *Repo) OwnScope() string {
	pj := r.File("package.json")
	if pj == nil {
		return ""
	}
	var doc struct {
		Name string `json:"name"`
	}
	if json.Unmarshal([]byte(pj.Text()), &doc) != nil || !strings.HasPrefix(doc.Name, "@") {
		return ""
	}
	scope, _, _ := strings.Cut(doc.Name, "/")
	return scope
}
