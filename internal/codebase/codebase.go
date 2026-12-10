// Package codebase indexes a source repository for vulngo's code checks: the
// files that belong to the project (git's view when git is available), their
// language, whether they are tests or generated output, and the packages the
// project depends on. It only reads; nothing in the repository is executed.
package codebase

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// MaxFiles caps the index; bigger repositories are scanned partially.
	MaxFiles = 50000
	// MaxFileSize skips larger files (bundles, data dumps).
	MaxFileSize = 2 << 20
)

// File is one file of the project.
type File struct {
	// Path is slash-separated and relative to the repository root.
	Path string
	Size int64
	// Lang is a short language name ("js", "ts", "py", "php", "go", "env",
	// "docker", "yaml", ...) or "" for files the checks don't read as code.
	Lang string
	// Tracked is true when the file is committed to git.
	Tracked bool
	// Test marks test code, fixtures and mocks.
	Test bool
	// Generated marks build output (dist, .next, coverage, ...).
	Generated bool

	abs   string
	once  sync.Once
	text  string
	code  string
	lines []int
}

// Repo is an indexed repository.
type Repo struct {
	// Root is the absolute path of the scanned directory.
	Root string
	// Files is sorted by path.
	Files []*File
	// UsesGit is true when git metadata was used to list the files.
	UsesGit bool
	// GitNote explains why git was not used, if it wasn't.
	GitNote string
	// Truncated is true when MaxFiles was reached.
	Truncated bool

	byPath map[string]*File
	deps   map[string]bool
}

// thirdParty directories hold code the project doesn't own; they are skipped.
var thirdParty = map[string]bool{
	"node_modules": true, "vendor": true, "bower_components": true, "jspm_packages": true,
	".venv": true, "venv": true, "virtualenv": true, "site-packages": true, "__pycache__": true,
	".git": true, ".hg": true, ".svn": true, "Pods": true, ".gradle": true, ".terraform": true,
	".tox": true, ".mypy_cache": true, ".pytest_cache": true, ".ruff_cache": true, ".cache": true,
	".turbo": true, ".yarn": true, ".pnpm-store": true, ".parcel-cache": true, ".angular": true,
}

// generated directories hold build output.
var generated = map[string]bool{
	"dist": true, "build": true, "out": true, ".next": true, ".nuxt": true, ".output": true,
	".svelte-kit": true, "coverage": true, "target": true, "bin": true, "obj": true,
	".vercel": true, ".netlify": true, ".docusaurus": true, ".expo": true, "storage": true,
	"public/build": true, "public/hot": true, "htmlcov": true,
}

var testDirs = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "spec": true, "specs": true, "__mocks__": true,
	"mocks": true, "fixtures": true, "__fixtures__": true, "testdata": true, "e2e": true,
	"cypress": true, "playwright": true, "test-utils": true, "testing": true,
	// sample code is not deployed either
	"examples": true, "example": true, "samples": true, "sample": true,
}

var langByExt = map[string]string{
	".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".vue": "js", ".svelte": "js", ".astro": "js",
	".ts": "ts", ".tsx": "ts", ".mts": "ts", ".cts": "ts",
	".py": "py", ".php": "php", ".go": "go", ".rb": "rb", ".erb": "rb",
	".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".cs": "cs", ".rs": "rust", ".swift": "swift",
	".yml": "yaml", ".yaml": "yaml", ".json": "json", ".toml": "toml", ".ini": "ini", ".cfg": "ini", ".conf": "ini",
	".xml": "xml", ".properties": "ini", ".sh": "sh", ".bash": "sh", ".tf": "terraform", ".sql": "sql",
	".html": "html", ".htm": "html", ".twig": "html", ".config": "xml", ".csproj": "xml", ".gradle": "kotlin",
	".pem": "key", ".key": "key", ".p12": "key", ".pfx": "key", ".jks": "key", ".keystore": "key", ".npmrc": "ini", ".pypirc": "ini",
}

// LangOf guesses a file's language from its name.
func LangOf(p string) string {
	base := path.Base(p)
	lower := strings.ToLower(base)
	switch {
	case lower == ".env" || strings.HasPrefix(lower, ".env.") || strings.HasSuffix(lower, ".env"):
		return "env"
	case lower == "dockerfile" || strings.HasPrefix(lower, "dockerfile.") || strings.HasSuffix(lower, ".dockerfile"):
		return "docker"
	case lower == "gemfile" || lower == "rakefile":
		return "rb"
	case lower == "id_rsa" || lower == "id_ed25519" || lower == "id_ecdsa" || lower == "id_dsa":
		return "key"
	case lower == ".npmrc" || lower == ".pypirc" || lower == ".netrc":
		return "ini"
	}
	return langByExt[strings.ToLower(path.Ext(base))]
}

func classify(p string) (test, gen bool) {
	parts := strings.Split(p, "/")
	for i, part := range parts[:len(parts)-1] {
		low := strings.ToLower(part)
		if testDirs[low] {
			test = true
		}
		if generated[low] || (i+1 < len(parts) && generated[low+"/"+strings.ToLower(parts[i+1])]) {
			gen = true
		}
	}
	base := strings.ToLower(parts[len(parts)-1])
	switch {
	case strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") || strings.Contains(base, ".stories."),
		strings.HasSuffix(base, "_test.go"), strings.HasSuffix(base, "_test.py"), strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py"),
		base == "conftest.py", strings.HasSuffix(base, "_spec.rb"), strings.HasSuffix(base, "test.java"), strings.HasSuffix(base, "tests.cs"),
		strings.HasSuffix(base, "test.php"), strings.HasSuffix(base, ".cy.js"), strings.HasSuffix(base, ".cy.ts"):
		test = true
	}
	if strings.HasSuffix(base, ".min.js") || strings.HasSuffix(base, ".min.css") || strings.HasSuffix(base, ".map") || strings.HasSuffix(base, ".bundle.js") {
		gen = true
	}
	return test, gen
}

// IsThirdParty reports whether a slash-separated path lies in a directory of
// code the project doesn't own (node_modules, vendor, virtualenvs, ...).
func IsThirdParty(p string) bool { return skipPath(p) }

// IsTestPath reports whether a slash-separated path is test code or data.
func IsTestPath(p string) bool {
	test, _ := classify(p)
	return test
}

func skipPath(p string) bool {
	for _, part := range strings.Split(p, "/") {
		if thirdParty[part] {
			return true
		}
	}
	return false
}

// Open indexes the repository at root.
func Open(ctx context.Context, root string) (*Repo, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("repository %s: %w", root, err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("repository %s is not a directory", root)
	}
	r := &Repo{Root: abs, byPath: map[string]*File{}}
	tracked, others, gitErr := r.gitFiles(ctx)
	if gitErr == nil {
		r.UsesGit = true
		for _, p := range tracked {
			r.add(p, true)
		}
		for _, p := range others {
			r.add(p, false)
		}
	} else {
		r.GitNote = gitErr.Error()
		if err := r.walk(ctx); err != nil {
			return nil, err
		}
	}
	sort.Slice(r.Files, func(i, j int) bool { return r.Files[i].Path < r.Files[j].Path })
	r.deps = r.manifestDeps()
	return r, ctx.Err()
}

func (r *Repo) add(p string, tracked bool) {
	p = filepath.ToSlash(p)
	if p == "" || skipPath(p) || r.byPath[p] != nil {
		return
	}
	if len(r.Files) >= MaxFiles {
		r.Truncated = true
		return
	}
	abs := filepath.Join(r.Root, filepath.FromSlash(p))
	st, err := os.Lstat(abs)
	if err != nil || !st.Mode().IsRegular() {
		return // deleted in the work tree, a symlink or a directory
	}
	test, gen := classify(p)
	f := &File{Path: p, Size: st.Size(), Lang: LangOf(p), Tracked: tracked, Test: test, Generated: gen, abs: abs}
	r.Files = append(r.Files, f)
	r.byPath[p] = f
}

func (r *Repo) walk(ctx context.Context) error {
	ignore := loadGitignore(filepath.Join(r.Root, ".gitignore"))
	return filepath.WalkDir(r.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, _ := filepath.Rel(r.Root, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			if thirdParty[d.Name()] || ignore.match(rel, true) {
				return filepath.SkipDir
			}
			return nil
		}
		if ignore.match(rel, false) {
			return nil
		}
		r.add(rel, false)
		if r.Truncated {
			return filepath.SkipAll
		}
		return nil
	})
}

// File returns the file at the slash-separated path, or nil.
func (r *Repo) File(p string) *File { return r.byPath[p] }

// Select returns the files for which keep returns true.
func (r *Repo) Select(keep func(*File) bool) []*File {
	var out []*File
	for _, f := range r.Files {
		if keep(f) {
			out = append(out, f)
		}
	}
	return out
}

// Source returns the project's own source files in the given languages:
// tests and build output are left out.
func (r *Repo) Source(langs ...string) []*File {
	return r.Select(func(f *File) bool {
		return !f.Test && !f.Generated && f.Size <= MaxFileSize && slices.Contains(langs, f.Lang)
	})
}

// HasDep reports whether a manifest (package.json, requirements.txt,
// composer.json, go.mod, Gemfile, pom.xml, ...) declares the package.
// ecosystem is "npm", "pypi", "composer", "go", "gem", "maven" or "nuget".
func (r *Repo) HasDep(ecosystem, name string) bool {
	return r.deps[ecosystem+":"+normalizeName(ecosystem, name)]
}

// HasAnyDep reports whether any of the packages is declared.
func (r *Repo) HasAnyDep(ecosystem string, names ...string) bool {
	for _, n := range names {
		if r.HasDep(ecosystem, n) {
			return true
		}
	}
	return false
}

// Text returns the file's content, or "" for binary or oversized files.
func (f *File) Text() string {
	f.load()
	return f.text
}

// Code returns the content with comments blanked out (same length and line
// numbers), so patterns don't match commented-out code or documentation.
func (f *File) Code() string {
	f.load()
	return f.code
}

func (f *File) load() {
	f.once.Do(func() {
		if f.Size > MaxFileSize {
			return
		}
		b, err := os.ReadFile(f.abs)
		if err != nil || bytes.IndexByte(b[:min(len(b), 8000)], 0) >= 0 {
			return
		}
		f.text = string(b)
		f.code = StripComments(f.Lang, f.text)
		f.lines = []int{0}
		for i := 0; i < len(b); i++ {
			if b[i] == '\n' {
				f.lines = append(f.lines, i+1)
			}
		}
	})
}

// Line returns the 1-based line number of a byte offset in the content.
func (f *File) Line(offset int) int {
	f.load()
	return sort.SearchInts(f.lines, offset+1)
}

// LineText returns the trimmed text of a 1-based line.
func (f *File) LineText(n int) string {
	f.load()
	if n < 1 || n > len(f.lines) {
		return ""
	}
	end := len(f.text)
	if n < len(f.lines) {
		end = f.lines[n] - 1
	}
	return strings.TrimSpace(f.text[f.lines[n-1]:end])
}

// ErrNoGit is the GitNote of a directory that is not a git repository.
var ErrNoGit = errors.New("not a git repository")

// gitFiles lists tracked and untracked-but-not-ignored files.
func (r *Repo) gitFiles(ctx context.Context) (tracked, others []string, err error) {
	if _, err := exec.LookPath("git"); err != nil {
		return nil, nil, errors.New("git is not installed (install git to search the history for secrets)")
	}
	if out, err := r.Git(ctx, "rev-parse", "--is-inside-work-tree"); err != nil || strings.TrimSpace(string(out)) != "true" {
		if err != nil && strings.Contains(err.Error(), "dubious ownership") {
			return nil, nil, errors.New("git refused the repository (dubious ownership); add it with git config --global --add safe.directory to scan its history")
		}
		return nil, nil, ErrNoGit
	}
	t, err := r.Git(ctx, "ls-files", "-z", "--cached")
	if err != nil {
		return nil, nil, err
	}
	o, err := r.Git(ctx, "ls-files", "-z", "--others", "--exclude-standard")
	if err != nil {
		return nil, nil, err
	}
	return splitNul(t), splitNul(o), nil
}

func splitNul(b []byte) []string {
	var out []string
	for _, p := range bytes.Split(b, []byte{0}) {
		if len(p) > 0 {
			out = append(out, string(p))
		}
	}
	return out
}

// gitSafety turns off every git feature that could run a program named in
// the repository's own config: an untrusted repository must not execute code
// when vulngo reads it.
var gitSafety = []string{
	"-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.DevNull, "-c", "core.pager=cat",
	"-c", "diff.external=", "-c", "core.sshCommand=false", "-c", "protocol.allow=never", "--no-pager",
}

// Git runs a read-only git command in the repository and returns stdout.
func (r *Repo) Git(ctx context.Context, args ...string) ([]byte, error) {
	cmd := r.gitCmd(ctx, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("git %s: %s", args[0], firstLine(msg))
	}
	return stdout.Bytes(), nil
}

// GitStream runs a read-only git command and calls line for every line of
// its output until line returns false or the time limit is reached.
func (r *Repo) GitStream(ctx context.Context, limit time.Duration, line func(string) bool, args ...string) (complete bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd := r.gitCmd(ctx, args...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return false, err
	}
	if err := cmd.Start(); err != nil {
		return false, err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	complete = true
	for sc.Scan() {
		if !line(sc.Text()) {
			complete = false
			break
		}
	}
	if sc.Err() != nil {
		complete = false // a line over 1 MiB (minified code) ends the stream
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if ctx.Err() != nil {
		complete = false
	}
	return complete, nil
}

func (r *Repo) gitCmd(ctx context.Context, args ...string) *exec.Cmd {
	full := append(append([]string{}, gitSafety...), "-C", r.Root)
	full = append(full, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C")
	return cmd
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
