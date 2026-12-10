package checks

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Errtu0/vulngo/internal/codebase"
	"github.com/Errtu0/vulngo/internal/scanner"
)

// Repo mode: checks that read the project's source repository. They only
// read files and run read-only git commands; nothing in the repository is
// built or executed. The dependency and license checks send package names and
// versions (never code) to OSV and deps.dev unless --offline is set.

// codeCheck marks checks that read the repository.
type codeCheck interface{ codeCheck() }

// codeMarker is embedded by code checks: it marks them and puts them in the
// "Code & dependencies" category.
type codeMarker struct{}

func (codeMarker) codeCheck()                 {}
func (codeMarker) Category() scanner.Category { return scanner.CategoryCode }

// IsCode reports whether c is a repo-mode check.
func IsCode(c scanner.Check) bool {
	_, ok := c.(codeCheck)
	return ok
}

// Code returns the repo-mode checks in display order. Every one honours
// inline suppression comments (see suppressMarker).
func Code() []scanner.Check {
	list := []scanner.Check{
		Secrets(),
		History(),
		Deps(),
		Licenses(),
		Passwords(),
		SQL(),
		Injection(),
		XSS(),
		Logging(),
		PII(),
		DBRules(),
		Input(),
		Errors(),
		Routes(),
		Sessions(),
		Config(),
		Docker(),
		Infra(),
		Project(),
	}
	for i, c := range list {
		list[i] = suppressible{c}
	}
	return list
}

// suppressMarker is an inline comment that silences code findings on its
// line or the line below it: vulngo's own marker and the common nosec,
// nolint:gosec and nosemgrep annotations, which mark a reviewed decision.
var suppressMarker = regexp.MustCompile(`(?i)vulngo:ignore|\bnosec\b|nolint:gosec|nosemgrep`)

// suppressible wraps a code check and drops findings on suppressed lines.
type suppressible struct{ scanner.Check }

func (suppressible) codeCheck()                 {}
func (suppressible) Category() scanner.Category { return scanner.CategoryCode }

func (s suppressible) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	findings, err := s.Check.Run(ctx, t)
	r, _ := t.Codebase(ctx)
	if r == nil {
		return findings, err
	}
	out := findings[:0]
	for _, f := range findings {
		if file := r.File(f.URL); file != nil && f.Line > 0 &&
			(suppressMarker.MatchString(file.LineText(f.Line)) || suppressMarker.MatchString(file.LineText(f.Line-1))) {
			continue
		}
		out = append(out, f)
	}
	return out, err
}

// inProse reports whether match sits in a long string of prose (a rule
// description, a log message) rather than in configuration.
func inProse(f *codebase.File, line int, match string) bool {
	text := f.LineText(line)
	for _, lit := range append(stringLit.FindAllString(text, -1), templateLit.FindAllString(text, -1)...) {
		if strings.Contains(lit, match) && strings.Count(lit, " ") >= 6 {
			return true
		}
	}
	return false
}

// ForMode keeps the checks that can run: site checks need a URL, code checks
// a repository.
func ForMode(list []scanner.Check, site, repo bool) []scanner.Check {
	var out []scanner.Check
	for _, c := range list {
		if IsCode(c) && repo || !IsCode(c) && site {
			out = append(out, c)
		}
	}
	return out
}

// repoOf returns the indexed repository, or a not-applicable error without
// --repo.
func repoOf(ctx context.Context, t *scanner.Target) (*codebase.Repo, error) {
	r, err := t.Codebase(ctx)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, scanner.NotApplicable("no repository to read (pass --repo)")
	}
	return r, nil
}

// codeHit is one pattern match in a file.
type codeHit struct {
	file  *codebase.File
	line  int
	match string
}

// findIn returns matches of re in the comment-free code of files, at most
// limit per file.
func findIn(files []*codebase.File, re *regexp.Regexp, limit int) []codeHit {
	var hits []codeHit
	for _, f := range files {
		code := f.Code()
		if code == "" {
			continue
		}
		for _, loc := range re.FindAllStringIndex(code, limit) {
			hits = append(hits, codeHit{file: f, line: f.Line(loc[0]), match: code[loc[0]:loc[1]]})
		}
	}
	return hits
}

// maxHitsPerRule caps findings of one rule; the last one counts the rest.
const maxHitsPerRule = 10

// hitFindings turns matches into findings, one per location (so SARIF can
// annotate each line), at most maxHitsPerRule; evidence describes a hit.
func hitFindings(rule scanner.Rule, hits []codeHit, evidence func(codeHit) string) []scanner.Finding {
	slices.SortStableFunc(hits, func(a, b codeHit) int {
		if a.file.Path != b.file.Path {
			return strings.Compare(a.file.Path, b.file.Path)
		}
		return a.line - b.line
	})
	var out []scanner.Finding
	seen := map[string]bool{}
	for _, h := range hits {
		key := fmt.Sprintf("%s:%d", h.file.Path, h.line)
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(out) == maxHitsPerRule {
			out[len(out)-1].Evidence += fmt.Sprintf(" (+%d more location(s))", countLocations(hits)-maxHitsPerRule)
			break
		}
		out = append(out, scanner.NewCodeFinding(rule, h.file.Path, h.line, evidence(h), lineKey(h)))
	}
	return out
}

func countLocations(hits []codeHit) int {
	seen := map[string]bool{}
	for _, h := range hits {
		seen[fmt.Sprintf("%s:%d", h.file.Path, h.line)] = true
	}
	return len(seen)
}

// lineKey identifies a hit by the text of its line, not its number, so the
// fingerprint survives edits elsewhere in the file.
func lineKey(h codeHit) string {
	return strings.Join(strings.Fields(h.file.LineText(h.line)), " ")
}

// lineEvidence shows the matched line.
func lineEvidence(h codeHit) string { return h.file.LineText(h.line) }

// langList names the languages present, most files first.
func langList(r *codebase.Repo) string {
	counts := map[string]int{}
	for _, f := range r.Files {
		if f.Lang != "" && !f.Generated {
			counts[f.Lang]++
		}
	}
	type kv struct {
		lang string
		n    int
	}
	var list []kv
	for l, n := range counts {
		switch l {
		case "json", "yaml", "toml", "ini", "xml", "html", "env", "key", "sql":
			continue
		}
		list = append(list, kv{l, n})
	}
	slices.SortFunc(list, func(a, b kv) int { return b.n - a.n })
	var parts []string
	for i, e := range list {
		if i == 5 {
			break
		}
		parts = append(parts, fmt.Sprintf("%s (%d)", e.lang, e.n))
	}
	return orUnknown(strings.Join(parts, ", "))
}

// ---- project: tests and CI (2.18) -----------------------------------------

var (
	ruleProjectSummary = scanner.Rule{
		ID: "project.summary", Title: "Repository scanned", Severity: scanner.SeverityInfo,
		Description: "What vulngo read in the repository: files, languages and frameworks.",
		Remediation: "No action needed.",
	}
	ruleProjectNoTests = scanner.Rule{
		ID: "project.no-tests", Title: "No automated tests", Severity: scanner.SeverityLow,
		Description: "The repository has no test files. Without tests, every change before and after launch is checked by hand, and regressions reach users.",
		Remediation: "Add at least smoke tests for sign-up, login, checkout and the main API routes, and run them in CI.",
	}
	ruleProjectNoCI = scanner.Rule{
		ID: "project.no-ci", Title: "No CI pipeline", Severity: scanner.SeverityInfo,
		Description: "No continuous integration configuration was found (GitHub Actions, GitLab CI, CircleCI, Bitbucket Pipelines, Azure Pipelines, Jenkins...). Tests and checks such as vulngo then only run when someone remembers.",
		Remediation: "Add a CI workflow that runs the tests and `vulngo repo . --fail-on high` on every pull request.",
	}
)

var ciFiles = regexp.MustCompile(`^(?:\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml|\.circleci/config\.ya?ml|azure-pipelines\.ya?ml|bitbucket-pipelines\.ya?ml|Jenkinsfile|\.travis\.ya?ml|\.drone\.ya?ml|\.woodpecker\.ya?ml|\.woodpecker/[^/]+\.ya?ml|\.buildkite/[^/]+\.ya?ml|appveyor\.ya?ml|cloudbuild\.ya?ml|buildspec\.ya?ml|\.semaphore/semaphore\.ya?ml|codemagic\.ya?ml)$`)

type projectCheck struct{ codeMarker }

// Project reports what was scanned and whether the project has tests and CI.
func Project() scanner.Check { return projectCheck{} }

func (projectCheck) ID() string   { return "project" }
func (projectCheck) Name() string { return "Tests & CI" }
func (projectCheck) Description() string {
	return "Repository summary (files, languages, frameworks), missing automated tests, missing CI pipeline"
}
func (projectCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleProjectSummary, ruleProjectNoTests, ruleProjectNoCI}
}

func (projectCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	git := "git: yes"
	if !r.UsesGit {
		git = "git: no (" + r.GitNote + ")"
	}
	summary := fmt.Sprintf("%d file(s); languages: %s; frameworks: %s; %s", len(r.Files), langList(r),
		orUnknown(strings.Join(r.Frameworks(), ", ")), git)
	if r.Truncated {
		summary += fmt.Sprintf("; only the first %d files were indexed", codebase.MaxFiles)
	}
	findings := []scanner.Finding{scanner.NewFinding(ruleProjectSummary, ".", summary, "")}

	tests, code, ci := 0, 0, ""
	for _, f := range r.Files {
		switch {
		case ciFiles.MatchString(f.Path):
			if ci == "" {
				ci = f.Path
			}
		case f.Test && isProgram(f.Lang):
			tests++
		case !f.Generated && isProgram(f.Lang):
			code++
		}
	}
	if tests == 0 && code >= 5 {
		findings = append(findings, scanner.NewFinding(ruleProjectNoTests, ".", fmt.Sprintf("%d source file(s), no test files", code), ""))
	}
	if ci == "" && code >= 5 {
		findings = append(findings, scanner.NewFinding(ruleProjectNoCI, ".", "no CI configuration found", ""))
	}
	return findings, ctx.Err()
}

func isProgram(lang string) bool {
	switch lang {
	case "js", "ts", "py", "php", "go", "rb", "java", "kotlin", "scala", "cs", "rust", "swift":
		return true
	}
	return false
}
