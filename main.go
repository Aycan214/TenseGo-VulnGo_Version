// Command vulngo is a launch preflight scanner: run it against a staging or
// local URL before going live to catch common misconfigurations.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"

	"github.com/Errtu0/vulngo/internal/browser"
	"github.com/Errtu0/vulngo/internal/checks"
	"github.com/Errtu0/vulngo/internal/codebase"
	"github.com/Errtu0/vulngo/internal/reporter"
	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/theme"
	"github.com/Errtu0/vulngo/internal/tui"
	"github.com/Errtu0/vulngo/internal/version"
)

// Exit codes.
const (
	exitOK          = 0
	exitGateFailed  = 1
	exitError       = 2
	exitInterrupted = 130
)

type headerFlag map[string]string

func (h headerFlag) String() string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ", ")
}

func (h headerFlag) Set(value string) error {
	k, v, ok := strings.Cut(value, ":")
	if !ok || strings.TrimSpace(k) == "" {
		return fmt.Errorf("invalid header %q: expected 'Name: value'", value)
	}
	h[strings.TrimSpace(k)] = strings.TrimSpace(v)
	return nil
}

// resolveFlag collects curl-style --resolve host:port:addr entries.
type resolveFlag map[string]string

func (r resolveFlag) String() string {
	keys := make([]string, 0, len(r))
	for k := range r {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ", ")
}

func (r resolveFlag) Set(value string) error {
	// host:port:addr, where addr may be an IPv6 address in brackets.
	host, rest, ok1 := strings.Cut(value, ":")
	port, addr, ok2 := strings.Cut(rest, ":")
	addr = strings.Trim(addr, "[]")
	if !ok1 || !ok2 || host == "" || net.ParseIP(addr) == nil {
		return fmt.Errorf("invalid --resolve %q: expected host:port:ip, e.g. example.com:443:203.0.113.10", value)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("invalid --resolve %q: bad port %q", value, port)
	}
	r[strings.ToLower(net.JoinHostPort(host, port))] = addr
	return nil
}

func main() {
	os.Exit(run(os.Args[1:]))
}

// isTerminal uses the console API (GetConsoleMode on Windows), which is reliable
// for a double-clicked .exe where file-mode checks are not.
func isTerminal(f *os.File) bool {
	return term.IsTerminal(int(f.Fd()))
}

// waitForEnter keeps a double-clicked console window open long enough to read
// an error before it closes.
func waitForEnter() {
	fmt.Fprint(os.Stderr, "\nPress Enter to exit...")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func run(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(args) > 0 && args[0] == "diff" {
		return runDiff(args[1:])
	}
	if len(args) > 0 && args[0] == "install-browser" {
		if _, err := browser.Install(ctx, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return exitError
		}
		fmt.Println("The browser checks will use it from now on.")
		return exitOK
	}
	if len(args) > 0 && args[0] == "repo" {
		// vulngo repo [dir] [flags]  ==  vulngo --repo dir [flags]
		dir := "."
		rest := args[1:]
		if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			dir, rest = rest[0], rest[1:]
		}
		args = append([]string{"--repo", dir}, rest...)
	}
	if len(args) == 0 {
		if isTerminal(os.Stdin) && isTerminal(os.Stdout) {
			offerBrowserInstall(ctx, "")
			if err := tui.RunInteractive(ctx); err != nil {
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				waitForEnter()
				return exitError
			}
			return exitOK
		}
		printUsage(os.Stderr, nil)
		return exitError
	}

	fs := flag.NewFlagSet("vulngo", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	target := fs.String("u", "", "Target URL to scan, e.g. https://staging.example.com")
	headers := headerFlag{}
	fs.Var(headers, "H", "Header sent with every request, 'Name: value' (repeatable; e.g. auth cookie to scan behind login)")
	resolve := resolveFlag{}
	fs.Var(resolve, "resolve", "Pin host:port to an IP, like curl (repeatable): scan a new server under its real domain before switching DNS")
	timeout := fs.Duration("t", 10*time.Second, "Per-request timeout")
	concurrency := fs.Int("c", 5, "Maximum concurrent requests (keep it low on shared environments)")
	maxPages := fs.Int("max-pages", scanner.DefaultMaxPages, "Same-site HTML pages to crawl for SEO, accessibility, privacy and link checks (1 = start page only)")
	insecure := fs.Bool("insecure", false, "Skip TLS verification for content checks (certificate issues are still reported)")
	browserMode := fs.String("browser", "auto", "Render pages in headless Chrome/Edge/Chromium for Core Web Vitals, contrast, JS-built pages and JS errors: auto, on or off")
	browserPath := fs.String("browser-path", "", "Browser executable for --browser (default: find Chrome, Edge or Chromium)")
	browserPages := fs.Int("browser-pages", 0, "Crawled pages to render in the browser (0 = every crawled page; lower it for faster scans)")
	consentTest := fs.Bool("consent-test", false, "Browser mode: click the cookie banner's Reject button and check that tracking stops (an interaction, so off by default)")
	repoDir := fs.String("repo", "", "Repo mode: the project's source code, a folder or a Git link (https://github.com/owner/repo, also .../tree/branch/folder); adds the code checks (secrets, git history, vulnerable dependencies, password hashing, SQL, routes, Docker, ...). Without a URL only the code is scanned")
	diffBase := fs.String("diff-base", "", "Repo mode, for pull requests: report code findings only on lines changed since this branch, tag or commit (e.g. origin/main)")
	importSARIF := fs.String("import-sarif", "", "Comma-separated SARIF files from other tools (CodeQL, Semgrep, ...) to merge into the report, score and gate")
	sbomPath := fs.String("sbom", "", "Repo mode: write a CycloneDX SBOM (JSON) of the packages in the lockfiles to this file")
	offline := fs.Bool("offline", false, "Repo mode: don't query OSV and deps.dev for known vulnerabilities and licenses (package names never leave the machine)")
	oldURLs := fs.String("old-urls", "", "Site migration: file with the old site's URLs (one per line, or a sitemap.xml) or the URL of its sitemap; every old path must still work on the new site")
	only := fs.String("only", "", "Comma-separated check IDs to run (see --list-checks)")
	skip := fs.String("skip", "", "Comma-separated check IDs to skip")
	failOn := fs.String("fail-on", "", "CI gate: exit 1 if a finding at or above this severity exists (info|low|medium|high|critical)")
	minSeverity := fs.String("min-severity", "info", "Hide terminal findings below this severity (exported reports keep everything)")
	baselinePath := fs.String("baseline", "", "Previous vulngo JSON report: known findings are marked and don't fail the gate")
	htmlPath := fs.String("html", "", "Write a standalone HTML report to this file")
	outputFormat := fs.String("output-format", "", "Comma-separated report formats: json,sarif,markdown,junit,html")
	outputFile := fs.String("output-file", "", "File for a single --output-format, or '-' for stdout")
	outputDir := fs.String("output-dir", reporter.DefaultOutputDir, "Directory for reports when --output-file is not set")
	badgePath := fs.String("badge", "", "Write an SVG readiness badge (score and verdict) to this file, e.g. for your README")
	configPath := fs.String("config", "", "Config file (default: .vulngo.yml in the current directory, if present)")
	githubSummary := fs.Bool("github-summary", false, "Append a Markdown summary to $GITHUB_STEP_SUMMARY (automatic when the variable is set)")
	noTUI := fs.Bool("no-tui", false, "Disable the live progress view (automatic when stdout is not a terminal)")
	listChecks := fs.Bool("list-checks", false, "List available checks and rules, then exit")
	showVersion := fs.Bool("version", false, "Print version and exit")
	fs.BoolVar(showVersion, "v", false, "Print version and exit")

	// Allow the URL as the first or last positional argument:
	//   vulngo https://example.com --fail-on high
	//   vulngo --fail-on high https://example.com
	var positional []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positional = append(positional, args[0])
		args = args[1:]
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUsage(os.Stdout, fs)
			return exitOK
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n\n", err)
		printUsage(os.Stderr, fs)
		return exitError
	}
	positional = append(positional, fs.Args()...)

	if *showVersion {
		fmt.Printf("vulngo %s (by Larch Studios)\n", version.String())
		return exitOK
	}
	if *listChecks {
		printChecks(os.Stdout)
		return exitOK
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return exitError
	}
	if err := applyConfig(fs, cfg); err != nil {
		return usageError(err.Error())
	}

	if *target == "" && len(positional) == 1 {
		*target = positional[0]
	} else if len(positional) > 0 {
		fmt.Fprintf(os.Stderr, "Error: unexpected arguments: %s\n", strings.Join(positional, " "))
		return exitError
	}
	hasSite, hasRepo := strings.TrimSpace(*target) != "", strings.TrimSpace(*repoDir) != ""
	if !hasSite && !hasRepo {
		fmt.Fprintln(os.Stderr, "Error: a target URL is required (vulngo https://staging.example.com), or a repository (vulngo repo ./my-app)")
		return exitError
	}

	// Validate everything before sending a single request.
	if *timeout <= 0 {
		return usageError("-t must be a positive duration")
	}
	if *maxPages < 1 || *maxPages > 500 {
		return usageError("--max-pages must be between 1 and 500")
	}
	switch *browserMode {
	case "auto", "on", "off":
	default:
		return usageError("--browser must be auto, on or off")
	}
	if *browserPages < 0 || *browserPages > 500 {
		return usageError("--browser-pages must be between 0 and 500 (0 = every crawled page)")
	}
	if *concurrency < 1 || *concurrency > 50 {
		return usageError("-c must be between 1 and 50")
	}
	gateEnabled := strings.TrimSpace(*failOn) != ""
	threshold := scanner.SeverityHigh
	if gateEnabled {
		s, err := scanner.ParseSeverity(*failOn)
		if err != nil {
			return usageError("--fail-on: " + err.Error())
		}
		threshold = s
	}
	minSev, err := scanner.ParseSeverity(*minSeverity)
	if err != nil {
		return usageError("--min-severity: " + err.Error())
	}
	formats, err := reporter.ParseFormats(*outputFormat)
	if err != nil {
		return usageError(err.Error())
	}
	if strings.TrimSpace(*outputFile) != "" && len(formats) == 0 {
		return usageError("--output-file needs --output-format")
	}
	if len(formats) > 1 && strings.TrimSpace(*outputFile) != "" {
		return usageError("--output-file can only be used with a single --output-format; use --output-dir for several")
	}
	summaryPath := strings.TrimSpace(os.Getenv("GITHUB_STEP_SUMMARY"))
	if *githubSummary && summaryPath == "" {
		return usageError("--github-summary was set but GITHUB_STEP_SUMMARY is empty")
	}
	selected, err := checks.Select(*only, *skip)
	if err != nil {
		return usageError(err.Error())
	}
	if strings.TrimSpace(*diffBase) != "" && !hasRepo {
		return usageError("--diff-base needs the code: add --repo <folder or link> (or use vulngo repo)")
	}
	if strings.TrimSpace(*sbomPath) != "" && !hasRepo {
		return usageError("--sbom needs the code: add --repo <folder or link> (or use vulngo repo)")
	}
	if selected = checks.ForMode(selected, hasSite, hasRepo); len(selected) == 0 {
		if hasSite {
			return usageError("no checks selected: code checks need --repo")
		}
		return usageError("no checks selected: without a URL only code checks can run")
	}
	var baseline map[string]bool
	if strings.TrimSpace(*baselinePath) != "" {
		if baseline, err = reporter.LoadBaseline(*baselinePath); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return exitError
		}
	}

	// A repository link is downloaded to a temporary folder first.
	repoPath, repoLabel := strings.TrimSpace(*repoDir), ""
	if hasRepo && codebase.IsRemote(repoPath) {
		progress := io.Writer(os.Stdout)
		if strings.TrimSpace(*outputFile) == "-" {
			progress = os.Stderr
		}
		dir, cleanup, err := codebase.Fetch(ctx, repoPath, progress)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return exitError
		}
		defer cleanup()
		repoPath, repoLabel = dir, strings.TrimSpace(*repoDir)
	}
	opts := scanner.Options{
		Timeout:      *timeout,
		Headers:      headers,
		Insecure:     *insecure,
		Concurrency:  *concurrency,
		Resolve:      resolve,
		MaxPages:     *maxPages,
		Browser:      *browserMode,
		BrowserPath:  *browserPath,
		BrowserPages: *browserPages,
		ConsentTest:  *consentTest,
		OldURLs:      *oldURLs,
		Repo:         repoPath,
		RepoLabel:    repoLabel,
		Offline:      *offline,
	}
	var t *scanner.Target
	if hasSite {
		t, err = scanner.NewTarget(*target, opts)
	} else {
		t, err = scanner.NewCodeTarget(opts)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return exitError
	}

	// When a report goes to stdout, all human-readable output moves to stderr
	// so `--output-file - | jq` stays valid JSON.
	stdoutIsReport := strings.TrimSpace(*outputFile) == "-"
	humanFile := os.Stdout
	if stdoutIsReport {
		humanFile = os.Stderr
	}
	st := theme.New(lipgloss.NewRenderer(humanFile))
	human := io.Writer(humanFile)

	if hasSite && *browserMode != "off" && !stdoutIsReport {
		offerBrowserInstall(ctx, *browserPath)
	}
	if err := scanner.Preflight(ctx, t); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return exitError
	}

	var rep *scanner.Report
	if !*noTUI && !stdoutIsReport && isTerminal(os.Stdout) && isTerminal(os.Stdin) {
		rep = tui.RunScan(ctx, t, selected)
	} else {
		fmt.Fprintln(human, st.Muted.Render(fmt.Sprintf("vulngo %s scanning %s (%d checks)", version.String(), t.Label(), len(selected))))
		rep = scanner.Run(ctx, t, selected, scanner.RunOptions{OnEvent: func(e scanner.Event) {
			if e.Kind == scanner.EventCheckFinished {
				fmt.Fprintln(human, reporter.ProgressLine(st, e))
			}
		}})
	}

	if list := splitCSV(*importSARIF); len(list) > 0 {
		imported, rules, tools, err := reporter.ImportSARIF(list)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return exitError
		}
		rep.Findings = append(rep.Findings, imported...)
		rep.Rules = append(rep.Rules, rules...)
		rep.Checks = append(rep.Checks, scanner.CheckResult{ID: "import", Name: "Imported: " + strings.Join(tools, ", "), Category: scanner.CategoryCode, Status: scanner.StatusOK, Findings: len(imported)})
		scanner.SortFindings(rep.Findings)
		fmt.Fprintf(human, "Imported %d finding(s) from %s\n", len(imported), strings.Join(tools, ", "))
	}
	if base := strings.TrimSpace(*diffBase); base != "" {
		cb, err := t.Codebase(ctx)
		if err == nil && cb != nil {
			var changed map[string][][2]int
			if changed, err = cb.ChangedLines(ctx, base); err == nil {
				kept, hidden := rep.Findings[:0], 0
				for _, f := range rep.Findings {
					if !f.IsCode() || f.URL == "." || codebase.InRanges(changed[f.URL], f.Line) {
						kept = append(kept, f)
					} else {
						hidden++
					}
				}
				rep.Findings = kept
				fmt.Fprintf(human, "--diff-base %s: %d code finding(s) outside the changed lines hidden\n", base, hidden)
			}
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return exitError
		}
	}
	if cfg != nil {
		for _, s := range rep.ApplySuppressions(cfg.ignore, time.Now()) {
			fmt.Fprintf(os.Stderr, "Warning: the ignore entry for %s in %s expired on %s, so its findings are reported again\n", s.Rule, cfg.path, s.Until.Format("2006-01-02"))
		}
	}
	rep.ApplyBaseline(baseline)
	gate := scanner.EvaluateGate(rep, gateEnabled, threshold)

	reporter.RenderTerminal(human, st, rep, gate, reporter.TerminalOptions{Width: reporter.TerminalWidth(humanFile), MinSeverity: minSev})

	exitCode := exitOK
	fail := func(format string, a ...any) {
		fmt.Fprintf(os.Stderr, "Error: "+format+"\n", a...)
		exitCode = exitError
	}

	if p := strings.TrimSpace(*sbomPath); p != "" {
		if cb, err := t.Codebase(ctx); err != nil || cb == nil {
			fail("SBOM: the repository could not be read: %v", err)
		} else {
			pkgs, _ := cb.Packages()
			name := strings.TrimSuffix(path.Base(filepath.ToSlash(t.RepoName())), ".git")
			if data, err := reporter.CycloneDX(name, pkgs, time.Now()); err != nil {
				fail("SBOM: %v", err)
			} else if err := reporter.WriteFile(p, data); err != nil {
				fail("%v", err)
			} else {
				fmt.Fprintf(human, "SBOM (%d packages, CycloneDX) written to %s\n", len(pkgs), p)
			}
		}
	}
	if *badgePath != "" {
		if err := reporter.WriteFile(*badgePath, reporter.RenderBadge(rep)); err != nil {
			fail("%v", err)
		} else {
			fmt.Fprintf(human, "Badge written to %s\n", *badgePath)
		}
	}
	if *htmlPath != "" {
		if data, err := reporter.RenderHTML(rep, gate); err != nil {
			fail("render HTML report: %v", err)
		} else if err := reporter.WriteFile(*htmlPath, data); err != nil {
			fail("%v", err)
		} else {
			fmt.Fprintf(human, "HTML report written to %s\n", *htmlPath)
		}
	}
	written, err := reporter.ExportReports(rep, gate, formats, *outputFile, *outputDir, os.Stdout)
	if err != nil {
		fail("%v", err)
	}
	for _, dest := range written {
		if dest != "stdout" {
			fmt.Fprintf(human, "Report written to %s\n", dest)
		}
	}
	if summaryPath != "" {
		if err := reporter.AppendGitHubStepSummary(rep, gate, summaryPath); err != nil {
			fail("%v", err)
		}
	}

	switch {
	case exitCode != exitOK:
		return exitCode
	case rep.Interrupted:
		fmt.Fprintln(os.Stderr, "Scan interrupted: the results above are partial.")
		return exitInterrupted
	case !gate.Passed:
		return exitGateFailed
	default:
		return exitOK
	}
}

// offerBrowserInstall asks, in an interactive terminal, to download a browser
// when none is installed, so the browser checks don't end up "could not run".
func offerBrowserInstall(ctx context.Context, explicit string) {
	if _, err := browser.Find(explicit); !errors.Is(err, browser.ErrNotFound) {
		return
	}
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) || os.Getenv("CI") != "" {
		return
	}
	fmt.Print("No Chrome, Edge or Chromium found: the browser checks (mobile layout, contrast, WCAG audit,\n" +
		"Core Web Vitals, images & fonts, JavaScript errors) need one.\n" +
		"Download Chrome for Testing now (about 100 MB, once)? [Y/n] ")
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "", "y", "yes", "e", "evet":
		if _, err := browser.Install(ctx, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "Could not install the browser: %v\nThe scan continues without the browser checks.\n", err)
		}
	default:
		fmt.Println("Continuing without the browser checks (run `vulngo install-browser` later).")
	}
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func usageError(msg string) int {
	fmt.Fprintf(os.Stderr, "Error: %s\n", msg)
	return exitError
}

func printUsage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintf(w, `vulngo %s - launch preflight scanner: security, privacy, SEO, performance,
accessibility, content and email/domain checks with a readiness score (by Larch Studios)

Usage:
  vulngo                                   interactive mode
  vulngo <url> [flags]                     scan a URL
  vulngo -u <url> --fail-on high           CI gate: exit 1 on high/critical findings
  vulngo <url> --output-format sarif,json  write reports to ./%s
  vulngo diff staging.json prod.json       compare two JSON reports (staging vs production)
  vulngo repo ./my-app --fail-on high      scan the source code (secrets, dependencies, ...)
  vulngo repo https://github.com/o/r       download a repository and scan its code
  vulngo install-browser                   download a browser for the browser checks (if you have no Chrome/Edge)
  vulngo <url> --repo ./my-app             scan the site and its code in one report

Exit codes: 0 ok, 1 quality gate failed, 2 error, 130 interrupted.

Flags:
`, version.String(), reporter.DefaultOutputDir)
	if fs == nil {
		fmt.Fprintln(w, "  run 'vulngo -h' for the full list")
		return
	}
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(io.Discard)
}

func printChecks(w io.Writer) {
	for _, group := range []struct {
		title string
		list  []scanner.Check
	}{
		{"Site checks (vulngo <url>)", checks.Site()},
		{"Code checks (vulngo repo <dir>, or vulngo <url> --repo <dir>)", checks.Code()},
	} {
		fmt.Fprintf(w, "== %s ==\n\n", group.title)
		for _, c := range group.list {
			fmt.Fprintf(w, "%-14s %s  [%s]\n               %s\n", c.ID(), c.Name(), scanner.CategoryOf(c).Label(), c.Description())
			for _, r := range c.Rules() {
				fmt.Fprintf(w, "               - %-40s %-8s %s\n", r.ID, r.Severity, r.Title)
			}
			fmt.Fprintln(w)
		}
	}
}
