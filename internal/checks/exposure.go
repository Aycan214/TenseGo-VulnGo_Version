package checks

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleEnvFile = scanner.Rule{
		ID: "exposure.env-file", Title: "Environment file (.env) is publicly accessible", Severity: scanner.SeverityCritical,
		CWE: "CWE-538", OWASP: owaspA05,
		Description: ".env files usually contain database passwords, API keys and signing secrets. Anyone can download it.",
		Remediation: "Remove the file from the web root, block dotfiles at the web server (Nginx: `location ~ /\\. { deny all; }`), and rotate every secret it contained.",
	}
	ruleGitExposed = scanner.Rule{
		ID: "exposure.git", Title: "Git repository is publicly accessible", Severity: scanner.SeverityHigh,
		CWE: "CWE-527", OWASP: owaspA05,
		Description: "An exposed .git directory lets attackers download the full source code and its history, including secrets that were committed and later deleted.",
		Remediation: "Deploy build artifacts instead of a git checkout, or deny access to /.git at the web server. Rotate any secret ever committed to the repository.",
	}
	ruleCredentialsFile = scanner.Rule{
		ID: "exposure.credentials", Title: "Credentials file is publicly accessible", Severity: scanner.SeverityCritical,
		CWE: "CWE-538", OWASP: owaspA05,
		Description: "A file containing cloud keys, registry tokens, password hashes or private keys can be downloaded.",
		Remediation: "Remove the file from the web root immediately and rotate the exposed credentials.",
	}
	ruleDBDump = scanner.Rule{
		ID: "exposure.db-dump", Title: "Database dump is publicly accessible", Severity: scanner.SeverityCritical,
		CWE: "CWE-538", OWASP: owaspA05,
		Description: "A SQL dump exposes all stored data, often including user records and password hashes.",
		Remediation: "Delete the dump from the web root, keep backups in private storage, and assess whether a data breach notification is required.",
	}
	ruleBackupArchive = scanner.Rule{
		ID: "exposure.backup-archive", Title: "Backup archive is publicly accessible", Severity: scanner.SeverityHigh,
		CWE: "CWE-530", OWASP: owaspA05,
		Description: "Backup archives typically contain source code, configuration files and secrets.",
		Remediation: "Remove archives from the web root and store backups outside publicly served directories.",
	}
	ruleDebugEndpoint = scanner.Rule{
		ID: "exposure.debug-endpoint", Title: "Debug or admin endpoint is publicly accessible", Severity: scanner.SeverityMedium,
		CWE: "CWE-215", OWASP: owaspA05,
		Description: "Diagnostic endpoints reveal configuration, environment variables, memory contents or internal metrics.",
		Remediation: "Disable these endpoints in production or restrict them to an internal network / authenticated admins (Spring: `management.endpoints.web.exposure.include=health`; Go: don't register net/http/pprof on the public mux).",
	}
	ruleConfigFile = scanner.Rule{
		ID: "exposure.config-file", Title: "Configuration file is publicly accessible", Severity: scanner.SeverityMedium,
		CWE: "CWE-538", OWASP: owaspA05,
		Description: "Deployment configuration reveals internal hostnames, service layout and sometimes credentials.",
		Remediation: "Keep configuration files outside the web root and deny access to them at the web server.",
	}
	ruleDirListing = scanner.Rule{
		ID: "exposure.directory-listing", Title: "Directory listing is enabled", Severity: scanner.SeverityMedium,
		CWE: "CWE-548", OWASP: owaspA05,
		Description: "Directory indexes let anyone browse files that were never meant to be linked, such as uploads, backups and logs.",
		Remediation: "Disable auto-indexing. Nginx: `autoindex off;`  Apache: `Options -Indexes`.",
	}
	ruleAPIDocs = scanner.Rule{
		ID: "exposure.api-docs", Title: "API documentation is publicly accessible", Severity: scanner.SeverityInfo,
		CWE: "CWE-200", OWASP: owaspA05,
		Description: "The OpenAPI/Swagger description is public. That is fine for public APIs, but for internal APIs it maps every endpoint for an attacker.",
		Remediation: "If the API is not meant to be public, serve the docs only in non-production environments or behind authentication.",
	}
	ruleAdminPanel = scanner.Rule{
		ID: "exposure.admin-panel", Title: "Database or admin panel is reachable from the internet", Severity: scanner.SeverityHigh,
		CWE: "CWE-284", OWASP: owaspA01,
		Description: "A database administration tool or framework dashboard is publicly reachable. Bots constantly try passwords against these panels, and they have a long history of exploitable vulnerabilities.",
		Remediation: "Remove the tool from production, or restrict it to a VPN / IP allowlist and put it behind an extra authentication layer. Laravel: gate Telescope/Horizon in their service providers or disable them in production.",
	}
	ruleLogFile = scanner.Rule{
		ID: "exposure.log-file", Title: "Application log file is publicly accessible", Severity: scanner.SeverityHigh,
		CWE: "CWE-532", OWASP: owaspA05,
		Description: "Application logs contain stack traces, SQL queries, email addresses, tokens and sometimes passwords submitted in forms.",
		Remediation: "Store logs outside the web root and deny access to *.log at the web server. Laravel: never serve the project root, only /public. WordPress: set WP_DEBUG_LOG to a path outside wp-content or disable it.",
	}
	ruleWPUsers = scanner.Rule{
		ID: "exposure.wordpress-users", Title: "WordPress usernames can be listed", Severity: scanner.SeverityLow,
		CWE: "CWE-200", OWASP: owaspA01,
		Description: "The WordPress REST API lists the site's users with their login slugs. Attackers use them as the username half of password-guessing attacks.",
		Remediation: "Restrict the /wp-json/wp/v2/users endpoint to logged-in users (a security plugin or a `rest_endpoints` filter), and use display names that differ from login names.",
	}
	ruleFileIndex = scanner.Rule{
		ID: "exposure.file-index", Title: "File that reveals the site's internal files or packages", Severity: scanner.SeverityLow,
		CWE: "CWE-538", OWASP: owaspA05,
		Description: "A metadata file (macOS .DS_Store, Composer's installed.json) lists file names or exact package versions, which helps an attacker find hidden files or known-vulnerable dependencies.",
		Remediation: "Delete the file from the server, exclude it from deployments (.gitignore / deploy ignore list) and deny access to it at the web server. Laravel: serve only the /public directory.",
	}
)

var (
	envLinePattern = regexp.MustCompile(`(?m)^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=`)
	gitHeadPattern = regexp.MustCompile(`^ref: refs/`)
	sqlDumpPattern = regexp.MustCompile(`(?i)CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump`)
	privateKeyPEM  = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`)
	htpasswdLine   = regexp.MustCompile(`(?m)^[^:\s]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|\$[156]\$)`)
	dirListPattern = regexp.MustCompile(`(?i)<title>\s*(?:Index of /|Directory listing for /)`)
)

type exposureProbe struct {
	path    string
	rule    scanner.Rule
	maxBody int64
	// match returns evidence when the response really is the sensitive file.
	match    func(r *scanner.Response) (string, bool)
	severity *scanner.Severity // optional override
}

func notHTML(r *scanner.Response) bool { return !r.IsHTML() }

func envMatch(r *scanner.Response) (string, bool) {
	if !notHTML(r) {
		return "", false
	}
	matches := envLinePattern.FindAllStringSubmatch(string(r.Body), 8)
	if len(matches) < 2 {
		return "", false
	}
	names := make([]string, 0, len(matches))
	for _, m := range matches {
		names = append(names, m[1])
	}
	// Only variable names: the values are the secrets.
	return "variables: " + strings.Join(names, ", "), true
}

func containsMatch(substr string, requireNonHTML bool) func(r *scanner.Response) (string, bool) {
	return func(r *scanner.Response) (string, bool) {
		if requireNonHTML && r.IsHTML() {
			return "", false
		}
		if strings.Contains(string(r.Body), substr) {
			return fmt.Sprintf("response contains %q", substr), true
		}
		return "", false
	}
}

func regexMatch(re *regexp.Regexp, requireNonHTML bool, what string) func(r *scanner.Response) (string, bool) {
	return func(r *scanner.Response) (string, bool) {
		if requireNonHTML && r.IsHTML() {
			return "", false
		}
		if re.Match(r.Body) {
			return what, true
		}
		return "", false
	}
}

func magicMatch(magic []byte, what string) func(r *scanner.Response) (string, bool) {
	return func(r *scanner.Response) (string, bool) {
		if bytes.HasPrefix(r.Body, magic) {
			return what, true
		}
		return "", false
	}
}

func sev(s scanner.Severity) *scanner.Severity { return &s }

var ruleInternalStatus = scanner.Rule{
	ID: "exposure.internal-status", Title: "Status or metrics endpoint reveals internals", Severity: scanner.SeverityLow, CWE: "CWE-200", OWASP: owaspA05,
	Description: "A public health, status or metrics endpoint returns internal details: database and cache status, versions, hostnames, memory, the process command line or Prometheus metrics. It tells attackers what you run and when it struggles; metrics often include business numbers too.",
	Remediation: "Keep the public health check to a bare {\"status\":\"ok\"}; serve detailed health, /metrics and /debug/vars only on an internal port or behind authentication.",
}

// internalStatusKeys are details a public health check shouldn't show.
var internalStatusKeys = regexp.MustCompile(`(?i)"(database|db|redis|postgres\w*|mysql|mongo\w*|elasticsearch|rabbitmq|kafka|diskSpace|disk|heap\w*|memory|mem\w*|hostname|host|uptime|commit|git|build\w*|version|dependencies|components|checks|env|environment)"\s*:`)

func healthDetails(r *scanner.Response) (string, bool) {
	if r.IsHTML() {
		return "", false
	}
	keys := map[string]bool{}
	for _, m := range internalStatusKeys.FindAllStringSubmatch(string(r.Body), 30) {
		keys[strings.ToLower(m[1])] = true
	}
	if len(keys) < 2 {
		return "", false // {"status":"ok"} and similar are fine
	}
	var list []string
	for k := range keys {
		list = append(list, k)
	}
	slices.Sort(list)
	return "reveals " + joinLimited(list, 6), true
}

var exposureProbes = []exposureProbe{
	{path: "/health", rule: ruleInternalStatus, match: healthDetails},
	{path: "/healthz", rule: ruleInternalStatus, match: healthDetails},
	{path: "/api/health", rule: ruleInternalStatus, match: healthDetails},
	{path: "/status", rule: ruleInternalStatus, match: healthDetails},
	{path: "/actuator/health", rule: ruleInternalStatus, match: healthDetails},
	{path: "/metrics", rule: ruleInternalStatus, match: containsMatch("# TYPE ", true), severity: sev(scanner.SeverityMedium)},
	{path: "/debug/vars", rule: ruleInternalStatus, match: containsMatch(`"memstats"`, true), severity: sev(scanner.SeverityMedium)},
	{path: "/.env", rule: ruleEnvFile, match: envMatch},
	{path: "/.env.local", rule: ruleEnvFile, match: envMatch},
	{path: "/.env.production", rule: ruleEnvFile, match: envMatch},
	{path: "/.env.backup", rule: ruleEnvFile, match: envMatch},
	{path: "/.env.bak", rule: ruleEnvFile, match: envMatch},
	{path: "/.git/HEAD", rule: ruleGitExposed, match: regexMatch(gitHeadPattern, true, "/.git/HEAD contains a git ref")},
	{path: "/.git/config", rule: ruleGitExposed, match: containsMatch("[core]", true)},
	{path: "/.aws/credentials", rule: ruleCredentialsFile, match: containsMatch("aws_access_key_id", true)},
	{path: "/.npmrc", rule: ruleCredentialsFile, match: containsMatch("_authToken", true)},
	{path: "/.docker/config.json", rule: ruleCredentialsFile, match: containsMatch(`"auths"`, true)},
	{path: "/.htpasswd", rule: ruleCredentialsFile, match: regexMatch(htpasswdLine, true, "file contains password hashes")},
	{path: "/id_rsa", rule: ruleCredentialsFile, match: regexMatch(privateKeyPEM, true, "file contains a private key")},
	{path: "/backup.sql", rule: ruleDBDump, match: regexMatch(sqlDumpPattern, true, "file contains SQL statements")},
	{path: "/dump.sql", rule: ruleDBDump, match: regexMatch(sqlDumpPattern, true, "file contains SQL statements")},
	{path: "/database.sql", rule: ruleDBDump, match: regexMatch(sqlDumpPattern, true, "file contains SQL statements")},
	{path: "/db.sql", rule: ruleDBDump, match: regexMatch(sqlDumpPattern, true, "file contains SQL statements")},
	{path: "/backup.zip", rule: ruleBackupArchive, maxBody: 1 << 10, match: magicMatch([]byte("PK\x03\x04"), "ZIP archive")},
	{path: "/site.zip", rule: ruleBackupArchive, maxBody: 1 << 10, match: magicMatch([]byte("PK\x03\x04"), "ZIP archive")},
	{path: "/www.zip", rule: ruleBackupArchive, maxBody: 1 << 10, match: magicMatch([]byte("PK\x03\x04"), "ZIP archive")},
	{path: "/backup.tar.gz", rule: ruleBackupArchive, maxBody: 1 << 10, match: magicMatch([]byte{0x1f, 0x8b}, "gzip archive")},
	{path: "/debug/pprof/", rule: ruleDebugEndpoint, match: containsMatch("Types of profiles available", false)},
	{path: "/actuator/env", rule: ruleDebugEndpoint, match: containsMatch(`"propertySources"`, true), severity: sev(scanner.SeverityHigh)},
	{path: "/actuator/heapdump", rule: ruleDebugEndpoint, maxBody: 1 << 10, match: magicMatch([]byte("JAVA PROFILE"), "Java heap dump"), severity: sev(scanner.SeverityHigh)},
	{path: "/server-status", rule: ruleDebugEndpoint, match: containsMatch("Apache Server Status", false)},
	{path: "/phpinfo.php", rule: ruleDebugEndpoint, match: containsMatch("phpinfo()", false)},
	{path: "/info.php", rule: ruleDebugEndpoint, match: containsMatch("phpinfo()", false)},
	{path: "/elmah.axd", rule: ruleDebugEndpoint, match: containsMatch("Error Log for", false), severity: sev(scanner.SeverityHigh)},
	{path: "/docker-compose.yml", rule: ruleConfigFile, match: regexMatch(regexp.MustCompile(`(?m)^services:`), true, "Docker Compose file")},
	{path: "/web.config", rule: ruleConfigFile, match: containsMatch("<configuration", true)},
	{path: "/uploads/", rule: ruleDirListing, match: regexMatch(dirListPattern, false, "directory index page")},
	{path: "/backup/", rule: ruleDirListing, match: regexMatch(dirListPattern, false, "directory index page")},
	{path: "/files/", rule: ruleDirListing, match: regexMatch(dirListPattern, false, "directory index page")},
	{path: "/openapi.json", rule: ruleAPIDocs, match: containsMatch(`"openapi"`, true)},
	{path: "/swagger.json", rule: ruleAPIDocs, match: containsMatch(`"swagger"`, true)},
	{path: "/v3/api-docs", rule: ruleAPIDocs, match: containsMatch(`"openapi"`, true)},

	// Database admin tools.
	{path: "/phpmyadmin/", rule: ruleAdminPanel, match: regexMatch(regexp.MustCompile(`(?i)<title>[^<]*phpMyAdmin`), false, "phpMyAdmin login page")},
	{path: "/pma/", rule: ruleAdminPanel, match: regexMatch(regexp.MustCompile(`(?i)<title>[^<]*phpMyAdmin`), false, "phpMyAdmin login page")},
	{path: "/adminer.php", rule: ruleAdminPanel, match: regexMatch(regexp.MustCompile(`(?i)<title>[^<]*Adminer`), false, "Adminer database login page")},

	// Laravel.
	{path: "/storage/logs/laravel.log", rule: ruleLogFile, match: regexMatch(laravelLogLine, true, "Laravel log entries")},
	{path: "/telescope", rule: ruleDebugEndpoint, match: containsMatch("/vendor/telescope/", false), severity: sev(scanner.SeverityHigh)},
	{path: "/horizon", rule: ruleAdminPanel, match: containsMatch("/vendor/horizon/", false), severity: sev(scanner.SeverityMedium)},
	{path: "/_ignition/health-check", rule: ruleDebugEndpoint, match: containsMatch(`"can_execute_commands":true`, true), severity: sev(scanner.SeverityHigh)},
	{path: "/vendor/composer/installed.json", rule: ruleFileIndex, match: containsMatch(`"packages"`, true)},

	// WordPress.
	{path: "/wp-config.php.bak", rule: ruleCredentialsFile, match: containsMatch("DB_PASSWORD", true)},
	{path: "/wp-config.php~", rule: ruleCredentialsFile, match: containsMatch("DB_PASSWORD", true)},
	{path: "/wp-config.php.save", rule: ruleCredentialsFile, match: containsMatch("DB_PASSWORD", true)},
	{path: "/wp-config.php.old", rule: ruleCredentialsFile, match: containsMatch("DB_PASSWORD", true)},
	{path: "/wp-config.bak", rule: ruleCredentialsFile, match: containsMatch("DB_PASSWORD", true)},
	{path: "/wp-content/debug.log", rule: ruleLogFile, match: regexMatch(wpDebugLogLine, true, "PHP log entries")},
	{path: "/wp-json/wp/v2/users", rule: ruleWPUsers, match: wpUsersMatch},

	// Misc.
	{path: "/.DS_Store", rule: ruleFileIndex, maxBody: 1 << 10, match: magicMatch([]byte("\x00\x00\x00\x01Bud1"), "macOS .DS_Store file (lists directory contents)")},
	{path: "/server-info", rule: ruleDebugEndpoint, match: containsMatch("Apache Server Information", false)},
}

var (
	laravelLogLine = regexp.MustCompile(`\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\] \w+\.(?:ERROR|WARNING|INFO|DEBUG|CRITICAL|NOTICE)`)
	wpDebugLogLine = regexp.MustCompile(`\[\d{2}-\w{3}-\d{4} \d{2}:\d{2}:\d{2} [A-Z]+\] PHP `)
	wpUserSlug     = regexp.MustCompile(`"slug"\s*:\s*"`)
)

// wpUsersMatch reports how many users are listed, without repeating the names.
func wpUsersMatch(r *scanner.Response) (string, bool) {
	if r.IsHTML() || !bytes.HasPrefix(bytes.TrimSpace(r.Body), []byte("[")) {
		return "", false
	}
	n := len(wpUserSlug.FindAllIndex(r.Body, -1))
	if n == 0 {
		return "", false
	}
	return fmt.Sprintf("the REST API lists %d user account(s) with their login slugs", n), true
}

type exposureCheck struct{}

// Exposure probes well-known paths for files that should never be public.
func Exposure() scanner.Check { return exposureCheck{} }

func (exposureCheck) ID() string   { return "exposure" }
func (exposureCheck) Name() string { return "Exposed files & endpoints" }
func (exposureCheck) Description() string {
	return ".env, .git, credentials, database dumps, backups, logs, debug endpoints, admin panels, Laravel/WordPress leftovers, directory listing"
}
func (exposureCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleEnvFile, ruleGitExposed, ruleCredentialsFile, ruleDBDump, ruleBackupArchive, ruleDebugEndpoint,
		ruleConfigFile, ruleDirListing, ruleAPIDocs, ruleAdminPanel, ruleLogFile, ruleWPUsers, ruleFileIndex, ruleInternalStatus}
}

func (exposureCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	notFound, err := t.NotFound(ctx)
	if err != nil {
		return nil, fmt.Errorf("baseline 404 request failed: %w", err)
	}

	var (
		mu       sync.Mutex
		findings []scanner.Finding
		errCount int
		lastErr  error
		wg       sync.WaitGroup
	)

	// The main page itself may be a directory index.
	if main, err := t.Main(ctx); err == nil && dirListPattern.Match(main.Body) {
		findings = append(findings, scanner.NewFinding(ruleDirListing, main.URL, "directory index page", ""))
	}

	for _, p := range exposureProbes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			maxBody := p.maxBody
			if maxBody == 0 {
				maxBody = 64 << 10
			}
			resp, err := t.Do(ctx, scanner.Request{URL: p.path, NoRedirect: true, MaxBody: maxBody})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errCount++
				lastErr = err
				return
			}
			if resp.StatusCode != 200 || isSoft404(resp, notFound) {
				return
			}
			evidence, ok := p.match(resp)
			if !ok {
				return
			}
			f := scanner.NewFinding(p.rule, resp.URL, evidence, "")
			if p.severity != nil {
				f.Severity = *p.severity
			}
			findings = append(findings, f)
		}()
	}
	wg.Wait()

	if ctx.Err() != nil {
		return findings, ctx.Err()
	}
	// A few failed probes (resets, timeouts) are tolerable; most failing means
	// the results cannot be trusted.
	if errCount > len(exposureProbes)/2 {
		return findings, fmt.Errorf("%d of %d probes failed, last error: %w", errCount, len(exposureProbes), lastErr)
	}
	slices.SortFunc(findings, func(a, b scanner.Finding) int { return strings.Compare(a.URL, b.URL) })
	return findings, nil
}

// isSoft404 recognises catch-all pages that answer 200 with the same content
// for any path (typical for single-page apps).
func isSoft404(resp, notFound *scanner.Response) bool {
	if notFound == nil || notFound.StatusCode != 200 {
		return false
	}
	return bytes.Equal(resp.Body, notFound.Body)
}
