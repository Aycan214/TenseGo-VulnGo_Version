# Changelog

All notable changes to vulngo are listed here. Versions follow
[Semantic Versioning](https://semver.org/); until 1.0, minor versions may
change flags or report fields.

## [v0.1.0] — first public release

One command checks a site **and its source code** before launch and gives a
Launch Readiness Score (0–100) with a fix for every finding.

### Site scan
- **Security**: TLS and certificate chain, security headers and HSTS
  preload, cookies, CORS, exposed `.env` / `.git` / backups / logs / admin
  panels, secrets and source maps in frontend JavaScript, vulnerable
  JavaScript libraries (OSV), subdomain takeovers, storage buckets, debug
  and metrics endpoints, weak cipher suites.
- **Real browser** (Chrome, Edge, Chromium or Brave, or `vulngo
  install-browser`): Core Web Vitals on phone and desktop, contrast, axe-core
  WCAG audit, keyboard access, mobile layout, JavaScript errors, unused code,
  third-party CPU cost, tokens in localStorage, screenshots.
- **Privacy & legal**: trackers without consent, Reject button test
  (`--consent-test`), KVKK / GDPR notices, Turkish e-commerce duties,
  Impressum, cookie policy against real cookies.
- **SEO, content & launch**: noindex leftovers, canonicals, sitemaps,
  structured data, broken links, test content, payments still in test mode,
  development builds, forms without spam protection, site migration
  (`--old-urls`), staging vs production (`vulngo diff`), launch-day checklist.
- **Email & domain**: SPF, DMARC, DKIM, MTA-STS, CAA, DNSSEC, expiry.

### Repo mode (`vulngo repo <folder or GitHub link>`)
- Secrets in the code and the git history, vulnerable and malicious
  dependencies (OSV), licenses, CycloneDX SBOM (`--sbom`).
- Injection (SQL, command, path traversal, SSRF, open redirect, eval,
  deserialization) and XSS with light flow analysis inside functions.
- Password storage, logging, personal and card data, uploads, error
  handling, route protection, sessions, configuration.
- Firebase / Supabase rules, Docker, GitHub Actions, Kubernetes, Terraform.
- Pull request mode (`--diff-base`), SARIF import from CodeQL / Semgrep.

### Reports and CI
- Terminal, interactive TUI, HTML, JSON, SARIF (with code line annotations),
  Markdown, JUnit, readiness badge; quality gate (`--fail-on`), baselines,
  `.vulngo.yml` with accepted findings, GitHub step summary.

[v0.1.0]: https://github.com/Aycan214/TenseGo-VulnGo_Version/releases/tag/v0.1.0
