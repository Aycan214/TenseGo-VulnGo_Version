# ⬡ vulngo

**Launch Preflight for Your Site and Its Code** — *by Larch Studios*

[![Version](https://img.shields.io/badge/version-v0.1.0-DE8B4B?style=flat-square)](https://github.com/Aycan214/TenseGo-VulnGo_Version/releases)
[![Go](https://img.shields.io/badge/go-1.26+-6B8E7A?style=flat-square)](https://go.dev/)
[![CI](https://github.com/Aycan214/TenseGo-VulnGo_Version/actions/workflows/ci.yml/badge.svg)](https://github.com/Aycan214/TenseGo-VulnGo_Version/actions/workflows/ci.yml)
[![Checks](https://img.shields.io/badge/checks-50-6B8E7A?style=flat-square)](#what-it-checks)
[![License: MIT](https://img.shields.io/badge/license-MIT-ECEAE6?style=flat-square)](./LICENSE)

**vulngo** is a fast, single-binary launch preflight scanner written in Go.
Point it at a staging or production URL, at your source code (a folder or a
GitHub link), or both: it checks security, privacy and KVKK/GDPR, SEO,
accessibility, performance, email/domain and the code itself, then gives a
**Launch Readiness Score (0–100)** with a clear verdict (`READY`,
`NEEDS WORK` or `NOT READY`) and a fix for every finding.

<p align="center">
  <img src="./docs/assets/demo.gif" alt="vulngo scanning a site and its code" width="880" />
</p>

**[Quick start](#quick-start-60-seconds)** ·
**[Your first scan](#your-first-scan)** ·
**[What it checks](#what-it-checks)** ·
**[Repo mode](#repo-mode-scan-the-source-code)** ·
**[CI usage](#ci-usage)** ·
**[Changelog](./CHANGELOG.md)**

---

## What's in `v0.1.0` — First Public Release

- **Site and code in one report:** `vulngo https://staging.example.com --repo ./my-app` scans the live site and its source together, with one Launch Readiness Score and cross-checks between them.
- **A real browser, automatically:** Core Web Vitals on phone and desktop, contrast, the axe-core WCAG audit, keyboard access, JavaScript errors, mobile layout and screenshots, using Chrome, Edge or Brave, or `vulngo install-browser`.
- **Repo mode from a folder or a GitHub link:** keys in the code and the git history, vulnerable and malicious dependencies (OSV), SQL/command injection, XSS, SSRF and more with flow analysis, Firebase/Supabase rules, Docker, GitHub Actions, Kubernetes and Terraform.
- **Launch-day failures:** payments still in test mode, development builds, forms without spam protection, incomplete certificate chains, the staging `noindex`, old URLs without redirects.
- **Privacy and law:** consent and the Reject button, KVKK/GDPR notices, Turkish e-commerce duties, Impressum.
- **CI-ready:** SARIF with line annotations, JUnit, Markdown, quality gate, baselines, pull request mode (`--diff-base`), SBOM (`--sbom`).

---

## Core Capabilities

- **Security**: exposed `.env` / `.git` / logs / database admin panels, secrets in
  frontend JavaScript (Supabase service keys, database URLs, payment and AI
  keys), subdomain takeovers and public staging sites, outdated or compromised
  JS libraries, outdated WordPress core and plugins, publicly listable storage
  buckets, passwords and tokens in URLs, GraphQL introspection, missing
  security headers, leaky cookies, permissive CORS, debug pages, weak TLS.
- **API & error handling**: the API endpoints your pages call, endpoints that
  crash (500, stack traces) on a harmless wrong value, HTML error pages from
  JSON APIs, the web server's default 404 page, missing error monitoring.
- **Privacy, consent & legal (GDPR / KVKK / e-commerce)**: analytics and ad
  trackers running without a cookie banner, banners without a Reject button
  (and, with `--consent-test`, tracking that continues after Reject), tracking
  cookies set before consent, privacy notices missing what KVKK article 10 /
  GDPR article 13 require, "I have read the notice and agree" checkboxes
  (KVKK principle decision 2026/347), forms without a notice, cookie policies
  that don't name the cookies, Turkish shop duties (MERSİS, KEP, chamber,
  distance sales, returns), newsletter consent (İYS), transfers abroad,
  missing Impressum, login forms over plain HTTP, Google Fonts.
- **SEO & sharing**: the staging `noindex` or `Disallow: /` that was never removed,
  a canonical URL pointing at staging, duplicate titles across pages, missing
  title / description / h1 / mobile viewport / language, sitemap entries that
  404, orphan pages, canonical tags pointing at 404s, internal links through
  redirects, duplicate URL variants, robots.txt blocking CSS/JS, structured data
  (JSON-LD) errors, hreflang mistakes, broken link-preview images, missing
  Search Console verification and analytics.
- **Site migration & launch day**: give vulngo the old site's URLs and it
  reports the ones that now fail, redirect temporarily (302), go through
  redirect chains or all land on the home page; a DNS TTL too long for the
  server switch; `vulngo diff` shows what differs between staging and
  production; and every report ends with a launch-day checklist adapted to
  the findings.
- **Accessibility (WCAG 2.2)**: images without alt text, unlabelled form fields,
  icon-only buttons and links, disabled pinch-to-zoom, untitled iframes, and
  text contrast measured in a real browser, and axe-core's automated WCAG 2.2
  audit (ARIA, landmarks, headings, lists, tables, forms) on every page.
- **Performance**: Core Web Vitals (LCP, CLS, Total Blocking Time) measured in
  a real browser on phone and desktop, oversized images, JPEG/PNG instead of
  WebP/AVIF, missing lazy loading, unused JavaScript and CSS, invisible text
  while fonts load,
  third-party download inventory, compression, HTTP/2, slow responses,
  redirect chains, caching headers, heavy JavaScript.
- **Mobile & visual**: pages wider than a phone screen, tap targets under
  24 px, text under 12 px, popups covering the screen, and screenshots of the
  start page on phone and desktop in the HTML report.
- **Content & links**: broken links (internal and to other sites) and assets
  on every crawled page, JavaScript errors and failing API calls, mixed
  content, `localhost` or staging API URLs baked into the production build,
  starter template titles ("Create Next App", "Vite + React"), test data and
  lorem ipsum, outdated copyright years, missing contact details.
- **Email & domain**: SPF and DMARC (spoofing / spam folder), MX, and domain
  registration expiry.
- **Code & dependencies (repo mode)**: keys left in the code or the git
  history, committed `.env` files, dependencies with known CVEs (OSV) and
  restrictive licenses, passwords hashed with MD5/SHA or stored in plain text,
  SQL built from strings, admin routes without authentication, login without
  rate limiting, JWTs without expiry, debug mode in production settings, card
  numbers / CVV / TCKN stored unencrypted, uploads without limits, Docker
  images running as root and databases published to the internet.

It is built for developers and site owners, not pentesters: one binary, safe by
default, and CI-ready with SARIF output, a quality gate and baselines.

> vulngo only sends ordinary `GET` requests to your site (plus one `TRACE`).
> Among them: for the API endpoints it finds, the same `GET` with a harmless
> wrong value (a word where an ID belongs) and one made-up route per API
> prefix, to see how errors are handled (endpoints whose names suggest a
> change, such as delete, cancel, send or checkout, are never requested), and
> one read-only GraphQL introspection query. Outside your site it sends one
> `GET` to the home page of subdomains worth a look (staging-like names,
> records pointing at cloud services), one `GET` to each of up to 40 links
> your pages make to other sites (and your og:image or manifest if hosted
> elsewhere) to see whether they still work, one listing request to storage
> buckets your pages load files from, and, for WordPress sites, version
> lookups at api.wordpress.org (plugin names only). For the domain it uses public DNS, one
> RDAP query (rdap.org), DNS-over-HTTPS (cloudflare-dns.com) for CAA/DNSSEC,
> and the public certificate logs (Cert Spotter, crt.sh). In browser mode, a
> headless browser opens the crawled pages like a visitor would (your
> scripts and third-party tags run). It never submits forms or clicks (except
> the cookie banner's Reject button when you pass `--consent-test`); the
> keyboard check only presses Tab to move focus,
> brute-forces or sends attack payloads, and your `-H` headers are never sent
> anywhere but your site. Skip the third-party lookups with
> `--skip domain,subdomains` and the browser with `--browser off`. In repo
> mode vulngo only reads files and runs read-only git commands (nothing in the
> repository is built or executed); package names and versions, never code,
> are sent to OSV and deps.dev unless you pass `--offline` (site scans send
> the versions of popular JavaScript libraries the pages load). **Only scan
> systems you own or are authorized to test.**

Part of the Larch Studios preflight toolkit, alongside tensgo for load testing.

---

## Quick Start (60 Seconds)

### Download a pre-built binary

No Go toolchain required: download the archive for **Windows**, **macOS** or
**Linux** (amd64 and arm64) from [GitHub Releases](https://github.com/Aycan214/TenseGo-VulnGo_Version/releases),
unzip it and run `vulngo` (`vulngo.exe` on Windows). Check the download
against `checksums.txt` on the same page.

```powershell
.\vulngo.exe --version          # Windows
```

```bash
./vulngo --version               # macOS / Linux
```

To run `vulngo` from any folder, put it on your `PATH`: on macOS and Linux
`sudo mv vulngo /usr/local/bin/`; on Windows copy `vulngo.exe` to a folder such
as `C:\Users\<you>\bin` and add that folder to the user `Path` (Settings →
System → About → Advanced system settings → Environment Variables).

### Or build from source

With [Go 1.26 or newer](https://go.dev/dl/):

```bash
git clone https://github.com/Aycan214/TenseGo-VulnGo_Version.git
cd TenseGo-VulnGo_Version
go build -o vulngo .            # Windows: go build -o vulngo.exe .  (or .\build.ps1 v0.1.0)
```

Without git, use **Code → Download ZIP** on the [repository page](https://github.com/Aycan214/TenseGo-VulnGo_Version).
To update a source build later: `git pull`, then build again.

### A browser for the browser checks (usually already there)

The browser checks (Core Web Vitals, contrast, WCAG audit, keyboard access,
mobile layout, JavaScript errors, images and fonts) open your pages in a real
browser. vulngo finds Chrome, Edge, Chromium or Brave by itself. If the
machine has none (common on servers), run once:

```bash
vulngo install-browser
```

It downloads Google's official Chrome for Testing (headless shell, about
100 MB) into vulngo's own cache folder. In an interactive terminal vulngo
offers this by itself when it finds no browser.

### git, for repo mode (optional)

Repo mode searches the git history for leaked keys and downloads GitHub links,
which needs [git](https://git-scm.com/downloads). Without git, every other code
check still runs on a local folder.

## Your first scan

```bash
vulngo                                              # interactive: asks for a URL and/or the code
vulngo https://staging.example.com                  # scan a site
vulngo https://staging.example.com --html report.html   # plus a report to open in the browser or share
vulngo repo ./my-app                                # scan the source code in a folder
vulngo repo https://github.com/acme/shop            # ... or straight from GitHub, GitLab or Bitbucket
vulngo https://staging.example.com --repo ./my-app  # site and code in one report
vulngo diff staging.json production.json            # what differs between two environments
```

Try it on the intentionally vulnerable demos that come with the repository:

```bash
go run ./examples/vulnerable-app                     # a demo site on 127.0.0.1:8088 (leave it running)
vulngo http://127.0.0.1:8088                         # in a second terminal

go run ./examples/vulnerable-repo -out ./demo-repo   # writes an insecure demo project
vulngo repo ./demo-repo
```

### Reading the result

- **Launch readiness** is the overall score with a verdict, then one score per
  category (Security, Code & dependencies, Privacy, SEO, ...).
- **Findings** are sorted from critical to info. Each shows where it is (a URL,
  or `file:line` for code), the evidence, why it matters and how to fix it.
  Secret values are always masked.
- **Checks** lists every check: `✓` ran; `✓ (not applicable)` ran and found
  nothing to check on this target (WordPress checks on a site that isn't
  WordPress); `– (could not run)` needs something this machine lacks, with the
  reason and the exact fix printed right below (for example `vulngo
  install-browser`); `✗` failed.
- **Exit codes**: 0 ok, 1 the `--fail-on` gate failed, 2 error, 130
  interrupted.

## What it checks

| Check | Category | What it finds |
| --- | --- | --- |
| `tls` | Security | Plain HTTP, missing HTTP→HTTPS redirect, untrusted / expired / expiring certificates, TLS 1.0/1.1 still accepted, an incomplete certificate chain (the intermediate certificate is missing: browsers repair it, apps, API clients and payment webhooks fail), weak cipher suites (3DES, RSA key exchange without forward secrecy) |
| `headers` | Security | Missing or weak HSTS, missing CSP or CSP with `unsafe-inline`/`unsafe-eval`/wildcards, clickjacking, missing `nosniff`, missing Referrer-Policy. HSTS, CSP and frame protection are rated by what is at stake (see below), missing Permissions-Policy and Cross-Origin-Opener-Policy (info), HSTS preload eligibility |
| `cookies` | Security | Session cookies without `Secure`, `HttpOnly` or `SameSite`; in browser mode, session or token cookies that scripts can read, login or API tokens kept in localStorage / sessionStorage (browser mode) |
| `cors` | Security | Origin reflection, `null` origin and suffix-match bypasses, especially with credentials |
| `disclosure` | Security | Version numbers in `Server` / `X-Powered-By`, stack traces, framework debug pages and toolbars (Django, Werkzeug, Rails, Laravel Ignition/Debugbar, Symfony), SQL errors, missing or expired `security.txt` |
| `exposure` | Security | `.env`, `.git`, cloud/npm/docker credentials, SSH keys, SQL dumps, backup archives, log files, pprof / actuator / phpinfo, phpMyAdmin / Adminer, Laravel Telescope / Horizon / Ignition / `laravel.log`, WordPress `wp-config` backups / `debug.log` / user listing, `.DS_Store`, config files, directory listings, API docs, health, status, /metrics and /debug/vars endpoints that reveal internals |
| `frontend` | Security | Secret keys in the HTML and same-site JavaScript of every crawled page: Supabase `service_role` and secret keys, database URLs with passwords, Stripe, AWS, GitHub, GitLab, npm, Shopify, DigitalOcean, PayPal/Braintree, Square, Slack/Discord webhooks, SendGrid, Mailgun, Mailchimp, Telegram bots, OpenAI, Anthropic, Groq, xAI, Hugging Face, Replicate, private keys; downloadable source maps. Public keys (Supabase anon, Stripe `pk_`) are not reported |
| `subdomains` | Security | Subdomains from certificate transparency logs and DNS: takeovers (a CNAME to a deleted GitHub Pages site, S3 bucket, Azure or Heroku app…), dangling CNAMEs, staging/dev sites open to the public, an inventory of what is visible |
| `methods` | Security | `TRACE` enabled |
| `leaks` | Security | Password forms sent with GET (or no method), tokens / API keys / session IDs in URLs (masked; analytics IDs ignored), logged-in pages without `Cache-Control: private` (authenticated scans), publicly listable S3 / Google Cloud Storage / Azure Blob / DigitalOcean Spaces buckets the pages load from, GraphQL introspection |
| `wordpress` | Security | WordPress sites only: core and plugin versions compared with wordpress.org, XML-RPC enabled, version shown in the generator tag, feed or readme.html, plugin and theme inventory |
| `libraries` | Security | jQuery, jQuery UI, Bootstrap, AngularJS, Lodash and Moment.js versions with known CVEs or past end of life (from CDN URLs and file banners), scripts from compromised CDNs (polyfill.io and its sister domains), fixed-version CDN files without Subresource Integrity; versions read from CDN URLs and bundle banners are checked against every OSV npm advisory (falls back to the curated table with --offline) |
| `privacy` | Privacy & consent | Trackers (Google Analytics / Ads / Tag Manager, Meta Pixel, Hotjar, Clarity, Yandex Metrica, TikTok, LinkedIn, X, Criteo, Segment, Mixpanel) without a consent platform or Google Consent Mode, tracker inventory (in browser mode: from the requests the page really makes), tracking cookies set before consent (by the server, and in browser mode by scripts), no privacy / cookie / KVKK link, personal-data forms over HTTP, Google Fonts, cookie banners without a Reject button, and with `--consent-test` (browser mode) trackers or tracking cookies that still appear after clicking Reject |
| `legal` | Privacy & consent | Privacy notice contents (KVKK art. 10 / GDPR art. 13), notice tied to a consent checkbox (KVKK 2026/347), personal-data forms without a notice, cookie policy vs the cookies actually set, terms of use, Turkish shops: seller details under "İletişim" (e-commerce regulation 29.12.2022 art. 5: trade name, MERSİS, address, KEP, e-mail, phone, chamber), distance sales / pre-contract information / returns links, newsletter consent (İYS), services abroad (KVKK art. 9), Impressum for German and Austrian sites (§ 5 DDG), EU accessibility statement for shops, server country (RDAP). Hints for a launch review, not legal advice |
| `migration` | SEO & sharing | Runs with `--old-urls` (or `--resolve`): old URLs that now return an error (high when 10 % or more), temporary 302/307 redirects, redirect chains, old URLs all redirected to the home page (soft 404), and before a server switch a DNS TTL over one hour |
| `seo` | SEO & sharing | Leftover `noindex` (meta or `X-Robots-Tag`), `robots.txt` blocking everything, canonical URLs pointing to another host (staging canonicals are high), missing or duplicate titles and descriptions, missing h1 / viewport / `lang`, sitemap entries that fail, Open Graph previews, favicon, soft 404s, www and non-www both serving the site, content that only appears after JavaScript (invisible to AI crawlers and link previews) |
| `indexing` | SEO & sharing | Canonical tags pointing at 404s or redirects, sitemap pages no page links to (only after a complete crawl), robots.txt rules that block CSS/JS for Googlebot, internal links through redirects, the same page answering at several URLs (trailing slash, letter case, `/index.html`), unreadable URLs, pages under 150 words, missing Search Console verification, no analytics, no `llms.txt` (informational) |
| `markup` | SEO & sharing | JSON-LD that does not parse or lacks properties Google requires (Product, Offer, Article, BreadcrumbList, FAQPage, Event, LocalBusiness…), shop pages without Product data, invalid or non-reciprocal hreflang, multilingual sites without hreflang, several h1, titles over 60 / descriptions outside 50–160 characters, missing `twitter:card`, broken / relative / too small `og:image`, missing apple-touch-icon, manifest or theme-color, broken or default web app manifest |
| `performance` | Performance | No gzip/brotli, no HTTP/2, slow time to first byte, redirect chains, static files without caching headers, heavy HTML/JavaScript, render-blocking scripts in `<head>`, images over 500 KB, images without width/height (layout shift), a development build or dev server in production (React/Vue/Angular development mode, Vite or webpack hot reload, next dev), no CDN or WAF, no HTTP/3, no IPv6 (informational) |
| `accessibility` | Accessibility | Images without alt text, form fields without a label, buttons and links without an accessible name, `user-scalable=no` / `maximum-scale` below 2, iframes without a title, `tabindex` above 0 |
| `quality` | Content & links | Broken links (with the page that links to them) and assets, mixed content on HTTPS pages, `localhost` / staging URLs in production code, lorem ipsum |
| `content` | Content & links | Starter template titles, descriptions and icons ("Create Next App", "Vite + React", "Just another WordPress site", "Welcome to nginx!"), test or dummy content ("test product", "deneme ürünü", "TODO:"), outdated copyright year, no email / phone / contact page (medium for shops), broken links to other sites (checked without your headers; bot-blocking answers count as unknown), payments still in test mode (Stripe test keys, iyzico/PayPal/Square/Paddle sandboxes), public contact, sign-up and newsletter forms without CAPTCHA or honeypot |
| `endpoints` | Content & links | API endpoints found in the pages' requests, JavaScript bundles, forms and public OpenAPI docs; 500s (with leaked stack traces as high) on harmless malformed input, JSON APIs answering errors with HTML, made-up API routes answering 200, forms posting to missing script files, the web server's default 404 page, no front-end error monitoring, Netlify Forms markup on a site Netlify doesn't serve |
| `vitals` | Performance | Browser mode: LCP, CLS, Total Blocking Time and transfer size of the start page and two more page templates on an emulated mid-range phone (4x slower CPU, slow 4G), and of the start page on desktop (10 Mbps), third-party scripts that keep the main thread busy during load (CPU profile on the throttled phone) |
| `contrast` | Accessibility | Browser mode: text below WCAG AA contrast (4.5:1, 3:1 for large text), from the computed colours of the rendered pages |
| `wcag` | Accessibility | Browser mode: axe-core's automated WCAG 2.2 A/AA and best-practice rules on every rendered page, one finding per failing rule with the WCAG criterion, example elements and a fix guide (rules vulngo already checks itself, such as contrast and alt text, are not repeated) |
| `keyboard` | Accessibility | Presses Tab through the start page and one more page in the browser: links, buttons and fields with no visible focus indicator (WCAG 2.4.7), focus that gets stuck (keyboard trap, 2.1.2), long navigation without a skip link (2.4.1) |
| `runtime` | Content & links | Browser mode: uncaught JavaScript errors, console errors, and API calls, scripts or fonts that fail while the pages run |
| `mobile` | Mobile & visual | Browser mode: pages wider than the phone screen (with the element that sticks out), crowded tap targets under 24x24 px (WCAG 2.5.8), more than 40% of text under 12 px, popups covering 40% or more of the first screen (cookie banners exempt) |
| `assets` | Performance | Browser mode: images downloaded far larger than displayed, large JPEG/PNG that should be WebP/AVIF, images below the fold without `loading="lazy"`, JavaScript and CSS downloaded but unused on load (DevTools coverage), web fonts without `font-display`, third-party domains with their download size |
| `domain` | Email & domain | Missing / weak / duplicate SPF, missing DMARC or `p=none`, no DKIM key at common selectors, no MX, domain registration expiring (RDAP), no CAA record, DNSSEC off. Skipped for sites on shared platform domains (`*.vercel.app`, `*.netlify.app`, `*.github.io`…), MTA-STS and TLS-RPT for domains that receive mail, BIMI once DMARC is enforced |

### Code checks (repo mode)

Run with `vulngo repo <dir>` or `vulngo <url> --repo <dir>`; findings point at
`file:line` and are scored in the **Code & dependencies** category.

| Check | What it finds |
| --- | --- |
| `secrets` | Provider keys in the code (Stripe, AWS, GitHub, OpenAI, Anthropic, iyzico/PayTR, Slack, SendGrid, Google service accounts, database URLs with passwords, private keys, ...), hard-coded passwords and tokens, committed `.env` files with secrets, `.env` files git doesn't ignore, committed key stores |
| `history` | Keys and `.env` files committed in the past that are still in the git history (all branches, up to 5000 commits) |
| `deps` | Packages with known CVEs in npm, yarn, pnpm, pip, poetry, uv, Pipfile, Composer, Go, Ruby, Cargo, Maven/Gradle and NuGet lockfiles (OSV database), with the version that fixes them; manifests without a lockfile; known malicious packages (OSV `MAL-` advisories) as critical, even as dev dependencies; `--sbom bom.json` writes a CycloneDX 1.5 SBOM |
| `licenses` | Runtime dependencies under AGPL, SSPL, BUSL or non-commercial licenses, GPL dependencies, packages without a license |
| `passwords` | Passwords hashed with MD5/SHA instead of bcrypt/Argon2/scrypt, passwords saved or compared in plain text (including Django's `objects.create(password=...)`), bcrypt cost below 10 |
| `sql` | SQL assembled with concatenation, template literals, f-strings, `sprintf` or interpolation and passed to raw query functions (Node, Python, PHP, Go, Java, C#, Ruby); with the flow analysis, high when request data reaches the query (source line shown), medium when it is built from other variables |
| `injection` | Request data that reaches shell commands, file paths (path traversal, PHP include), outgoing requests (SSRF), redirects, `eval` and run-time templates, followed through local variables with the source line shown; unsafe deserialization (pickle, `yaml.load`, `unserialize`, `ObjectInputStream`, `BinaryFormatter`) |
| `xss` | Escaping turned off (`dangerouslySetInnerHTML`, `v-html`, `{@html}`, Blade `{!! !!}`, `\|safe`, `\|raw`, `html_safe`, `template.HTML`, `bypassSecurityTrust`) and URL or request data written as HTML (`innerHTML`, `document.write`, jQuery `.html()`, `echo`, `res.send`) |
| `dbrules` | Firebase rules open to everyone, still in test mode or open to any signed-in user; Supabase tables without row level security and policies with `true` as their condition |
| `logging` | Log statements that print passwords, tokens, card numbers or whole request bodies |
| `pii` | CVV, card number and TCKN / national ID fields stored without encryption, KVKK special category data (health, biometrics, religion, ...) in Prisma, Mongoose, Sequelize, TypeORM, Django, SQLAlchemy, Laravel, Rails, GORM, JPA and SQL schemas |
| `input` | Request bodies read without any validation library, file uploads without size limits or type checks |
| `errors` | Missing global error handlers (Express, Next.js, Flask, Django, Fiber/Echo/Gin), stack traces and internal error messages sent to clients |
| `routes` | Admin, dashboard, internal and export routes without authentication (Express, Next.js, Laravel, Django, FastAPI, Flask, Go, Spring), Django REST Framework allowing anyone by default |
| `sessions` | Login and sign-up without rate limiting, CSRF protection turned off, JWTs without expiry or signature check, very long sessions, session cookie flags turned off, tokens, reset codes and OTPs made with `Math.random`, `random`, `rand`/`mt_rand`, `math/rand` or `java.util.Random` |
| `config` | Payment providers left in test mode (hard-coded sandboxes, PayTR `test_mode`, test keys in production `.env` files), debug mode in shipped settings (Django, Laravel, Flask, FastAPI, Rails, ASP.NET, Spring), Node without `NODE_ENV=production` or dev servers in containers, database connections without TLS, certificate verification turned off, CORS allowing any origin with credentials, missing security headers (cross-checked with the live site when both are scanned) |
| `docker` | Containers running as root, unpinned base images, secrets copied or set in the image, `COPY . .` without `.dockerignore`, database ports published on all interfaces, default database passwords, privileged containers and Docker socket mounts |
| `infra` | GitHub Actions: `pull_request_target` running pull request code, script injection from titles and comments, third-party actions not pinned to a commit, printed secrets, unrestricted token; Kubernetes: privileged and root workloads, no resource limits, committed Secrets; Terraform: public buckets, SSH/RDP/database ports open to 0.0.0.0/0, public and unencrypted databases |
| `project` | What was scanned (files, languages, frameworks), missing tests, missing CI |

Run `vulngo --list-checks` for every rule ID and its default severity. Every
security rule maps to a CWE and an OWASP Top 10 (2021) category.

### Browser mode

When Chrome, Edge or Chromium is installed (Edge is on every Windows
machine, Chrome on GitHub Actions runners), vulngo also renders every
crawled page in a headless browser, four at a time (`--browser auto`, the
default):

- single-page apps are analysed as visitors see them: the crawler follows
  links built by JavaScript, and the SEO, accessibility, privacy and content
  checks read the rendered DOM;
- Core Web Vitals are measured after the crawl, two loads at a time so they
  don't compete for the CPU: the start page and the two most common other
  page templates (say `/product/…` and `/blog/…`) on a phone profile, and the
  start page on a desktop profile, with a screenshot of each for the HTML
  report;
- every rendered page is checked for its phone layout (sideways scrolling,
  tap targets, text size, popups), contrast, image sizes and formats, lazy
  loading and web fonts;
- cookies set by scripts (and session cookies readable by JavaScript), the
  requests the page really makes (trackers loaded by a tag manager included),
  JavaScript errors and failing API calls become visible.

The browser runs in a fresh profile per page, only navigates to the crawled
URLs and never clicks, types or submits anything (the one exception is the
opt-in `--consent-test`, which clicks the cookie banner's Reject button once
and watches what still loads). Like a visitor's browser it
runs your scripts and loads your third-party tags. Your `-H` headers are added
only to requests for your site, never to third parties. `--browser off` skips
it (the browser checks are then marked "could not run", with the fix), `--browser on` makes a
missing browser an error, `--browser-path` picks the executable and
`--browser-pages` limits how many pages are rendered (default: all crawled
pages; `--browser-pages 5` makes large scans faster).

### Multi-page crawl

The SEO, accessibility, privacy, content and frontend-secret checks read every
page vulngo crawls, not just the start page:

- it starts at the URL you give, follows links breadth-first (up to three
  levels deep) and adds the URLs from `sitemap.xml` and the `Sitemap:` lines
  in `robots.txt` (sitemap indexes are followed);
- it stays on the exact same host, sends only `GET`, never follows links that
  look like they change state (`logout`, `delete`, `unsubscribe`…) and does
  not crawl file downloads (PDFs, images, archives), whose status is checked
  instead;
- it reads at most `--max-pages` HTML pages (default 20, up to 500);
  `--max-pages 1` analyses the start page only.

It deliberately ignores `robots.txt` `Disallow` rules, because you are scanning
your own site and a leftover `Disallow` is one of the things it reports.
Problems found on several pages are reported once, with the number of affected
pages and examples, so a template mistake does not count twenty times.

### Launch Readiness Score

Each category starts at 100 and loses points per finding (critical 40, high 20,
medium 8, low 3, info 0). The overall score is a weighted average: security
28%, privacy 13%, SEO 11%, performance, accessibility, content and
email/domain 10% each, and mobile 8%. Two caps keep the score honest:

- any **critical** finding caps the score at **39** (`NOT READY`),
- any **high** finding caps it at **69** (`NEEDS WORK` at best).

Severity follows what is at stake. Browser hardening headers (HSTS, CSP,
frame protection) protect logged-in sessions and the data visitors type, so
they are **medium** when the site has a login, a form that collects personal
data, a session cookie, or when you scan with an auth header, and **low** on a
brochure site. The finding says which case applied.

Checks that don't apply to the target are marked not applicable and left out of the score,
for example email/domain checks on `localhost`, or SEO checks on a JSON API.
If a check fails or the scan is interrupted, the verdict is `INCOMPLETE`, so a
partial scan never looks clean. The score appears in the terminal, HTML,
Markdown and JSON (`.readiness`) reports.

### Scan the new server before switching DNS

```bash
vulngo https://www.example.com --resolve www.example.com:443:203.0.113.10
```

`--resolve host:port:ip` works like curl's option. vulngo connects to the new
server but uses your real hostname for TLS and every check, so you see the
launch result before any visitor does. With `--resolve` vulngo also reads the
domain's DNS TTL: if records are cached for more than an hour, visitors may
keep reaching the old server after the switch, so lower it to 300 seconds
first.

### Site migration: keep the old URLs working

```bash
# a list of the old site's URLs (one per line), or its sitemap.xml
vulngo https://www.example.com --old-urls old-urls.txt
vulngo https://www.example.com --old-urls https://old.example.com/sitemap.xml
```

Before the old site goes away, save its URL list (its `sitemap.xml` is
enough; a sitemap index is followed). vulngo requests every old path (up to
500) on the new site, follows redirects one by one (GET only, never to another
host) and reports old URLs that end on an error page, temporary 302/307
redirects, chains of several redirects and old URLs that all land on the home
page, which Google treats as a soft 404. A relaunch that skips these redirects
loses the search traffic the old pages earned.

### Staging vs production

```bash
vulngo https://staging.example.com --output-format json --output-file staging.json
vulngo https://www.example.com    --output-format json --output-file production.json
vulngo diff staging.json production.json            # or --format markdown
vulngo diff --fail-on high staging.json production.json
```

Finding fingerprints ignore the host, so the same problem on both matches and
what is left is a configuration difference: a header staging sends and
production doesn't, a file only production exposes, a category score that
dropped. `--fail-on` exits 1 when production (the second report) has a finding
at that level that staging doesn't. Checks that ran in only one of the reports
(for example browser checks when one scan used `--browser off`) are listed
separately instead of being reported as differences.

### Launch day checklist

The HTML and Markdown reports end with the steps vulngo can't take for you
(submit every form once, submit the sitemap, watch analytics and error
monitoring, place a test order, check backups), adapted to the scan: the
staging `noindex` reminder appears only if it was found, a test order only
for shops.

**Fewer false positives by design**

- Soft-404 detection: SPAs that answer every path with `index.html` don't trigger file-exposure findings.
- Local targets (`localhost`, private IPs, `.local`, `.test`) don't get findings for plain HTTP, and self-signed certificates on them are only informational.
- HTML-only rules (CSP, clickjacking, SEO, content) are skipped for API responses.
- On staging/preview hosts (`staging.`, `dev.`, `preview.`, …) and local targets, `noindex` and `Disallow: /` are reminders (info), not launch blockers.
- Broken-link checking never follows links that look like they change state (`logout`, `delete`, `unsubscribe`, …) and ignores links inside comments and inline scripts.
- Third-party scripts are never downloaded: library versions on CDNs are read from the URL.
- Secret values and cookie values are never printed: keys are masked (`sk_liv******p7dc`) and `.env` findings only list variable names.

### Repo mode: scan the source code

```bash
vulngo repo ./my-app                         # code in a folder on this computer
vulngo repo https://github.com/acme/shop     # code straight from a Git link
vulngo repo https://github.com/acme/shop/tree/develop/backend   # one branch and folder
vulngo https://staging.example.com --repo .  # site and code in one report and one score
vulngo repo . --offline                      # don't query OSV / deps.dev
```

A site scan only sees what the server shows the public; the code shows how
passwords are stored, how queries are built, which routes are protected,
which keys were ever committed and which package versions ship. Scanning both
gives the full picture.

- **Folder or link**: give a folder (`.` inside the project, or a path such as
  `C:\Users\you\projects\shop`), or paste the repository's address from the
  browser: GitHub, GitLab, Bitbucket and Codeberg links, including links to a
  branch, tag, commit or folder (`.../tree/<branch>/<folder>`), `git@` links
  and any other `https://` Git URL. vulngo downloads the repository with its
  full history to a temporary folder, scans it and deletes it. Private
  repositories work when git on the machine is signed in to them (Git
  Credential Manager, `gh auth login`, an SSH key); vulngo never asks for a
  password or token. The download fetches no submodules and no LFS files and
  runs nothing from the repository.

- **What is read**: in a git repository, the files git tracks plus new files
  it doesn't ignore (so a properly ignored `.env` stays private); otherwise
  every file except what `.gitignore` excludes. `node_modules`, `vendor`,
  virtualenvs and similar third-party folders are skipped; build output and
  tests are not treated as your code (a key in a test file is reported as low;
  code patterns ignore tests and `examples/`).
- **Safe on any repository**: vulngo never builds, installs or runs anything
  from the repository. Git runs only read-only commands, with every config
  option that could start a program (fsmonitor, hooks, external diff,
  textconv, pager) switched off.
- **Network**: only package names and versions from lockfiles go to
  [OSV](https://osv.dev) (vulnerabilities) and [deps.dev](https://deps.dev)
  (licenses); your own scoped npm packages (`@your-company/...`) are never
  sent. `--offline` turns both off.
- **Accepting a finding in the code**: a comment with `vulngo:ignore` on the
  line (or the line above) silences code findings there; the common `nosec`,
  `nolint:gosec` and `nosemgrep` annotations are honoured too. Accepted
  findings can also go in `.vulngo.yml`.
- **In pull requests**: SARIF reports place code findings on their line, so
  GitHub code scanning annotates the exact line in the pull request, and
  `--diff-base origin/main` reports code findings only on the lines the pull
  request adds or changes (plus new files), so old code doesn't block it.
- **Flow analysis**: inside each function, request data (`req.query`,
  `request.args`, `$_GET`, `r.FormValue`, ...) is followed through local
  variables to dangerous calls; findings name the line where the data came
  in. It does not follow data across functions or files.
- **Other tools**: `--import-sarif codeql.sarif,semgrep.sarif` merges their
  results into the same report, score and quality gate.
- **SBOM**: `--sbom bom.json` writes a CycloneDX 1.5 bill of materials of
  every package in the lockfiles (purl, version, scope, license when known).
- **Together with the site**: one report shows the live site and the code side
  by side; the security-header check, for example, notes whether the live site
  already sends the headers the code doesn't set.

## CI usage

```yaml
# .github/workflows/launch-preflight.yml
name: Launch preflight
on: [pull_request]

permissions:
  contents: read
  security-events: write   # for the SARIF upload

jobs:
  vulngo:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0            # full history, so repo mode can search it for keys
      - uses: actions/setup-go@v5
        with:
          go-version: stable
      - name: Install vulngo
        run: |
          git clone --depth 1 https://github.com/Aycan214/TenseGo-VulnGo_Version.git "$RUNNER_TEMP/vulngo"
          (cd "$RUNNER_TEMP/vulngo" && go build -o "$RUNNER_TEMP/bin/vulngo" .)
          echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"
      - name: Scan staging and the code
        # on pull requests, only the changed lines can fail the build
        run: vulngo "$STAGING_URL" --repo . --diff-base origin/${{ github.base_ref || 'main' }} --fail-on high --output-format sarif,json
        env:
          STAGING_URL: ${{ vars.STAGING_URL }}
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: vulngo-reports/vulngo-report.sarif
```

When `GITHUB_STEP_SUMMARY` is set, vulngo also writes a Markdown summary to the
job page automatically.

### Quality gate

`--fail-on <severity>` makes vulngo exit with code `1` if any finding at or
above that severity exists. The gate **fails closed**: an interrupted scan or a
check that could not run never counts as a pass, because zero findings from a
check that didn't run proves nothing.

### Baselines

Adopting vulngo on an existing app? Accept today's findings and fail only on
new ones:

```bash
vulngo https://staging.example.com --output-format json --output-file baseline.json
# commit baseline.json, then in CI:
vulngo https://staging.example.com --baseline baseline.json --fail-on medium
```

Fingerprints ignore the host and scheme, so a baseline made on staging also
works against a preview deployment or `localhost`.

### Config file and accepted findings

Put a `.vulngo.yml` next to your code (or pass `--config path`). Flags on the
command line win over the file.

```yaml
fail-on: high
max-pages: 50
skip: [domain]

ignore:                      # accepted findings: hidden, not scored, never fail the gate
  - rule: headers.csp-missing
    reason: CSP is added by Cloudflare
  - rule: quality.*          # a prefix ending in * covers a whole check
    url: /legacy/*           # optional: only findings on matching paths
    reason: old pages, removed in March
    until: 2027-03-31        # optional: the finding comes back after this date
```

Every ignore entry needs a `reason`, so the file doubles as a record of
accepted risks. Expired entries are reported with a warning and stop applying.
Ignored findings are counted in the terminal header and in the JSON
`summary.suppressed`.

### Readiness badge

`--badge readiness.svg` writes a badge with the score and verdict, ready for a
README or status page. In CI, commit it or upload it with your other reports.

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-u` | | Target URL (or pass it as the first/last argument) |
| `-H` | | Extra header, `'Name: value'`, repeatable. Use it to scan behind a login: `-H 'Cookie: session=…'` |
| `-t` | `10s` | Per-request timeout |
| `-c` | `5` | Maximum concurrent requests |
| `--resolve` | | Pin `host:port:ip` like curl, repeatable: scan a new server under its real domain before the DNS switch |
| `--max-pages` | `20` | Same-site HTML pages to crawl (1–500; `1` = start page only) |
| `--browser` | `auto` | Headless Chrome/Edge/Chromium rendering: `auto` (when installed), `on` (required) or `off` |
| `--browser-path` | | Browser executable (default: find Chrome, Edge or Chromium; or set `VULNGO_BROWSER`) |
| `--browser-pages` | `0` | Crawled pages rendered in the browser (`0` = every crawled page, up to 500) |
| `--repo` | | Repo mode: the project's code, a folder or a Git link (GitHub, GitLab, Bitbucket, also `.../tree/<branch>/<folder>`); adds the code checks. Without a URL only the code is scanned (same as `vulngo repo <dir or link>`) |
| `--diff-base` | | Repo mode, for pull requests: report code findings only on lines changed since this branch, tag or commit (e.g. `origin/main`) |
| `--import-sarif` | | Comma-separated SARIF files from other tools (CodeQL, Semgrep, ...) merged into the report, score and gate |
| `--sbom` | | Repo mode: write a CycloneDX SBOM (JSON) of the lockfile packages to this file |
| `--offline` | `false` | Don't query OSV and deps.dev (code dependencies, licenses and site library versions stay on the machine) |
| `--old-urls` | | Site migration: file with the old site's URLs (one per line, or a sitemap) or the URL of its sitemap; reports old URLs that fail or redirect badly on the new site |
| `--consent-test` | `false` | Browser mode: click the cookie banner's Reject button and report trackers that still load (an interaction, so opt-in) |
| `--insecure` | `false` | Skip TLS verification for content checks (certificate problems are still reported) |
| `--only` / `--skip` | | Comma-separated check IDs |
| `--fail-on` | | Gate threshold: `info`, `low`, `medium`, `high`, `critical` |
| `--min-severity` | `info` | Hide less severe findings in the terminal (reports keep everything) |
| `--baseline` | | Previous vulngo JSON report |
| `--html` | | Write an HTML report to this path |
| `--output-format` | | `json`, `sarif`, `markdown`, `junit`, `html` (comma-separated) |
| `--output-file` | | File for a single format, or `-` for stdout (human output then goes to stderr) |
| `--output-dir` | `vulngo-reports` | Directory for reports |
| `--badge` | | Write an SVG readiness badge to this file |
| `--config` | `.vulngo.yml` | Config file with settings and accepted findings (read from the current directory if present) |
| `--github-summary` | auto | Append Markdown to `$GITHUB_STEP_SUMMARY` |
| `--no-tui` | auto | Plain progress output instead of the live view |
| `--list-checks` | | List checks and rules |
| `-v`, `--version` | | Print the version |

Subcommands: `vulngo repo [dir or link]` (scan code), `vulngo diff a.json b.json`
(compare two reports), `vulngo install-browser` (download a browser for the
browser checks).

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed and the gate passed (or no gate was set) |
| `1` | Quality gate failed |
| `2` | Usage error, unreachable target or report write failure |
| `130` | Interrupted (Ctrl+C); partial results are still printed and exported |

## Interactive mode

Run `vulngo` with no arguments in a terminal. Enter a URL, the code (a folder
or a GitHub/GitLab link), or both (and optionally an auth header): a URL runs
the site checks, the code the code checks, both give one combined report. Watch each check finish live, then
press `h`, `j` or `s` to save an HTML, JSON or SARIF report, or Enter to scan
again. Ctrl+C during a scan stops it gracefully and keeps the partial results.

## Limitations

vulngo is a fast, passive preflight, not a penetration test. It does not test
business logic, authentication/authorization flaws, injection vulnerabilities
or your server-side dependencies. A clean report means the common
misconfigurations it checks for were not found, nothing more.

- Without a browser (or past `--browser-pages`), pages are read as served:
  content rendered only by client-side JavaScript is not seen. When only
  Google Tag Manager is visible, the missing-consent finding is lowered to low
  for that reason.
- Automated accessibility rules (vulngo's and axe-core's) find roughly a
  third to half of WCAG issues. Focus
  visibility, keyboard traps and screen-reader behaviour need a person; a
  clean accessibility score is not a WCAG audit. Text on background images or
  gradients is not contrast-checked.
- The privacy and legal checks spot well-known trackers, consent platforms and
  the wording of required notices; they are hints for a review with your
  lawyer, not legal advice. Notices published only as PDF are not read, the
  checkout (where distance sales information must appear) is not visible, a
  Reject button inside a cross-origin iframe can't be clicked, and an EU
  representative (GDPR art. 27) can't be verified from the outside. A custom
  banner without common wording may be missed.
- The migration check judges how old URLs answer, not whether a redirect
  points at the right page (only "everything goes to the home page" is
  recognised). Redirects to another host are not followed, and up to 500 old
  URLs are checked.
- Repo mode reads code with patterns and a light flow analysis inside each
  function, not a whole-program analysis: data passed through other functions
  or files is not followed, so such a vulnerability may be missed, and a
  query built from trusted variables is still reported (as medium) for
  review. Admin routes count as protected when an authentication middleware,
  decorator or session check is visible; protection applied far away (an API
  gateway, a mount in another file) can't be seen. The git history search
  stops at 5000 commits or 90 seconds. Licenses come from lockfiles or
  deps.dev and can be missing for some packages.
- `vulngo diff` compares two reports; scan both environments with the same
  flags, since browser mode, `--old-urls` or a different page limit change
  what each scan can see.
- Performance figures are measured from where vulngo runs. Core Web Vitals
  are a lab measurement (emulated phone, throttled CPU and network) without
  user interaction, so INP is approximated by Total Blocking Time; real-user
  values from Search Console can differ.
- The keyboard check walks up to 40 Tab stops on two pages; it can't judge
  whether the focus order is logical or whether custom widgets work with
  arrow keys.
- Mobile checks and screenshots use an emulated Android phone in Chromium;
  Safari (iPhone) and Firefox rendering differences are not covered.
- The JavaScript library list is curated (the most commonly outdated ones), not
  a full vulnerability database.
- Domain expiry uses RDAP; some country-code registries (including `.tr`)
  don't offer it, and then the expiry check is silently skipped. DKIM keys can
  only be found at common selectors, so a missing DKIM key is informational.
- Subdomain discovery relies on certificate logs and a short list of common
  names; subdomains that never had their own certificate (behind a wildcard
  certificate) may be missed. Takeover fingerprints follow the community list
  can-i-take-over-xyz; "edge case" services are reported as medium to verify.
- Performance hints come from the HTML (render-blocking scripts, image
  attributes, image sizes from `Content-Length`); they are not a Lighthouse run.

## Roadmap

- Load check powered by tensgo, folded into the same readiness score
- OpenAPI-driven authorization checks (endpoints reachable without a token, IDOR hints)
- Active rate-limit and JWT checks against the live site (weak HMAC secrets)
- Prebuilt downloads for Windows, macOS and Linux
- GitHub Action wrapper

## Legal Disclaimer

vulngo is intended for checking systems you own or are explicitly authorized
to test. It only sends ordinary requests and never attacks, but you are solely
responsible for complying with applicable laws and terms of service. The
privacy and legal checks are hints for a review with your lawyer, not legal
advice. The authors and Larch Studios assume no liability for misuse.

## Contributing & License

Issues and pull requests are welcome. Run `go test ./...` before sending a
change; the terminal demo above is recorded with
[VHS](https://github.com/charmbracelet/vhs) and can be regenerated with
`vhs docs/tapes/demo.tape`.

vulngo is released under the [MIT License](./LICENSE). The bundled axe-core
is licensed under MPL-2.0; see [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).

## Third-party software

vulngo embeds axe-core (MPL-2.0, unmodified) for its WCAG audit and is built
on open-source Go modules; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Development

```bash
go test -race ./...
go run ./examples/vulnerable-app &
go run . http://127.0.0.1:8088 --fail-on critical   # expect exit code 1
```

Releases are built by GoReleaser on `v*` tags; the version is injected with
`-ldflags "-X github.com/Errtu0/vulngo/internal/version.Version=…"`.
