package checks

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"regexp"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

// Launch-day failures that a scan of the site can see without touching
// anything: payments still in test mode, a development build or dev server in
// production, public forms that will fill with spam, and a certificate chain
// that only browsers can repair.

var (
	rulePaymentTestMode = scanner.Rule{
		ID: "content.payment-test-mode", Title: "Payments are still in test mode", Severity: scanner.SeverityHigh,
		Description: "The site loads a payment provider's test keys or sandbox (Stripe pk_test_, iyzico sandbox, PayPal sandbox, Braintree, Square, Razorpay, Paddle, Checkout.com, Klarna playground). Checkout looks fine and test cards go through, but no real payment is ever taken.",
		Remediation: "Switch the production build to the live keys and live endpoints (usually an environment variable such as STRIPE_PUBLISHABLE_KEY or IYZICO_BASE_URL), deploy, and place one real order end to end.",
	}
	ruleFormSpam = scanner.Rule{
		ID: "content.form-spam", Title: "Public forms without spam protection", Severity: scanner.SeverityMedium,
		Description: "Contact, sign-up, comment or newsletter forms have no CAPTCHA (reCAPTCHA, hCaptcha, Turnstile) and no honeypot field. Bots find new sites within days: the inbox fills with spam, the database with fake accounts, and a newsletter or confirmation e-mail can be abused to send mail to strangers, which hurts your sending reputation.",
		Remediation: "Add an invisible check such as Cloudflare Turnstile or reCAPTCHA v3, or at least a honeypot field and a submit-time check, and rate-limit the endpoint. If the server already filters spam (Akismet, rate limiting), you can accept this finding.",
	}
	ruleDevBuild = scanner.Rule{
		ID: "performance.dev-build", Title: "Development build in production", Severity: scanner.SeverityMedium,
		Description: "The site ships a development build (React, Vue or Angular in development mode) or is served by a development server with hot reload (Vite, webpack-dev-server, next dev). Development builds are several times larger and slower and print internal warnings; dev servers are not built for traffic and have had file-disclosure vulnerabilities.",
		Remediation: "Deploy the production build: npm run build, then serve the output (next start, a static host, or the framework's production server) with NODE_ENV=production. Never run npm run dev, vite or next dev on a public server.",
	}
	ruleIncompleteChain = scanner.Rule{
		ID: "tls.incomplete-chain", Title: "Certificate chain is incomplete", Severity: scanner.SeverityHigh, CWE: "CWE-295", OWASP: "A05:2021",
		Description: "The server sends its own certificate without the intermediate certificate that links it to a trusted root. Desktop browsers download the missing piece and show the padlock, so it looks fine, but curl, Node.js, Python, Java, Go, many Android apps and payment-provider webhooks refuse the connection (\"unable to verify the first certificate\").",
		Remediation: "Configure the full chain: in nginx use fullchain.pem (not cert.pem) for ssl_certificate; in Apache add the CA bundle to SSLCertificateFile (or SSLCertificateChainFile on old versions); on a hosting panel paste the CA bundle the certificate came with. Check again with: openssl s_client -connect host:443 -servername host",
		References:  []string{"https://www.ssllabs.com/ssltest/"},
	}
	ruleCodePaymentTest = scanner.Rule{
		ID: "config.payment-test-mode", Title: "Payment provider set to test mode in code", Severity: scanner.SeverityMedium, CWE: "CWE-489", OWASP: "A05:2021",
		Description: "The code hard-codes a payment sandbox (iyzico sandbox URL, PayTR test_mode=1, a PayPal or Square sandbox) or a production environment file holds test keys, so production would take no real payments.",
		Remediation: "Read the payment environment and keys from environment variables, with live values in production, and keep sandbox settings only in development configuration.",
	}
)

// paymentTestPatterns are test keys and sandbox endpoints of payment providers.
var paymentTestPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"Stripe test key", regexp.MustCompile(`\b(?:pk|sk|rk)_test_[0-9A-Za-z]{20,}`)},
	{"iyzico sandbox", regexp.MustCompile(`sandbox-(?:api|static|merchant|cdn)\.iyzipay\.com`)},
	{"PayPal sandbox", regexp.MustCompile(`(?:www|api-m|api|api-3t)\.sandbox\.paypal\.com|paypal\.com/sdk/js\?[^"'\s<>]*\bclient-id=sb\b`)},
	{"Braintree sandbox key", regexp.MustCompile(`\bsandbox_[a-z0-9]{8}_[a-z0-9]{16}\b`)},
	{"Square sandbox", regexp.MustCompile(`sandbox\.web\.squarecdn\.com|\bsandbox-sq0idb-[\w-]{20,}`)},
	{"Razorpay test key", regexp.MustCompile(`\brzp_test_[A-Za-z0-9]{14}\b`)},
	{"Paddle sandbox", regexp.MustCompile(`sandbox-cdn\.paddle\.com|Environment\.set\(\s*['"]sandbox['"]\s*\)`)},
	{"Checkout.com sandbox", regexp.MustCompile(`\bpk_sbox_[a-z0-9]{20,}|api\.sandbox\.checkout\.com`)},
	{"Adyen test environment", regexp.MustCompile(`checkoutshopper-test\.adyen\.com`)},
	{"Klarna playground", regexp.MustCompile(`(?:js|x|api)[\w.-]*\.playground\.klarna\.com`)},
}

var livePaymentKey = regexp.MustCompile(`\bpk_live_[0-9A-Za-z]{20,}|\brzp_live_[A-Za-z0-9]{14}\b|\bproduction_[a-z0-9]{8}_[a-z0-9]{16}\b`)

// testEnvironment reports whether the target is a local, staging or preview
// site, where test keys and spam are expected.
func testEnvironment(t *scanner.Target) bool {
	h := t.URL.Hostname()
	return isLocalHost(h) || isStagingHost(h) || isPreviewHost(h)
}

// siteTexts returns the crawled pages (rendered DOM included) and their
// same-site scripts as (url, text) pairs, plus the URLs the browser requested.
// Responses come from the target's cache, so this costs no extra requests.
func siteTexts(ctx context.Context, t *scanner.Target, s *site) (texts [][2]string, requested []string) {
	for _, sp := range s.pages {
		texts = append(texts, [2]string{sp.resp.URL, string(sp.resp.Body)})
		if sp.page != nil && sp.page.raw != "" && sp.page.raw != string(sp.resp.Body) {
			texts = append(texts, [2]string{sp.resp.URL, sp.page.raw})
		}
		if sp.rendered != nil {
			for _, r := range sp.rendered.Requests {
				requested = append(requested, r.URL)
			}
		}
	}
	all, same := siteScripts(s)
	requested = append(requested, all...)
	for _, a := range fetchAll(ctx, t, same, maxScriptBytes) {
		texts = append(texts, [2]string{a.url, string(a.resp.Body)})
	}
	return texts, requested
}

// paymentTestMode looks for payment test keys and sandboxes on the site.
func paymentTestMode(ctx context.Context, t *scanner.Target, s *site) (scanner.Finding, bool) {
	texts, requested := siteTexts(ctx, t, s)
	texts = append(texts, [2]string{"", strings.Join(requested, "\n")})
	var hits, pages []string
	live := false
	for _, tx := range texts {
		live = live || livePaymentKey.MatchString(tx[1])
		for _, p := range paymentTestPatterns {
			if m := p.re.FindString(tx[1]); m != "" {
				ex := p.name
				if strings.Contains(m, "_test_") || strings.HasPrefix(m, "pk_sbox_") || strings.HasPrefix(m, "sandbox_") {
					ex += " " + maskSecret(m)
				} else {
					ex += " (" + m + ")"
				}
				hits = appendOnce(hits, ex)
				if tx[0] != "" {
					pages = appendOnce(pages, tx[0])
				}
			}
		}
	}
	if len(hits) == 0 {
		return scanner.Finding{}, false
	}
	evidence := joinLimited(hits, 4)
	if len(pages) > 0 {
		evidence += " in " + joinLimited(shortURLs(pages), 3)
	}
	f := siteFinding(rulePaymentTestMode, t, pages, evidence, "")
	switch {
	case testEnvironment(t):
		f.Severity = scanner.SeverityInfo
		f.Evidence += " (expected on a test site: make sure production uses the live keys)"
	case live:
		f.Severity = scanner.SeverityLow
		f.Evidence += "; live keys are shipped too, so check which one the checkout really uses"
	}
	return f, true
}

func shortURLs(list []string) []string {
	out := make([]string, len(list))
	for i, u := range list {
		out[i] = shortURL(u)
	}
	return out
}

var (
	captchaPattern  = regexp.MustCompile(`(?i)google\.com/recaptcha|recaptcha\.net|grecaptcha|g-recaptcha|hcaptcha|h-captcha|challenges\.cloudflare\.com/turnstile|cf-turnstile|friendlycaptcha|frc-captcha|mtcaptcha|altcha|captcha`)
	honeypotPattern = regexp.MustCompile(`(?i)honeypot|netlify-honeypot|data-netlify-recaptcha|name=["']?(?:_gotcha|bot-field|hp|hp_\w*|my_name|valid_from|website_url|fax_only|ak_hp\w*)["'\s>]|\[hp\]|gform_validation_container|wpforms-field-hp|elementor-field-type-honeypot|nf-field-hp|_wpcf7_ak_hp|akismet`)
	searchForm      = regexp.MustCompile(`(?i)role=["']?search|type=["']?search|name=["']?(?:q|s|query|search|keyword|ara)["'\s>]`)
	commentField    = regexp.MustCompile(`(?i)<textarea\b`)
	emailField      = regexp.MustCompile(`(?i)type=["']?email|name=["']?[\w-]*e-?mail`)
	passwordField   = regexp.MustCompile(`(?i)type=["']?password`)
	nameField       = regexp.MustCompile(`(?i)name=["']?[\w-]*(?:name|ad|isim|phone|tel)["'\s>]`)
	signupWords     = regexp.MustCompile(`(?i)sign-?up|register|registration|create[ -]?account|join|kay[ıi]t|[üu]ye ?ol`)
)

// formsWithoutSpamProtection finds public submission forms (contact,
// sign-up, comments, newsletter) on pages with no CAPTCHA and no honeypot.
func formsWithoutSpamProtection(t *scanner.Target, s *site, total int) (scanner.Finding, bool) {
	var pages, kinds []string
	for _, sp := range s.pages {
		pageText := sp.page.raw
		if captchaPattern.MatchString(pageText) {
			continue // a CAPTCHA on the page usually guards its forms
		}
		for _, form := range formBlocks(sp.page) {
			inner := form.inner
			method := strings.ToLower(form.attrs["method"])
			if searchForm.MatchString(inner) || (method == "get" && !commentField.MatchString(inner)) {
				continue
			}
			kind := ""
			switch {
			case passwordField.MatchString(inner) && emailField.MatchString(inner) && (nameField.MatchString(inner) || strings.Count(strings.ToLower(inner), `type="password"`) > 1 ||
				signupWords.MatchString(form.attrs["action"]+" "+form.attrs["id"]+" "+form.attrs["class"]+" "+stripTags(inner)+" "+sp.resp.URL)):
				kind = "sign-up"
			case passwordField.MatchString(inner):
				continue // a login form: rate limiting, not CAPTCHA, protects it
			case commentField.MatchString(inner):
				kind = "contact/comment"
			case emailField.MatchString(inner):
				kind = "newsletter/sign-up"
			default:
				continue
			}
			if honeypotPattern.MatchString(inner) || honeypotPattern.MatchString(formAttrText(form.attrs)) || captchaPattern.MatchString(inner) {
				continue
			}
			pages = appendOnce(pages, sp.resp.URL)
			kinds = appendOnce(kinds, kind)
		}
	}
	if len(pages) == 0 {
		return scanner.Finding{}, false
	}
	f := siteFinding(ruleFormSpam, t, pages, fmt.Sprintf("%s form(s) with no CAPTCHA or honeypot on %s", strings.Join(kinds, ", "), pageList(pages, total)), "")
	if testEnvironment(t) {
		f.Severity = scanner.SeverityLow
	}
	return f, true
}

func formAttrText(attrs map[string]string) string {
	var b strings.Builder
	for k, v := range attrs {
		b.WriteString(k + `="` + v + `" `)
	}
	return b.String()
}

// devMarkers recognise development builds and dev servers.
var devMarkers = []struct {
	name   string
	re     *regexp.Regexp
	server bool // a dev server with hot reload, not only a dev build
}{
	{"Vite dev server", regexp.MustCompile(`/@vite/client|/@react-refresh|/__vite_ping`), true},
	{"webpack dev server", regexp.MustCompile(`webpack-dev-server/client|webpack/hot/dev-server|/__webpack_hmr|/sockjs-node`), true},
	{"Next.js dev server", regexp.MustCompile(`"buildId"\s*:\s*"development"|/_next/webpack-hmr|/_next/static/development/`), true},
	{"Nuxt dev server", regexp.MustCompile(`/_nuxt/@vite/client|/_nuxt/__webpack_hmr`), true},
	{"live reload", regexp.MustCompile(`livereload\.js\?|:35729/livereload`), true},
	{"React development build", regexp.MustCompile(`Download the React DevTools for a better development experience|react-dom\.development\.js|react\.development\.js`), false},
	{"Vue development build", regexp.MustCompile(`You are running Vue in development mode|You are running a development build of Vue|vue\.global\.js"|vue/dist/vue\.js"`), false},
	{"Angular development mode", regexp.MustCompile(`Angular is running in development mode`), false},
	{"Ember debug build", regexp.MustCompile(`ember\.debug\.js`), false},
	{"Preact debug", regexp.MustCompile(`preact/debug`), false},
}

// devBuild looks for development builds and dev servers on the site.
func devBuild(ctx context.Context, t *scanner.Target, s *site) (scanner.Finding, bool) {
	texts, requested := siteTexts(ctx, t, s)
	texts = append(texts, [2]string{"", strings.Join(requested, "\n")})
	var hits, pages []string
	server := false
	for _, tx := range texts {
		for _, m := range devMarkers {
			if m.re.MatchString(tx[1]) {
				hits = appendOnce(hits, m.name)
				server = server || m.server
				if tx[0] != "" {
					pages = appendOnce(pages, tx[0])
				}
			}
		}
	}
	if len(hits) == 0 {
		return scanner.Finding{}, false
	}
	f := siteFinding(ruleDevBuild, t, pages, strings.Join(hits, ", ")+" in "+joinLimited(shortURLs(pages), 3), "")
	if server {
		f.Severity = scanner.SeverityHigh
		f.Title = "Development server running in production"
	}
	if isLocalHost(t.URL.Hostname()) {
		f.Severity = scanner.SeverityInfo // scanning a dev server on a dev machine
	}
	return f, true
}

// incompleteChain reports whether a presented certificate chain stops at a
// certificate that is neither a CA nor self-signed: the server sent its own
// certificate without the intermediate. Public CAs never issue site
// certificates directly from a root, so the intermediate is missing.
func incompleteChain(chain []*x509.Certificate) bool {
	if len(chain) == 0 {
		return false
	}
	last := chain[len(chain)-1]
	selfSigned := bytes.Equal(last.RawIssuer, last.RawSubject) && last.CheckSignatureFrom(last) == nil
	return !last.IsCA && !selfSigned
}

func chainEvidence(chain []*x509.Certificate) string {
	leaf := chain[0]
	ev := fmt.Sprintf("the server sends %d certificate(s); %s is issued by %q, which it doesn't send", len(chain), certName(leaf), leaf.Issuer.CommonName)
	if len(leaf.IssuingCertificateURL) > 0 {
		ev += " (browsers fetch it from " + leaf.IssuingCertificateURL[0] + ", other clients don't)"
	}
	return ev
}

func certName(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return c.Subject.CommonName
	}
	if len(c.DNSNames) > 0 {
		return c.DNSNames[0]
	}
	return "the site certificate"
}

// ---- repo mode: payments in test mode (config check) ---------------------

var codePaymentTest = []langPattern{
	{append(append([]string{}, jsLangs...), "py", "php", "go", "rb", "java", "kotlin", "cs"), regexp.MustCompile(`sandbox-api\.iyzipay\.com|api-m\.sandbox\.paypal\.com|api\.sandbox\.paypal\.com|connect\.squareupsandbox\.com|api\.sandbox\.checkout\.com`), nil},
	{[]string{"php"}, regexp.MustCompile(`\$test_mode\s*=\s*['"]?1['"]?\s*;|['"]test_mode['"]\s*=>\s*['"]?1['"]?`), regexp.MustCompile(`(?i)paytr|merchant`)},
	{append(append([]string{}, jsLangs...), "py"), regexp.MustCompile(`\btest_mode\s*[:=]\s*['"]?1['"]?`), regexp.MustCompile(`(?i)paytr|merchant`)},
}

// envSwitch and envCondition recognise code that picks the sandbox only
// outside production: on the line itself (a ternary, an env default) or in
// the condition right above it.
var (
	envSwitch    = regexp.MustCompile(`(?i)process\.env|NODE_ENV|APP_ENV|getenv|os\.environ|env\(|config\(|\bENV\[|isProduction|IS_PROD|DEBUG`)
	envCondition = regexp.MustCompile(`(?i)\b(?:if|elif|elseif|else\s+if|case|when|unless)\b.*(?:env|production|\bprod\b|debug|sandbox|local)`)
)

func envChosen(line, above string) bool {
	return envSwitch.MatchString(line) || envCondition.MatchString(above)
}

var prodEnvFile = regexp.MustCompile(`(?i)(?:^|/)(?:\.env\.prod(?:uction)?|[\w.-]*prod(?:uction)?\.env)$`)
var testKeyInEnv = regexp.MustCompile(`(?m)^\s*[A-Z0-9_]*(?:STRIPE|PAYMENT|IYZICO|PAYPAL|RAZORPAY|PADDLE)[A-Z0-9_]*\s*=\s*["']?(?:pk|sk|rk)?_?test_|(?m)^\s*[A-Z0-9_]*(?:IYZICO|PAYPAL|PAYTR|PAYMENT)[A-Z0-9_]*(?:URL|MODE|ENV)[A-Z0-9_]*\s*=\s*["']?(?:https://sandbox|sandbox|test\b|1\b)`)

var anyHTMLTag = regexp.MustCompile(`<[^>]*>`)

// stripTags returns the text of an HTML fragment (button labels, headings).
func stripTags(s string) string { return anyHTMLTag.ReplaceAllString(s, " ") }
