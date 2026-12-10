package checks

import (
	"context"
	"fmt"
	"html"
	"regexp"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleConsentMissing = scanner.Rule{
		ID: "privacy.consent-missing", Title: "Tracking runs without a cookie consent banner", Severity: scanner.SeverityMedium,
		Description: "The site loads analytics or advertising trackers, but no consent management (cookie banner, Google Consent Mode) is visible in the page. Under GDPR, KVKK and the ePrivacy rules, non-essential trackers may only run after the visitor agrees; regulators fine sites for exactly this.",
		Remediation: "Add a consent management platform (Cookiebot, CookieYes, OneTrust, Complianz, Usercentrics…) or a self-hosted banner, load trackers only after consent, and enable Google Consent Mode v2 if you use Google tags. If the banner is injected by Google Tag Manager, check it in a browser.",
		References:  []string{"https://developers.google.com/tag-platform/security/guides/consent"},
	}
	ruleTrackers = scanner.Rule{
		ID: "privacy.trackers", Title: "Third-party trackers on the site", Severity: scanner.SeverityInfo,
		Description: "An inventory of the analytics and advertising services the pages load. Each one must be named in your privacy notice / KVKK disclosure (aydınlatma metni) and covered by consent.",
		Remediation: "Check that every listed service is in your privacy policy and cookie banner, and remove the ones you no longer use.",
	}
	rulePolicyMissing = scanner.Rule{
		ID: "privacy.policy-missing", Title: "No link to a privacy policy", Severity: scanner.SeverityMedium,
		Description: "None of the crawled pages links to a privacy policy, cookie policy or KVKK disclosure. Sites that collect personal data (forms, accounts, analytics) must inform visitors under GDPR and KVKK, and app stores and ad platforms require the link too.",
		Remediation: "Publish a privacy policy (KVKK: aydınlatma metni) and a cookie policy, and link them from the footer of every page.",
	}
	ruleTrackingCookie = scanner.Rule{
		ID: "privacy.tracking-cookie", Title: "Tracking cookies are set before any consent", Severity: scanner.SeverityMedium,
		Description: "The server sets well-known analytics or advertising cookies on the very first response, before the visitor could agree to anything.",
		Remediation: "Set these cookies only after consent (server-side tagging included), or switch to a cookieless / consent-mode configuration.",
	}
	ruleInsecureForm = scanner.Rule{
		ID: "privacy.insecure-form", Title: "Personal data is sent over an unencrypted connection", Severity: scanner.SeverityHigh,
		CWE: "CWE-319", OWASP: owaspA02,
		Description: "A form that asks for a password, email address or phone number is served over plain HTTP or submits to an http:// address. Anyone on the same network can read what visitors type, and GDPR/KVKK require appropriate security for personal data.",
		Remediation: "Serve every page over HTTPS, redirect HTTP to HTTPS, and make sure form `action` URLs start with https:// (or are relative).",
	}
	ruleGoogleFonts = scanner.Rule{
		ID: "privacy.google-fonts", Title: "Fonts are loaded from Google's servers", Severity: scanner.SeverityLow,
		Description: "Loading fonts from fonts.googleapis.com sends every visitor's IP address to Google. A German court (LG München I, January 2022) ruled this a GDPR violation without consent, and warning letters followed.",
		Remediation: "Self-host the fonts: download them (e.g. with google-webfonts-helper or the @fontsource packages) and serve them from your own domain.",
		References:  []string{"https://github.com/fontsource/fontsource"},
	}
)

type tracker struct {
	name   string
	re     *regexp.Regexp
	tagMgr bool // a tag manager: it loads trackers, but consent may live inside it
}

var trackers = []tracker{
	{name: "Google Analytics", re: regexp.MustCompile(`googletagmanager\.com/gtag/js|google-analytics\.com/(?:analytics|ga)\.js|gtag\(\s*['"]config['"]\s*,\s*['"](?:G|UA)-`)},
	{name: "Google Tag Manager", re: regexp.MustCompile(`googletagmanager\.com/gtm\.js|['"]GTM-[A-Z0-9]{4,}['"]`), tagMgr: true},
	{name: "Google Ads", re: regexp.MustCompile(`googleadservices\.com/pagead|googlesyndication\.com|gtag\(\s*['"]config['"]\s*,\s*['"]AW-`)},
	{name: "Meta Pixel", re: regexp.MustCompile(`connect\.facebook\.net/[^"']*/fbevents\.js|fbq\(\s*['"]init['"]`)},
	{name: "Hotjar", re: regexp.MustCompile(`static\.hotjar\.com|hotjar\.com/c/hotjar-`)},
	{name: "Microsoft Clarity", re: regexp.MustCompile(`clarity\.ms/tag`)},
	{name: "Yandex Metrica", re: regexp.MustCompile(`mc\.yandex\.(?:ru|com)/(?:metrika|watch)`)},
	{name: "TikTok Pixel", re: regexp.MustCompile(`analytics\.tiktok\.com`)},
	{name: "LinkedIn Insight", re: regexp.MustCompile(`snap\.licdn\.com/li\.lms-analytics`)},
	{name: "X (Twitter) Pixel", re: regexp.MustCompile(`static\.ads-twitter\.com/uwt\.js`)},
	{name: "Criteo", re: regexp.MustCompile(`static\.criteo\.net`)},
	{name: "Segment", re: regexp.MustCompile(`cdn\.segment\.com/analytics\.js`)},
	{name: "Mixpanel", re: regexp.MustCompile(`cdn\.mxpnl\.com|mixpanel\.init\(`)},
}

var (
	// Consent management platforms, Google Consent Mode and common banner
	// libraries. Any of these means a consent mechanism is at least present.
	consentPattern = regexp.MustCompile(`(?i)consent\.cookiebot\.com|cdn\.cookielaw\.org|otSDKStub|optanon|cdn-cookieyes\.com|usercentrics\.eu|complianz|cmplz|iubenda\.com/cs|cmp\.osano\.com|app\.termly\.io|cmp\.quantcast\.com|consensu\.org|privacy-center\.org|didomi|klaro|cookieconsent|borlabs-cookie|cookie-law-info|cookie-notice|moove_gdpr|gtag\(\s*['"]consent['"]\s*,\s*['"]default['"]`)
	// A visible banner text ("We use cookies … Accept" / "Çerez … Kabul").
	bannerTextPattern  = regexp.MustCompile(`(?i)(?:cookie|çerez|cerez)[^<]{0,160}(?:accept|agree|allow|kabul|onayla|izin ver)`)
	policyLinkPattern  = regexp.MustCompile(`(?i)privacy|gizlilik|kvkk|ayd[ıi]nlatma|datenschutz|confidentialit|privacidad|privacit|cookie-?polic|[çc]erez`)
	personalFieldName  = regexp.MustCompile(`(?i)e-?mail|e-?posta|phone|tel\b|telefon|gsm|surname|soyad|address|adres|tckn|kimlik|birth|dogum|doğum`)
	trackingCookie     = regexp.MustCompile(`^(?:_ga|_gid|_gat|_gcl_au|_fbp|_fbc|_hj\w*|_clck|_clsk|_ym_uid|_ym_d|_ttp|_uetsid|_uetvid|IDE|test_cookie|li_sugr|bcookie)(?:$|_)`)
	googleFontsPattern = regexp.MustCompile(`fonts\.googleapis\.com|fonts\.gstatic\.com`)
)

type privacyCheck struct{}

// Privacy looks for GDPR / KVKK problems visible from the outside.
func Privacy() scanner.Check { return privacyCheck{} }

func (privacyCheck) ID() string                 { return "privacy" }
func (privacyCheck) Name() string               { return "Privacy & consent" }
func (privacyCheck) Category() scanner.Category { return scanner.CategoryPrivacy }
func (privacyCheck) Description() string {
	return "GDPR / KVKK: trackers without a consent banner, tracker inventory, privacy policy link, tracking cookies before consent, personal-data forms over HTTP, Google Fonts"
}
func (privacyCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleConsentMissing, ruleTrackers, rulePolicyMissing, ruleTrackingCookie, ruleInsecureForm, ruleGoogleFonts, ruleRejectMissing, ruleRejectIgnored}
}

func (privacyCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	main, p, err := mainPage(ctx, t)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errNotHTML
	}
	s, err := siteCrawl(ctx, t)
	if err != nil {
		return nil, err
	}
	total := len(s.pages)
	var findings []scanner.Finding

	// Trackers and consent, across every crawled page.
	found := map[string][]string{}
	var order []string
	onlyTagManager := true
	consent, policy := false, false
	var fontPages []string
	for _, sp := range s.pages {
		// With a browser render, the requests the page really made count too:
		// trackers injected by a tag manager only show up there.
		raw := sp.page.raw + requestURLs(sp)
		for _, tr := range trackers {
			if tr.re.MatchString(raw) {
				if _, ok := found[tr.name]; !ok {
					order = append(order, tr.name)
					if !tr.tagMgr {
						onlyTagManager = false
					}
				}
				found[tr.name] = append(found[tr.name], sp.resp.URL)
			}
		}
		if consentPattern.MatchString(raw) || bannerTextPattern.MatchString(sp.page.text()) {
			consent = true
		}
		for _, a := range sp.page.anchors {
			text := html.UnescapeString(anyTagPattern.ReplaceAllString(a.inner, " "))
			if policyLinkPattern.MatchString(a.attrs["href"]) || policyLinkPattern.MatchString(text) {
				policy = true
			}
		}
		if googleFontsPattern.MatchString(raw) {
			fontPages = append(fontPages, sp.resp.URL)
		}
	}
	if len(order) > 0 {
		findings = append(findings, siteFinding(ruleTrackers, t, found[order[0]], strings.Join(order, ", "), ""))
		if !consent {
			verb := "load"
			if len(order) == 1 {
				verb = "loads"
			}
			f := siteFinding(ruleConsentMissing, t, found[order[0]],
				fmt.Sprintf("%s %s without a visible consent mechanism", strings.Join(order, ", "), verb), "")
			if onlyTagManager {
				f.Severity = scanner.SeverityLow
				f.Evidence += " (only a tag manager is visible; a banner may be loaded through it)"
			}
			findings = append(findings, f)
		}
	}

	// Personal-data forms: is there a policy, and is the data encrypted?
	collects := false
	var insecure []string
	worst := scanner.SeverityMedium
	local := isLocalHost(t.URL.Hostname())
	for _, sp := range s.pages {
		pw, personal := personalFields(sp.page)
		if !pw && !personal {
			continue
		}
		collects = true
		if local {
			continue
		}
		plain := sp.page.url != nil && sp.page.url.Scheme == "http"
		for _, f := range sp.page.find("form") {
			if u, ok := sp.page.resolve(f.attr("action")); ok && u.Scheme == "http" {
				plain = true
			}
		}
		if plain {
			insecure = append(insecure, sp.resp.URL)
			if pw {
				worst = scanner.SeverityHigh
			}
		}
	}
	if len(insecure) > 0 {
		f := siteFinding(ruleInsecureForm, t, insecure, "form with personal data over HTTP on "+pageList(insecure, total), "")
		f.Severity = worst
		findings = append(findings, f)
	}
	if !policy {
		f := siteFinding(rulePolicyMissing, t, []string{main.URL}, fmt.Sprintf("no privacy, cookie or KVKK link on %d crawled page(s)", total), "")
		switch {
		case collects && len(order) > 0:
			f.Evidence += "; the site has forms with personal data and trackers"
		case collects:
			f.Evidence += "; the site has forms with personal data"
		case len(order) > 0:
			f.Evidence += "; the site uses trackers"
		default:
			f.Severity = scanner.SeverityInfo
			f.Evidence += " (no forms or trackers were found, so this is a reminder)"
		}
		findings = append(findings, f)
	}

	var cookies []string
	seenCookie := map[string]bool{}
	for _, c := range main.Cookies {
		if trackingCookie.MatchString(c.Name) && !seenCookie[c.Name] {
			seenCookie[c.Name] = true
			cookies = append(cookies, c.Name)
		}
	}
	serverSet := len(cookies)
	// Cookies that scripts set while the page loaded, before anyone could
	// click "accept" (only visible with a browser render).
	for _, sp := range s.pages {
		if sp.rendered == nil {
			continue
		}
		for _, c := range sp.rendered.Cookies {
			name := c.Name
			if c.ThirdParty {
				if !hostIn(c.Domain, adCookieDomains) {
					continue
				}
				name += " (" + c.Domain + ")"
			} else if !trackingCookie.MatchString(c.Name) {
				continue
			}
			if !seenCookie[name] {
				seenCookie[name] = true
				cookies = append(cookies, name)
			}
		}
	}
	if len(cookies) > 0 {
		ev := "set on the first visit, before any consent: " + strings.Join(cookies, ", ")
		switch {
		case serverSet == len(cookies):
			ev = "Set-Cookie on the first response: " + strings.Join(cookies, ", ")
		case consent:
			ev += " (a consent banner is present, but these cookies are set before anyone clicks it)"
		}
		findings = append(findings, scanner.NewFinding(ruleTrackingCookie, main.URL, ev, ""))
	}
	if len(fontPages) > 0 {
		findings = append(findings, siteFinding(ruleGoogleFonts, t, fontPages, "fonts.googleapis.com / fonts.gstatic.com on "+pageList(fontPages, total), ""))
	}
	findings = append(findings, consentChoices(ctx, t, s, main.URL)...)
	return findings, ctx.Err()
}

// personalFields reports whether a page has a password field and/or other
// fields that collect personal data.
func personalFields(p *page) (password, personal bool) {
	for _, tag := range p.find("input") {
		switch strings.ToLower(tag.attr("type")) {
		case "password":
			password = true
		case "email", "tel":
			personal = true
		case "hidden", "submit", "button", "checkbox", "radio":
		default:
			if personalFieldName.MatchString(tag.attr("name") + " " + tag.attr("id") + " " + tag.attr("autocomplete")) {
				personal = true
			}
		}
	}
	return password, personal
}

// adCookieDomains set third-party advertising / analytics cookies.
var adCookieDomains = []string{"doubleclick.net", "facebook.com", "google.com", "googleadservices.com", "linkedin.com", "ads.linkedin.com",
	"bing.com", "clarity.ms", "tiktok.com", "yandex.ru", "yandex.com", "hotjar.com", "criteo.com", "criteo.net", "twitter.com", "x.com",
	"adsrvr.org", "taboola.com", "outbrain.com", "pinterest.com", "snapchat.com"}

// requestURLs lists the URLs a rendered page requested, one per line.
func requestURLs(sp sitePage) string {
	if sp.rendered == nil {
		return ""
	}
	var b strings.Builder
	for _, r := range sp.rendered.Requests {
		b.WriteString("\n")
		b.WriteString(r.URL)
	}
	return b.String()
}
