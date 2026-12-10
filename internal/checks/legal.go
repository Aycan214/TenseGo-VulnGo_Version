package checks

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

// Legal rules follow Turkish law (KVKK, the e-commerce regulation of
// 29.12.2022, the distance contracts regulation) and EU rules (GDPR, EDPB
// guidance, the German DDG, the European Accessibility Act). They are
// automated hints for a launch review, not legal advice.

var (
	ruleNoticeIncomplete = scanner.Rule{
		ID: "legal.notice-incomplete", Title: "Privacy notice is missing required information", Severity: scanner.SeverityMedium,
		Description: "The privacy notice (KVKK aydınlatma metni / GDPR privacy policy) lacks items the law requires. KVKK article 10 requires the identity of the data controller, the purposes, to whom and why data is transferred, the method and legal basis of collection, and the rights in article 11. GDPR articles 13-14 also require the legal basis, retention period, the right to complain to a supervisory authority and any transfers outside the EU.",
		Remediation: "Complete the notice with the missing items listed in the evidence, ideally with a lawyer; KVKK's \"Aydınlatma Yükümlülüğünün Yerine Getirilmesi Rehberi\" and the EDPB transparency guidelines describe each item.",
		References:  []string{"https://www.kvkk.gov.tr/Icerik/4192/Kanun-Kapsamindaki-Hak-ve-Yukumlulukler", "https://gdpr-info.eu/art-13-gdpr/"},
	}
	ruleConsentBundled = scanner.Rule{
		ID: "legal.consent-bundled", Title: "The privacy notice is tied to a consent checkbox", Severity: scanner.SeverityMedium,
		Description: "A form asks visitors to tick \"I have read the privacy notice and I agree\" (\"aydınlatma metnini okudum, onaylıyorum\"). The Turkish Data Protection Board's principle decision 2026/347 (Official Gazette, 24 March 2026) rules that the notice (aydınlatma) and explicit consent (açık rıza) must be separate texts with separate declarations, and that informing people cannot be tied to an approval.",
		Remediation: "Show the aydınlatma metni as information only (a link, no checkbox). If you rely on explicit consent, ask for it with a separate, optional checkbox and a separate consent text.",
		References:  []string{"https://www.kvkk.gov.tr/Icerik/8710/veri-sorumlulari-tarafindan-acik-riza-ve-aydinlatma-metinlerinin-ayri-ayri-duzenlenmesi-gerektigi-hakkinda-kisisel-verileri-koruma-kurulunun-18-02-2026-tarihli-ve-2026-347-sayili-ilke-kararina-iliskin-kamuoyu-duyurusu"},
	}
	ruleFormNotice = scanner.Rule{
		ID: "legal.form-notice-missing", Title: "Forms collect personal data without a privacy notice", Severity: scanner.SeverityLow,
		Description: "Forms ask for personal data (email, phone, name) but show no link to the privacy notice where the data is collected. KVKK and GDPR require informing people at the time of collection.",
		Remediation: "Add a short line under each form linking to the privacy notice (\"Kişisel verileriniz aydınlatma metnimiz kapsamında işlenir\" / \"See our privacy policy\").",
	}
	ruleCookiePolicy = scanner.Rule{
		ID: "legal.cookie-policy-incomplete", Title: "Cookie policy doesn't mention the cookies the site sets", Severity: scanner.SeverityLow,
		Description: "The site sets tracking cookies that neither the cookie policy nor the privacy notice mentions (by name or by provider). Visitors can't give informed consent to cookies they are not told about.",
		Remediation: "List every cookie (name, provider, purpose, duration) in the cookie policy, or generate the list with your consent platform's cookie scanner.",
	}
	ruleTermsMissing = scanner.Rule{
		ID: "legal.terms-missing", Title: "No terms of use", Severity: scanner.SeverityLow,
		Description: "No link to terms of use or sale was found. Terms set the rules for using the site and limit your liability; shops need terms of sale.",
		Remediation: "Publish terms of use (and terms of sale for a shop) and link them in the footer.",
	}
	ruleShopInfo = scanner.Rule{
		ID: "legal.shop-info-missing", Title: "Seller information required for online shops is missing", Severity: scanner.SeverityMedium,
		Description: "Turkish online shops must show, under a \"İletişim\" heading reachable directly from the home page: trade name, MERSİS number and head office address (sole traders: name, tax ID and address), KEP address, e-mail and phone, and the professional chamber they belong to (Elektronik Ticaret Aracı Hizmet Sağlayıcı ve Elektronik Ticaret Hizmet Sağlayıcılar Hakkında Yönetmelik, 29.12.2022, article 5).",
		Remediation: "Add the missing items to the contact page linked from the home page.",
		References:  []string{"https://www.resmigazete.gov.tr/eskiler/2022/12/20221229-5.htm"},
	}
	ruleDistanceSales = scanner.Rule{
		ID: "legal.distance-sales-missing", Title: "Distance sales and returns information not linked", Severity: scanner.SeverityLow,
		Description: "The shop links no distance sales contract, pre-contract information form or returns / right of withdrawal page. Consumers in Turkey and the EU have 14 days to withdraw, and must be informed before the purchase; when they are not, the period can extend up to a year. (The checkout itself, where these are usually shown, is not visible to vulngo.)",
		Remediation: "Link the mesafeli satış sözleşmesi, ön bilgilendirme formu and iade/cayma koşulları (EU: terms of sale and withdrawal policy) in the footer, and show them in the checkout before the order.",
		References:  []string{"https://resmigazete.gov.tr/eskiler/2014/11/20141127-6.htm"},
	}
	ruleNewsletterConsent = scanner.Rule{
		ID: "legal.newsletter-consent", Title: "Newsletter sign-up without an explicit consent box", Severity: scanner.SeverityLow,
		Description: "A newsletter or campaign sign-up form has no consent checkbox. In Turkey commercial electronic messages need the recipient's prior consent, registered in İYS (İleti Yönetim Sistemi); in the EU consent must be explicit and provable (double opt-in is common practice).",
		Remediation: "Add an unticked consent checkbox with a short consent text, record the consent (and in Turkey register it in İYS), and send a confirmation e-mail.",
		References:  []string{"https://ticaret.gov.tr/ic-ticaret/ticari-elektronik-iletiler/ileti-yonetim-sistemi-iys"},
	}
	ruleTransfersAbroad = scanner.Rule{
		ID: "legal.transfers-abroad", Title: "Visitor data goes to services abroad", Severity: scanner.SeverityInfo,
		Description: "The pages send visitor data to services based outside Turkey (analytics, ads, fonts, chat). Under KVKK article 9 (as amended by Law 7499 in 2024) transfers abroad need a legal mechanism, typically the Board's standard contract notified to the Board within five business days of signing, and they must be named in the privacy notice.",
		Remediation: "List these providers in the aydınlatma metni, check which transfer mechanism applies to each (standard contracts are often offered by the provider), and remove services you don't need.",
		References:  []string{"https://www.kvkk.gov.tr/Icerik/7938/Standart-Sozlesmeler-ve-Baglayici-Sirket-Kurallarina-Iliskin-Dokumanlar-Hakkinda-Kamuoyu-Duyurusu"},
	}
	ruleImpressum = scanner.Rule{
		ID: "legal.impressum-missing", Title: "No Impressum (legal notice)", Severity: scanner.SeverityMedium,
		Description: "German-language and German/Austrian business sites must have an Impressum that is easy to find and always reachable (§ 5 Digitale-Dienste-Gesetz since May 2024, formerly § 5 TMG; Austria: ECG and MedienG). A missing Impressum is a common reason for costly cease-and-desist letters (Abmahnungen).",
		Remediation: "Add an \"Impressum\" page (name, address, contact, register entry, VAT ID) linked from every page.",
		References:  []string{"https://www.gesetze-im-internet.de/ddg/__5.html"},
	}
	ruleAccessibilityStatement = scanner.Rule{
		ID: "legal.accessibility-statement", Title: "No accessibility statement", Severity: scanner.SeverityInfo,
		Description: "Since 28 June 2025 the European Accessibility Act requires e-commerce and many other consumer services in the EU to meet accessibility requirements and to publish information on how they do (typically an accessibility statement). Microenterprises providing services are exempt.",
		Remediation: "Publish an accessibility statement (conformance level, known limitations, contact for feedback) and link it in the footer.",
	}
	ruleServerCountry = scanner.Rule{
		ID: "legal.server-country", Title: "Where the server is", Severity: scanner.SeverityInfo,
		Description: "The country and network of the web server's IP address. Hosting personal data outside Turkey (or the EU) counts as a transfer abroad under KVKK article 9 (GDPR chapter V) and must be covered and disclosed. Behind a CDN only the CDN's edge is visible.",
		Remediation: "Check that the hosting location is named in the privacy notice and covered by a transfer mechanism.",
	}
)

var (
	noticeLink     = regexp.MustCompile(`(?i)ayd[ıi]nlatma|kvkk|kişisel veri|kisisel veri|gizlilik|privacy|datenschutz|confidentialit|privacidad|privacit`)
	kvkkNoticeLink = regexp.MustCompile(`(?i)ayd[ıi]nlatma|kvkk`)
	cookieLink     = regexp.MustCompile(`(?i)[çc]erez|cookie`)
	termsLink      = regexp.MustCompile(`(?i)kullan[ıi]m (?:ko[şs]ul|[şs]art)|kullanim-kosul|uyelik-sozlesmesi|üyelik sözleşmesi|terms|conditions|agb|nutzungsbedingungen|cgu|cgv|condiciones|termini`)
	contactLink    = regexp.MustCompile(`(?i)ileti[şs]im|contact|kontakt`)
	distanceLink   = regexp.MustCompile(`(?i)mesafeli|mesafeli-satis`)
	preInfoLink    = regexp.MustCompile(`(?i)[öo]n bilgilendirme|on-bilgilendirme`)
	returnsLink    = regexp.MustCompile(`(?i)iade|cayma|de[ğg]i[şs]im|return|refund|withdrawal|widerruf|r[ée]tractation|desistimiento|recesso`)
	impressumLink  = regexp.MustCompile(`(?i)impressum|imprint|legal notice`)
	a11yStatement  = regexp.MustCompile(`(?i)eri[şs]ilebilirlik|accessibility|barrierefreiheit|accessibilit[ée]|accesibilidad|toegankelijkheid`)
	newsletterForm = regexp.MustCompile(`(?i)b[üu]lten|newsletter|abone ol|subscribe|kampanya|haberdar ol`)
	bundledConsent = regexp.MustCompile(`(?i)(?:ayd[ıi]nlatma|kvkk|gizlilik|ki[şs]isel veri)[^.]{0,120}(?:okudum|okudu[ğg]umu)[^.]{0,60}(?:kabul|onay)|(?:okudum|okudu[ğg]umu)[^.]{0,60}(?:kabul|onay)[^.]{0,120}(?:ayd[ıi]nlatma|kvkk)`)

	// KVKK article 10 and GDPR article 13 items, as text patterns.
	kvkkItems = []struct{ name, pattern string }{
		{"identity of the data controller (veri sorumlusu)", `veri sorumlusu`},
		{"purposes of processing", `ama[çc]`},
		{"recipients and why data is transferred to them", `aktar`},
		{"collection method and legal basis (hukuki sebep)", `hukuki (?:sebep|neden|dayanak)`},
		{"data subject rights under article 11", `11\.?\s*madde|madde\s*11|11 inci madde|haklar`},
	}
	gdprItems = []struct{ name, pattern string }{
		{"identity of the controller", `controller|who we are|wer wir sind|verantwortlich|responsable`},
		{"purposes", `purpose|zweck|finalit`},
		{"legal basis", `legal basis|lawful basis|legitimate interest|rechtsgrundlage|base l[ée]gale|base jur[íi]dica`},
		{"recipients", `recipient|third part|share|empf[äa]nger|destinataire`},
		{"retention period", `retain|retention|how long|stored for|speicherdauer|dur[ée]e de conservation|plazo de conservaci`},
		{"data subject rights", `right to (?:access|erasure|rectif|object|portab)|your rights|ihre rechte|vos droits|sus derechos`},
		{"right to complain to an authority", `supervisory authority|complaint|lodge|aufsichtsbeh[öo]rde|r[ée]clamation|cnil|autoridad de control`},
	}
	mersisPattern = regexp.MustCompile(`(?i)mersis[^0-9]{0,40}\d[\d\s-]{13,22}\d`)
	vknPattern    = regexp.MustCompile(`(?i)(?:vergi (?:kimlik )?(?:no|numaras[ıi])|vkn)[^0-9]{0,20}\d{10,11}`)
	tradeName     = regexp.MustCompile(`(?i)a\.\s?ş\.|anonim [şs]irketi|ltd\.?\s?[şs]ti|limited [şs]irketi|ticaret unvan`)
	addressWords  = regexp.MustCompile(`(?i)\badres|mahallesi|mah\.|caddesi|cad\.|sokak|sok\.|bulvar|blv\.|no\s?:`)
	kepPattern    = regexp.MustCompile(`(?i)\bkep\b|@[a-z0-9.-]*kep\.tr`)
	chamberWords  = regexp.MustCompile(`(?i)odas[ıi]|tobb|tesk`)
)

// Services that receive visitor data, with the country they are based in.
var dataRecipients = []struct{ domain, name, country string }{
	{"google-analytics.com", "Google Analytics", "US"}, {"googletagmanager.com", "Google Tag Manager", "US"},
	{"doubleclick.net", "Google Ads", "US"}, {"googlesyndication.com", "Google AdSense", "US"},
	{"googleadservices.com", "Google Ads", "US"}, {"fonts.googleapis.com", "Google Fonts", "US"},
	{"youtube.com", "YouTube", "US"}, {"facebook.net", "Meta", "US"}, {"facebook.com", "Meta", "US"},
	{"clarity.ms", "Microsoft Clarity", "US"}, {"bing.com", "Microsoft Ads", "US"}, {"hotjar.com", "Hotjar", "MT"},
	{"tiktok.com", "TikTok", "SG"}, {"linkedin.com", "LinkedIn", "US"}, {"licdn.com", "LinkedIn", "US"},
	{"twitter.com", "X", "US"}, {"ads-twitter.com", "X", "US"}, {"criteo.com", "Criteo", "FR"}, {"criteo.net", "Criteo", "FR"},
	{"yandex.ru", "Yandex", "RU"}, {"yandex.com", "Yandex", "RU"}, {"segment.com", "Segment", "US"}, {"mixpanel.com", "Mixpanel", "US"},
	{"cloudflareinsights.com", "Cloudflare Web Analytics", "US"}, {"intercom.io", "Intercom", "US"}, {"tawk.to", "tawk.to", "US"},
	{"zendesk.com", "Zendesk", "US"}, {"hubspot.com", "HubSpot", "US"}, {"hs-scripts.com", "HubSpot", "US"},
	{"sentry.io", "Sentry", "US"}, {"vimeo.com", "Vimeo", "US"}, {"stripe.com", "Stripe", "US"}, {"paypal.com", "PayPal", "US"},
}

// Cookie name prefixes and the provider a policy may name instead.
var cookieVendors = []struct{ prefix, vendor string }{
	{"_ga", "Google Analytics"}, {"_gid", "Google Analytics"}, {"_gat", "Google Analytics"}, {"_gcl", "Google"},
	{"_fbp", "Facebook"}, {"_fbc", "Facebook"}, {"_hj", "Hotjar"}, {"_clck", "Clarity"}, {"_clsk", "Clarity"},
	{"_ym", "Yandex"}, {"_ttp", "TikTok"}, {"_uet", "Microsoft"}, {"li_", "LinkedIn"}, {"bcookie", "LinkedIn"}, {"IDE", "Google"},
}

var euLanguages = setOf("de fr es it nl pt pl sv da fi el cs sk sl hu ro bg hr et lv lt ga mt lb")
var euTLDs = []string{".de", ".fr", ".es", ".it", ".nl", ".be", ".at", ".pt", ".pl", ".se", ".dk", ".fi", ".gr", ".cz", ".sk", ".si", ".hu", ".ro", ".bg", ".hr", ".ee", ".lv", ".lt", ".ie", ".lu", ".mt", ".cy", ".eu"}

type legalCheck struct{}

// Legal checks the pages for the legal information Turkish and EU law asks
// websites and online shops to show.
func Legal() scanner.Check { return legalCheck{} }

func (legalCheck) ID() string                 { return "legal" }
func (legalCheck) Name() string               { return "Legal compliance (KVKK, GDPR, e-commerce)" }
func (legalCheck) Category() scanner.Category { return scanner.CategoryPrivacy }
func (legalCheck) Description() string {
	return "Privacy notice contents (KVKK art. 10 / GDPR art. 13), notice-and-consent bundling (KVKK 2026/347), notices at forms, cookie policy vs cookies set, terms, Turkish shop duties (seller info, distance sales, returns), newsletter consent (İYS), transfers abroad, Impressum, EU accessibility statement, server country"
}
func (legalCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleNoticeIncomplete, ruleConsentBundled, ruleFormNotice, ruleCookiePolicy, ruleTermsMissing, ruleShopInfo,
		ruleDistanceSales, ruleNewsletterConsent, ruleTransfersAbroad, ruleImpressum, ruleAccessibilityStatement, ruleServerCountry}
}

// siteLocale describes which legal regime the site addresses.
type siteLocale struct {
	turkish, german, eu bool
	lang                string
}

func localeOf(host string, p *page) siteLocale {
	l := siteLocale{}
	if html := p.find("html"); len(html) > 0 {
		l.lang = strings.ToLower(strings.SplitN(html[0].attr("lang"), "-", 2)[0])
	}
	l.turkish = l.lang == "tr" || strings.HasSuffix(host, ".tr")
	l.german = l.lang == "de" || strings.HasSuffix(host, ".de") || strings.HasSuffix(host, ".at")
	l.eu = euLanguages[l.lang]
	for _, tld := range euTLDs {
		l.eu = l.eu || strings.HasSuffix(host, tld)
	}
	return l
}

func (legalCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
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
	host := strings.ToLower(t.URL.Hostname())
	start := s.pages[0].page
	loc := localeOf(host, start)
	shop := len(shopPages(s)) > 0
	total := len(s.pages)
	var findings []scanner.Finding
	add := func(f scanner.Finding, ok bool) {
		if ok {
			findings = append(findings, f)
		}
	}

	// Privacy notice contents. Prefer the KVKK notice on Turkish sites.
	noticeText := ""
	noticeURL, _ := findLink(s, noticeLink, func(href, text string) int {
		if loc.turkish && kvkkNoticeLink.MatchString(href+" "+text) {
			return 2
		}
		return 1
	})
	if noticeURL != "" {
		if txt, ok := linkedText(ctx, t, s, noticeURL); ok {
			noticeText = txt
			add(noticeIncomplete(noticeURL, txt, loc))
		}
	}

	add(consentBundled(t, s, total))
	add(formsWithoutNotice(t, s, total))
	add(cookiePolicyIncomplete(ctx, t, s, main, noticeText))

	if u, _ := findLink(s, termsLink, nil); u == "" {
		f := scanner.NewFinding(ruleTermsMissing, main.URL, fmt.Sprintf("no terms of use or sale linked on %d crawled page(s)", total), "")
		if !shop {
			f.Severity = scanner.SeverityInfo
		}
		findings = append(findings, f)
	}
	if shop {
		if loc.turkish {
			add(shopInfo(ctx, t, s, main.URL))
		}
		add(distanceSales(t, s, loc, main.URL))
	}
	add(newsletterWithoutConsent(t, s, total))
	if loc.turkish {
		add(transfersAbroad(t, s, main.URL))
	}
	if loc.german {
		if u, _ := findLink(s, impressumLink, nil); u == "" {
			findings = append(findings, scanner.NewFinding(ruleImpressum, main.URL, fmt.Sprintf("no Impressum link on %d crawled page(s)", total), ""))
		}
	}
	if loc.eu && shop {
		if u, _ := findLink(s, a11yStatement, nil); u == "" {
			findings = append(findings, scanner.NewFinding(ruleAccessibilityStatement, main.URL, "no accessibility statement linked (European Accessibility Act, e-commerce)", ""))
		}
	}
	add(serverCountry(ctx, t, main))
	return findings, ctx.Err()
}

// findLink returns the best-scoring link on the crawled pages whose address
// or text matches re (the start page first).
func findLink(s *site, re *regexp.Regexp, score func(href, text string) int) (string, string) {
	best, bestText, bestScore := "", "", 0
	for _, sp := range s.pages {
		for _, a := range sp.page.anchors {
			href := a.attrs["href"]
			text := strings.Join(strings.Fields(anyTagPattern.ReplaceAllString(a.inner, " ")), " ")
			if !re.MatchString(href) && !re.MatchString(text) {
				continue
			}
			u, ok := sp.page.resolve(href)
			if !ok || (u.Scheme != "http" && u.Scheme != "https") {
				continue
			}
			sc := 1
			if score != nil {
				sc = score(href, text)
			}
			if sc > bestScore {
				best, bestText, bestScore = u.String(), text, sc
			}
		}
		if best != "" && score == nil {
			break
		}
	}
	return best, bestText
}

// linkedText returns the visible text of a linked page: from the crawl if it
// was crawled, otherwise fetched (PDFs are not read).
func linkedText(ctx context.Context, t *scanner.Target, s *site, raw string) (string, bool) {
	want := normalizeURL(mustURL(raw))
	for _, sp := range s.pages {
		if sp.url == want || normalizeURL(mustURL(sp.resp.URL)) == want {
			return sp.page.text(), true
		}
	}
	status, ctype, body, err := fetchAnyHost(ctx, t, raw, pageMaxBody)
	if err != nil || status != 200 || strings.Contains(ctype, "pdf") || strings.HasSuffix(strings.ToLower(mustURL(raw).Path), ".pdf") {
		return "", false
	}
	return parsePage(raw, body).text(), true
}

func noticeIncomplete(noticeURL, text string, loc siteLocale) (scanner.Finding, bool) {
	lower := strings.ToLower(text)
	if len(strings.Fields(lower)) < 80 {
		return scanner.Finding{}, false // a stub or a cookie banner page, not judged
	}
	items := gdprItems
	law := "GDPR art. 13"
	if loc.turkish || strings.Contains(lower, "veri sorumlusu") || strings.Contains(lower, "kişisel veri") {
		items, law = kvkkItems, "KVKK md. 10"
	}
	var missing []string
	for _, it := range items {
		if !regexp.MustCompile(`(?i)` + it.pattern).MatchString(lower) {
			missing = append(missing, it.name)
		}
	}
	if len(missing) == 0 {
		return scanner.Finding{}, false
	}
	return scanner.NewFinding(ruleNoticeIncomplete, noticeURL, fmt.Sprintf("%s: %s mentions no %s", law, shortURL(noticeURL), strings.Join(missing, ", ")), ""), true
}

func consentBundled(t *scanner.Target, s *site, total int) (scanner.Finding, bool) {
	var pages, examples []string
	for _, sp := range s.pages {
		for _, form := range formBlocks(sp.page) {
			if !strings.Contains(strings.ToLower(form.inner), "checkbox") {
				continue
			}
			text := strings.Join(strings.Fields(anyTagPattern.ReplaceAllString(form.inner, " ")), " ")
			if m := bundledConsent.FindString(text); m != "" {
				pages = appendOnce(pages, sp.resp.URL)
				examples = appendOnce(examples, fmt.Sprintf("%q", truncateRunes(m, 90)))
			}
		}
	}
	if len(pages) == 0 {
		return scanner.Finding{}, false
	}
	return siteFinding(ruleConsentBundled, t, pages, fmt.Sprintf("%s on %s", joinLimited(examples, 2), pageList(pages, total)), ""), true
}

func formsWithoutNotice(t *scanner.Target, s *site, total int) (scanner.Finding, bool) {
	var pages []string
	for _, sp := range s.pages {
		for _, form := range formBlocks(sp.page) {
			fp := parsePage(sp.resp.URL, []byte("<form>"+form.inner+"</form>"))
			pw, personal := personalFields(fp)
			if !personal || (pw && !strings.Contains(strings.ToLower(form.inner), "email")) {
				continue // no personal data, or a login form
			}
			if !noticeLink.MatchString(form.inner) {
				pages = appendOnce(pages, sp.resp.URL)
			}
		}
	}
	if len(pages) == 0 {
		return scanner.Finding{}, false
	}
	return siteFinding(ruleFormNotice, t, pages, "forms asking for personal data without a link to the privacy notice on "+pageList(pages, total), ""), true
}

func cookiePolicyIncomplete(ctx context.Context, t *scanner.Target, s *site, main *scanner.Response, noticeText string) (scanner.Finding, bool) {
	var names []string
	add := func(name string) {
		if trackingCookie.MatchString(name) {
			names = appendOnce(names, name)
		}
	}
	for _, c := range main.Cookies {
		add(c.Name)
	}
	for _, sp := range s.pages {
		if sp.rendered != nil {
			for _, c := range sp.rendered.Cookies {
				add(c.Name)
			}
		}
	}
	if len(names) == 0 {
		return scanner.Finding{}, false
	}
	policy := strings.ToLower(noticeText)
	if u, _ := findLink(s, cookieLink, nil); u != "" {
		if txt, ok := linkedText(ctx, t, s, u); ok {
			policy += " " + strings.ToLower(txt)
		}
	}
	var missing []string
	for _, n := range names {
		mentioned := strings.Contains(policy, strings.ToLower(n))
		for _, v := range cookieVendors {
			if strings.HasPrefix(n, v.prefix) && strings.Contains(policy, strings.ToLower(v.vendor)) {
				mentioned = true
			}
		}
		if !mentioned {
			missing = append(missing, n)
		}
	}
	if len(missing) == 0 {
		return scanner.Finding{}, false
	}
	ev := "not mentioned by name or provider: " + strings.Join(missing, ", ")
	if strings.TrimSpace(policy) == "" {
		ev = "no cookie policy or privacy notice text found, but the site sets " + strings.Join(missing, ", ")
	}
	return scanner.NewFinding(ruleCookiePolicy, main.URL, ev, ""), true
}

func shopInfo(ctx context.Context, t *scanner.Target, s *site, pageURL string) (scanner.Finding, bool) {
	// Article 5: under "İletişim", reachable directly from the home page.
	var contactURL string
	for _, a := range s.pages[0].page.anchors {
		text := anyTagPattern.ReplaceAllString(a.inner, " ")
		if contactLink.MatchString(a.attrs["href"]) || contactLink.MatchString(text) {
			if u, ok := s.pages[0].page.resolve(a.attrs["href"]); ok {
				contactURL = u.String()
				break
			}
		}
	}
	text := s.pages[0].page.text() // footers often carry the details too
	if contactURL != "" {
		if txt, ok := linkedText(ctx, t, s, contactURL); ok {
			text += " " + txt
		}
	}
	var missing []string
	if contactURL == "" {
		missing = append(missing, "an \"İletişim\" link on the home page")
	}
	if !mersisPattern.MatchString(text) && !vknPattern.MatchString(text) {
		missing = append(missing, "MERSİS number (or tax ID for sole traders)")
	}
	if !tradeName.MatchString(text) && !vknPattern.MatchString(text) {
		missing = append(missing, "trade name")
	}
	if !addressWords.MatchString(text) {
		missing = append(missing, "head office address")
	}
	if !kepPattern.MatchString(text) {
		missing = append(missing, "KEP address")
	}
	if !emailPattern.MatchString(text) {
		missing = append(missing, "e-mail")
	}
	if !phonePattern.MatchString(text) {
		missing = append(missing, "phone")
	}
	if !chamberWords.MatchString(text) {
		missing = append(missing, "professional chamber (meslek odası)")
	}
	if len(missing) == 0 {
		return scanner.Finding{}, false
	}
	where := "the home page"
	if contactURL != "" {
		where += " and " + shortURL(contactURL)
	}
	return scanner.NewFinding(ruleShopInfo, pageURL, "not found on "+where+": "+strings.Join(missing, ", "), ""), true
}

func distanceSales(t *scanner.Target, s *site, loc siteLocale, pageURL string) (scanner.Finding, bool) {
	var missing []string
	if loc.turkish {
		if u, _ := findLink(s, distanceLink, nil); u == "" {
			missing = append(missing, "mesafeli satış sözleşmesi")
		}
		if u, _ := findLink(s, preInfoLink, nil); u == "" {
			missing = append(missing, "ön bilgilendirme formu")
		}
	}
	if u, _ := findLink(s, returnsLink, nil); u == "" {
		missing = append(missing, "returns / withdrawal (iade, cayma) information")
	}
	if len(missing) == 0 {
		return scanner.Finding{}, false
	}
	return scanner.NewFinding(ruleDistanceSales, pageURL, "no link to "+strings.Join(missing, ", "), ""), true
}

func newsletterWithoutConsent(t *scanner.Target, s *site, total int) (scanner.Finding, bool) {
	var pages []string
	for _, sp := range s.pages {
		for _, form := range formBlocks(sp.page) {
			inner := strings.ToLower(form.inner)
			text := anyTagPattern.ReplaceAllString(form.inner, " ")
			if !newsletterForm.MatchString(text+" "+form.attrs["action"]+" "+form.attrs["class"]+" "+form.attrs["id"]) || !strings.Contains(inner, "email") || strings.Contains(inner, "password") {
				continue
			}
			if !strings.Contains(inner, "checkbox") {
				pages = appendOnce(pages, sp.resp.URL)
			}
		}
	}
	if len(pages) == 0 {
		return scanner.Finding{}, false
	}
	return siteFinding(ruleNewsletterConsent, t, pages, "newsletter sign-up without a consent checkbox on "+pageList(pages, total), ""), true
}

func transfersAbroad(t *scanner.Target, s *site, pageURL string) (scanner.Finding, bool) {
	found := map[string]string{}
	for _, sp := range s.pages {
		text := sp.page.raw + requestURLs(sp)
		for _, r := range dataRecipients {
			if strings.Contains(text, r.domain) {
				found[r.name] = r.country
			}
		}
	}
	if len(found) == 0 {
		return scanner.Finding{}, false
	}
	names := make([]string, 0, len(found))
	for n, c := range found {
		names = append(names, n+" ("+c+")")
	}
	slices.Sort(names)
	return scanner.NewFinding(ruleTransfersAbroad, pageURL, strings.Join(names, ", "), ""), true
}
