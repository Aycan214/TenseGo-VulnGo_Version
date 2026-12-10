package checks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/version"
)

var (
	ruleExternalLinks = scanner.Rule{
		ID: "content.external-broken-links", Title: "Links to other sites are broken", Severity: scanner.SeverityLow,
		Description: "Links to other websites return 404/410, a server error, or point to a domain that no longer exists. Broken outbound links frustrate visitors and look neglected.",
		Remediation: "Update or remove the links listed in the evidence.",
	}
	ruleDefaultTitle = scanner.Rule{
		ID: "content.default-title", Title: "Starter template text left on the site", Severity: scanner.SeverityMedium,
		Description: "A page still carries the default title, description or icon of a starter template or web server (\"Create Next App\", \"Vite + React\", \"React App\", \"Just another WordPress site\", \"Welcome to nginx!\"). It shows up in browser tabs, search results and link previews and looks unfinished.",
		Remediation: "Set your own title, meta description and favicon (Next.js: `metadata` in the root layout; Vite/CRA: `index.html` and `public/`; WordPress: Settings → General → Tagline).",
	}
	ruleTestContent = scanner.Rule{
		ID: "content.test-content", Title: "Test or dummy content on the site", Severity: scanner.SeverityLow,
		Description: "Pages contain text that looks like test data or notes left in during development (\"test product\", \"deneme ürünü\", \"asdf\", \"TODO:\").",
		Remediation: "Remove test products, pages and developer notes before launch, and check the database for seed data.",
	}
	ruleCopyrightYear = scanner.Rule{
		ID: "content.copyright-year", Title: "Copyright year looks outdated", Severity: scanner.SeverityInfo,
		Description: "The newest copyright year on the site is in the past, which makes the site look unmaintained.",
		Remediation: "Print the current year automatically, e.g. `© 2019–{current year}`.",
	}
	ruleContactMissing = scanner.Rule{
		ID: "content.contact-missing", Title: "No contact information found", Severity: scanner.SeverityInfo,
		Description: "None of the crawled pages shows an email address, phone number or contact page. Visitors who want to ask something or buy have no way to reach you; online shops are legally required to show the seller's contact details in most countries (in Turkey and the EU among them).",
		Remediation: "Add a contact page linked from the footer with an email address, phone number and (for shops) the company's legal name and address.",
	}
)

var (
	defaultTitles       = setOf("create_next_app vite_app vite_+_react vite_+_react_+_ts vite_+_vue vite_+_vue_+_ts vite_+_svelte vite_+_svelte_+_ts vite_+_preact vite_+_lit vite_+_solid react_app svelte_app sveltekit_app nuxt nuxt_app new_remix_app astro angular my_app untitled untitled_document document gatsby_default_starter welcome_to_nginx! it_works! iis_windows_server test_page_for_the_apache_http_server apache2_ubuntu_default_page:_it_works apache2_debian_default_page:_it_works home_page_-_my_asp.net_application the_install_worked_successfully!_congratulations!")
	defaultTitleParts   = []string{"just another wordpress site", "bir başka wordpress sitesi", "başka bir wordpress sitesi"}
	defaultDescriptions = setOf("generated_by_create_next_app web_site_created_using_create-react-app")

	testContentPattern = regexp.MustCompile(`(?i)(?:^|[^\pL])(test (?:product|ürün|ürünü|page|sayfa|sayfası|user|kullanıcı|item)|deneme (?:ürün|ürünü|sayfa|sayfası|yazı|yazısı|metni)|ürün adı|product (?:name|title) here|sample (?:product|text|page)|dummy (?:text|product|content)|asdf+|qwerty|placeholder text|your (?:text|content) here|buraya (?:metin|yazı)|fixme|todo:)(?:$|[^\pL])`)
	copyrightPattern   = regexp.MustCompile(`(?i)(?:©|\(c\)|copyright)\s*(?:\d{4}\s*[-–—]\s*)?((?:19|20)\d{2})`)
	emailPattern       = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	phonePattern       = regexp.MustCompile(`\+?\d[\d\s().-]{8,}\d`)
	contactLinkPattern = regexp.MustCompile(`(?i)contact|iletişim|iletisim|kontakt|bize ulaş|bize ulas|impressum|about-us|hakkimizda|hakkımızda`)
	maxExternalLinks   = 40
)

type contentCheck struct{}

// Content looks for content left unfinished: starter template text, test
// data, outdated copyright, missing contact details and dead outbound links.
func Content() scanner.Check { return contentCheck{} }

func (contentCheck) ID() string                 { return "content" }
func (contentCheck) Name() string               { return "Unfinished content" }
func (contentCheck) Category() scanner.Category { return scanner.CategoryQuality }
func (contentCheck) Description() string {
	return "Starter template titles and icons, test or dummy content, outdated copyright year, missing contact details, broken links to other sites"
}
func (contentCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleDefaultTitle, ruleTestContent, ruleCopyrightYear, ruleContactMissing, ruleExternalLinks, rulePaymentTestMode, ruleFormSpam}
}

func (contentCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	_, p, err := mainPage(ctx, t)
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
	key := func(v string) string { return strings.ToLower(strings.Join(strings.Fields(v), "_")) }
	var findings []scanner.Finding

	var defaults, defaultPages, tests, testPages []string
	newestYear := 0
	yearPage := ""
	contact := false
	for _, sp := range s.pages {
		pg := sp.page
		title := strings.TrimSpace(pg.title)
		lt := strings.ToLower(title)
		if defaultTitles[key(title)] {
			defaults = appendOnce(defaults, fmt.Sprintf("title %q on %s", title, shortURL(sp.resp.URL)))
			defaultPages = appendOnce(defaultPages, sp.resp.URL)
		}
		for _, part := range defaultTitleParts {
			if strings.Contains(lt, part) {
				defaults = appendOnce(defaults, fmt.Sprintf("title %q on %s", title, shortURL(sp.resp.URL)))
				defaultPages = appendOnce(defaultPages, sp.resp.URL)
			}
		}
		if d, ok := pg.meta("description"); ok && defaultDescriptions[key(d)] {
			defaults = appendOnce(defaults, fmt.Sprintf("description %q", strings.TrimSpace(d)))
			defaultPages = appendOnce(defaultPages, sp.resp.URL)
		}
		for _, icon := range pg.linkRel("icon") {
			if strings.HasSuffix(strings.ToLower(icon.attr("href")), "vite.svg") {
				defaults = appendOnce(defaults, "the Vite logo as favicon ("+icon.attr("href")+")")
				defaultPages = appendOnce(defaultPages, sp.resp.URL)
			}
		}

		text := pg.text()
		if m := testContentPattern.FindStringSubmatch(text); m != nil {
			tests = append(tests, fmt.Sprintf("%q on %s", strings.TrimSpace(m[1]), shortURL(sp.resp.URL)))
			testPages = append(testPages, sp.resp.URL)
		}
		for _, m := range copyrightPattern.FindAllStringSubmatch(text, -1) {
			if y, _ := strconv.Atoi(m[1]); y > newestYear {
				newestYear, yearPage = y, sp.resp.URL
			}
		}
		if !contact {
			contact = hasContact(pg, text)
		}
	}
	if len(defaults) > 0 {
		findings = append(findings, siteFinding(ruleDefaultTitle, t, defaultPages, joinLimited(defaults, 4), ""))
	}
	if len(tests) > 0 {
		findings = append(findings, siteFinding(ruleTestContent, t, testPages, fmt.Sprintf("%d page(s): %s", len(tests), joinLimited(tests, 4)), ""))
	}
	if year := now().Year(); newestYear > 0 && newestYear < year {
		findings = append(findings, scanner.NewFinding(ruleCopyrightYear, yearPage, fmt.Sprintf("newest copyright year is %d (it is %d)", newestYear, year), ""))
	}
	if !contact {
		f := siteFinding(ruleContactMissing, t, nil, fmt.Sprintf("no email address, phone number or contact page link on %d crawled page(s)", total), "")
		if len(shopPages(s)) > 0 {
			f.Severity = scanner.SeverityMedium
			f.Evidence += "; the site sells online, where seller contact details are a legal requirement"
		}
		findings = append(findings, f)
	}
	if f, ok := externalLinks(ctx, t, s, total); ok {
		findings = append(findings, f)
	}
	if f, ok := paymentTestMode(ctx, t, s); ok {
		findings = append(findings, f)
	}
	if f, ok := formsWithoutSpamProtection(t, s, total); ok {
		findings = append(findings, f)
	}
	return findings, ctx.Err()
}

func hasContact(p *page, text string) bool {
	for _, a := range p.anchors {
		href := strings.ToLower(a.attrs["href"])
		if strings.HasPrefix(href, "mailto:") || strings.HasPrefix(href, "tel:") || contactLinkPattern.MatchString(href) ||
			contactLinkPattern.MatchString(anyTagPattern.ReplaceAllString(a.inner, " ")) {
			return true
		}
	}
	return emailPattern.MatchString(text) || phonePattern.MatchString(text)
}

// externalLinks checks links to other sites with a separate client (never
// with the user's -H headers). Sites that block bots (401/403/405/429/999)
// count as unknown, not broken.
func externalLinks(ctx context.Context, t *scanner.Target, s *site, total int) (scanner.Finding, bool) {
	from := map[string]string{}
	var links []string
	for _, sp := range s.pages {
		for _, u := range sp.page.refs("a", "href") {
			if (u.Scheme != "http" && u.Scheme != "https") || strings.EqualFold(u.Host, t.URL.Host) || sp.page.sameSite(u) {
				continue
			}
			l := stripFragment(u.String())
			if _, seen := from[l]; !seen && len(links) < maxExternalLinks {
				from[l] = sp.resp.URL
				links = append(links, l)
			}
		}
	}
	type result struct{ why string }
	results := make([]result, len(links))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, l := range links {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i].why = externalLinkProblem(ctx, l)
		}()
	}
	wg.Wait()
	var broken, pages []string
	for i, r := range results {
		if r.why == "" {
			continue
		}
		broken = append(broken, fmt.Sprintf("%s (%s, linked from %s)", links[i], r.why, shortURL(from[links[i]])))
		pages = appendOnce(pages, from[links[i]])
	}
	if len(broken) == 0 || ctx.Err() != nil {
		return scanner.Finding{}, false
	}
	slices.Sort(broken)
	return siteFinding(ruleExternalLinks, t, pages, fmt.Sprintf("%d of %d checked link(s) on %s: %s", len(broken), len(links), pageList(pages, total), joinLimited(broken, 4)), ""), true
}

func stripFragment(u string) string {
	if i := strings.IndexByte(u, '#'); i >= 0 {
		return u[:i]
	}
	return u
}

func externalLinkProblem(ctx context.Context, link string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "vulngo/"+version.String()+" (launch preflight scanner; link check)")
	resp, err := externalClient.Do(req)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return "domain does not exist"
		}
		return "" // timeouts and resets prove nothing
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode == 404 || resp.StatusCode == 410:
		return strconv.Itoa(resp.StatusCode)
	case resp.StatusCode >= 500:
		return strconv.Itoa(resp.StatusCode)
	}
	return ""
}
