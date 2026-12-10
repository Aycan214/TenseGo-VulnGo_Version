package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	_ "image/gif" // og:image size
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/version"
)

var (
	ruleJSONLDInvalid = scanner.Rule{
		ID: "markup.jsonld-invalid", Title: "Structured data cannot be parsed", Severity: scanner.SeverityMedium,
		Description: "A JSON-LD block is not valid JSON, so search engines ignore all of it: no rich results (prices, ratings, FAQs, breadcrumbs) for these pages.",
		Remediation: "Fix the JSON syntax (often a trailing comma, an unescaped quote or a template variable left empty) and test the page in Google's Rich Results Test.",
		References:  []string{"https://search.google.com/test/rich-results"},
	}
	ruleJSONLDIncomplete = scanner.Rule{
		ID: "markup.jsonld-incomplete", Title: "Structured data is missing required properties", Severity: scanner.SeverityLow,
		Description: "Structured data items lack properties that Google requires for rich results (for example a Product without a price, an Article without a headline), so they won't show up as rich results.",
		Remediation: "Add the missing properties listed in the evidence; Google's structured data documentation lists the required ones per type.",
		References:  []string{"https://developers.google.com/search/docs/appearance/structured-data/search-gallery"},
	}
	ruleJSONLDMissing = scanner.Rule{
		ID: "markup.jsonld-missing", Title: "No structured data", Severity: scanner.SeverityInfo,
		Description: "None of the crawled pages has structured data (JSON-LD or microdata). It tells search engines what the page is about and enables rich results: your logo and name, breadcrumbs, product prices and stock, FAQs, events.",
		Remediation: "Add JSON-LD: Organization and WebSite on the home page, Product on product pages, BreadcrumbList and Article where they fit.",
		References:  []string{"https://developers.google.com/search/docs/appearance/structured-data/intro-structured-data"},
	}
	ruleProductSchema = scanner.Rule{
		ID: "markup.product-schema-missing", Title: "Product pages without Product structured data", Severity: scanner.SeverityLow,
		Description: "Pages that sell something (price and buy button) have no Product structured data, so Google can't show price, availability and ratings in search results and Shopping.",
		Remediation: "Add Product JSON-LD with name, image, and offers (price, priceCurrency, availability). Most shop systems have a setting or plugin for it.",
		References:  []string{"https://developers.google.com/search/docs/appearance/structured-data/product"},
	}
	ruleHreflangInvalid = scanner.Rule{
		ID: "markup.hreflang-invalid", Title: "hreflang uses invalid language or region codes", Severity: scanner.SeverityMedium,
		Description: "hreflang values must be an ISO 639-1 language code with an optional ISO 3166-1 region (en, en-GB, tr-TR, es-419) or x-default. Invalid codes (en-UK, jp, turkish) are ignored, so visitors get the wrong language version.",
		Remediation: "Use codes like `en-GB` (not `en-UK`), `ja` (not `jp`), `tr` or `tr-TR`.",
		References:  []string{"https://developers.google.com/search/docs/specialty/international/localized-versions"},
	}
	ruleHreflangIncomplete = scanner.Rule{
		ID: "markup.hreflang-incomplete", Title: "hreflang links are not reciprocal", Severity: scanner.SeverityMedium,
		Description: "Language versions must link to each other (and to themselves). When page A names B as its German version but B does not link back to A, search engines ignore the pair.",
		Remediation: "Give every language version the same full set of hreflang links, including one to itself, plus an x-default.",
		References:  []string{"https://developers.google.com/search/docs/specialty/international/localized-versions"},
	}
	ruleHreflangMissing = scanner.Rule{
		ID: "markup.hreflang-missing", Title: "Multilingual site without hreflang", Severity: scanner.SeverityLow,
		Description: "The site has pages in several languages but no hreflang links, so search engines may show the wrong language version to visitors.",
		Remediation: "Add `<link rel=\"alternate\" hreflang=\"…\" href=\"…\">` for every language version of each page (or in the sitemap), plus `x-default`.",
		References:  []string{"https://developers.google.com/search/docs/specialty/international/localized-versions"},
	}
	ruleMultipleH1 = scanner.Rule{
		ID: "markup.multiple-h1", Title: "Pages with more than one h1", Severity: scanner.SeverityInfo,
		Description: "Several h1 headings on one page blur what the page is about for search engines and screen-reader users (it is valid HTML, but one main heading is clearer).",
		Remediation: "Keep one h1 with the page's main topic and use h2-h6 for sections.",
	}
	ruleTitleLength = scanner.Rule{
		ID: "markup.title-length", Title: "Titles that are too long or too short", Severity: scanner.SeverityLow,
		Description: "Google shows about 50-60 characters of a title; longer titles are cut off in search results, very short ones waste the most important ranking and click signal.",
		Remediation: "Write titles of roughly 30-60 characters: the page's topic first, the brand last.",
	}
	ruleDescriptionLength = scanner.Rule{
		ID: "markup.description-length", Title: "Meta descriptions that are too long or too short", Severity: scanner.SeverityInfo,
		Description: "Search results show about 150-160 characters of the meta description; longer ones are cut off, very short ones are often replaced by random page text.",
		Remediation: "Write descriptions of roughly 70-160 characters that summarise the page and invite the click.",
	}
	ruleTwitterCard = scanner.Rule{
		ID: "markup.twitter-card-missing", Title: "No twitter:card tag", Severity: scanner.SeverityInfo,
		Description: "Without `twitter:card`, links shared on X show a small or no preview even when Open Graph tags exist.",
		Remediation: "Add `<meta name=\"twitter:card\" content=\"summary_large_image\">`.",
	}
	ruleOGImage = scanner.Rule{
		ID: "markup.og-image-broken", Title: "Link preview image is broken or too small", Severity: scanner.SeverityMedium,
		Description: "The og:image of the start page cannot be loaded, is not an absolute URL, or is too small for large previews, so links shared on WhatsApp, LinkedIn, Facebook, Slack or X show no picture.",
		Remediation: "Use an absolute https:// URL to a 1200x630 JPEG or PNG under 5 MB that answers 200 without a login.",
		References:  []string{"https://ogp.me/"},
	}
	ruleAppIcons = scanner.Rule{
		ID: "markup.app-icons", Title: "Home-screen icon, manifest or theme colour missing", Severity: scanner.SeverityInfo,
		Description: "Phones use apple-touch-icon and the web app manifest when visitors add the site to their home screen or share it, and theme-color for the browser bar. Without them a blurry screenshot or letter is shown.",
		Remediation: "Add a 180x180 `apple-touch-icon`, a `manifest.webmanifest` with name and 192/512 px icons, and `<meta name=\"theme-color\">`.",
		References:  []string{"https://web.dev/articles/add-manifest"},
	}
	ruleManifestInvalid = scanner.Rule{
		ID: "markup.manifest-invalid", Title: "Web app manifest is broken or left at defaults", Severity: scanner.SeverityLow,
		Description: "The linked web app manifest cannot be loaded or parsed, lacks a name or the 192/512 px icons, or still carries a starter template's name.",
		Remediation: "Serve valid JSON with your app's `name`, `short_name`, `icons` (192 and 512 px), `start_url` and `display`.",
		References:  []string{"https://developer.mozilla.org/docs/Web/Manifest"},
	}
)

var (
	jsonLDPattern  = regexp.MustCompile(`(?is)<script[^>]*type\s*=\s*["']?application/ld\+json["']?[^>]*>(.*?)</script\s*>`)
	microdataAttr  = regexp.MustCompile(`(?i)\sitemscope[\s>=]`)
	hreflangLang   = regexp.MustCompile(`^([a-zA-Z]{2})(?:-([a-zA-Z]{4}))?(?:-([a-zA-Z]{2}|\d{3}))?$`)
	pathLangPrefix = regexp.MustCompile(`^/([a-z]{2})(?:[-_][a-z]{2})?(?:/|$)`)
)

// ISO 639-1 language codes and ISO 3166-1 alpha-2 region codes, for hreflang.
var (
	iso639  = setOf("aa ab ae af ak am an ar as av ay az ba be bg bh bi bm bn bo br bs ca ce ch co cr cs cu cv cy da de dv dz ee el en eo es et eu fa ff fi fj fo fr fy ga gd gl gn gu gv ha he hi ho hr ht hu hy hz ia id ie ig ii ik io is it iu ja jv ka kg ki kj kk kl km kn ko kr ks ku kv kw ky la lb lg li ln lo lt lu lv mg mh mi mk ml mn mr ms mt my na nb nd ne ng nl nn no nr nv ny oc oj om or os pa pi pl ps pt qu rm rn ro ru rw sa sc sd se sg si sk sl sm sn so sq sr ss st su sv sw ta te tg th ti tk tl tn to tr ts tt tw ty ug uk ur uz ve vi vo wa wo xh yi yo za zh zu")
	iso3166 = setOf("ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw")
)

func setOf(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

func validHreflang(code string) bool {
	if strings.EqualFold(code, "x-default") {
		return true
	}
	m := hreflangLang.FindStringSubmatch(code)
	if m == nil || !iso639[strings.ToLower(m[1])] {
		return false
	}
	return m[3] == "" || len(m[3]) == 3 || iso3166[strings.ToLower(m[3])]
}

// requiredProps lists properties Google needs for rich results, per type.
// "a|b" means either property is enough.
var requiredProps = map[string][]string{
	"Product":      {"name", "offers|review|aggregateRating"},
	"Offer":        {"price|priceSpecification", "priceCurrency|priceSpecification"},
	"Organization": {"name"},
	"Article":      {"headline"}, "NewsArticle": {"headline"}, "BlogPosting": {"headline"},
	"BreadcrumbList": {"itemListElement"},
	"FAQPage":        {"mainEntity"},
	"Event":          {"name", "startDate", "location"},
	"Recipe":         {"name", "image"},
	"JobPosting":     {"title", "description", "datePosted", "hiringOrganization"},
	"VideoObject":    {"name", "thumbnailUrl", "uploadDate"},
	"LocalBusiness":  {"name", "address"},
}

var localBusinessTypes = setOf("LocalBusiness Restaurant Store CafeOrCoffeeShop Bakery BarOrPub Dentist Physician HealthAndBeautyBusiness AutoRepair LegalService RealEstateAgent Hotel LodgingBusiness ClothingStore ElectronicsStore FurnitureStore GroceryStore HomeAndConstructionBusiness ProfessionalService")

type markupCheck struct{}

// Markup checks structured data, hreflang, headings, title and description
// lengths, link previews and home-screen icons.
func Markup() scanner.Check { return markupCheck{} }

func (markupCheck) ID() string                 { return "markup" }
func (markupCheck) Name() string               { return "Structured data, languages & previews" }
func (markupCheck) Category() scanner.Category { return scanner.CategorySEO }
func (markupCheck) Description() string {
	return "JSON-LD validity and required properties, Product data on shop pages, hreflang codes and reciprocity, multiple h1, title/description length, twitter:card, og:image, icons and manifest"
}
func (markupCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleJSONLDInvalid, ruleJSONLDIncomplete, ruleJSONLDMissing, ruleProductSchema, ruleHreflangInvalid,
		ruleHreflangIncomplete, ruleHreflangMissing, ruleMultipleH1, ruleTitleLength, ruleDescriptionLength, ruleTwitterCard,
		ruleOGImage, ruleAppIcons, ruleManifestInvalid}
}

func (markupCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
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
	var findings []scanner.Finding
	findings = append(findings, structuredData(t, s)...)
	findings = append(findings, hreflang(t, s)...)
	findings = append(findings, headingsAndLengths(t, s)...)
	findings = append(findings, previews(ctx, t, main.URL, p)...)
	return findings, ctx.Err()
}

// --- Structured data ---------------------------------------------------------

func structuredData(t *scanner.Target, s *site) []scanner.Finding {
	total := len(s.pages)
	var invalid, incomplete, invalidPages, incompletePages []string
	types := map[string]bool{}
	foundData := false
	for _, sp := range s.pages {
		raw := sp.page.raw
		if microdataAttr.MatchString(raw) {
			foundData = true
		}
		for _, m := range jsonLDPattern.FindAllStringSubmatch(raw, 10) {
			foundData = true
			var doc any
			if err := json.Unmarshal([]byte(strings.TrimSpace(m[1])), &doc); err != nil {
				invalid = appendOnce(invalid, fmt.Sprintf("%s (%s)", shortURL(sp.resp.URL), truncateRunes(err.Error(), 60)))
				invalidPages = appendOnce(invalidPages, sp.resp.URL)
				continue
			}
			for _, item := range schemaItems(doc) {
				for _, typ := range schemaTypes(item) {
					types[typ] = true
					req := requiredProps[typ]
					if req == nil && localBusinessTypes[typ] {
						req = requiredProps["LocalBusiness"]
					}
					if missing := missingProps(item, req); len(missing) > 0 {
						incomplete = appendOnce(incomplete, fmt.Sprintf("%s on %s lacks %s", typ, shortURL(sp.resp.URL), strings.Join(missing, ", ")))
						incompletePages = appendOnce(incompletePages, sp.resp.URL)
					}
				}
			}
		}
	}
	var findings []scanner.Finding
	if len(invalid) > 0 {
		findings = append(findings, siteFinding(ruleJSONLDInvalid, t, invalidPages, fmt.Sprintf("%d JSON-LD block(s) are not valid JSON: %s", len(invalid), joinLimited(invalid, 3)), ""))
	}
	if len(incomplete) > 0 {
		findings = append(findings, siteFinding(ruleJSONLDIncomplete, t, incompletePages, joinLimited(incomplete, 4), ""))
	}
	if shops := shopPages(s); len(shops) > 0 && !types["Product"] && !types["ProductGroup"] {
		var pages []string
		for _, sp := range shops {
			pages = append(pages, sp.resp.URL)
		}
		findings = append(findings, siteFinding(ruleProductSchema, t, pages, "no Product structured data on "+pageList(pages, total)+", which show prices and a buy button", ""))
	} else if !foundData && total > 0 {
		findings = append(findings, siteFinding(ruleJSONLDMissing, t, nil, fmt.Sprintf("no JSON-LD or microdata on %d crawled page(s)", total), ""))
	}
	return findings
}

// schemaItems flattens a JSON-LD document (objects, arrays, @graph) into the
// typed items it contains, nested ones included.
func schemaItems(doc any) []map[string]any {
	var out []map[string]any
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 6 {
			return
		}
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				walk(e, depth+1)
			}
		case map[string]any:
			if _, ok := x["@type"]; ok {
				out = append(out, x)
			}
			for k, e := range x {
				if k != "@context" {
					walk(e, depth+1)
				}
			}
		}
	}
	walk(doc, 0)
	return out
}

func schemaTypes(item map[string]any) []string {
	switch v := item["@type"].(type) {
	case string:
		return []string{strings.TrimPrefix(v, "schema:")}
	case []any:
		var out []string
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, strings.TrimPrefix(s, "schema:"))
			}
		}
		return out
	}
	return nil
}

func missingProps(item map[string]any, required []string) []string {
	var missing []string
	for _, req := range required {
		found := false
		for _, alt := range strings.Split(req, "|") {
			if v, ok := item[alt]; ok && !emptyValue(v) {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, strings.ReplaceAll(req, "|", " or "))
		}
	}
	return missing
}

func emptyValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(x) == ""
	case []any:
		return len(x) == 0
	}
	return false
}

// --- hreflang -----------------------------------------------------------------

func hreflang(t *scanner.Target, s *site) []scanner.Finding {
	type alt struct{ lang, url string }
	alts := map[string][]alt{} // page URL -> alternates
	byURL := map[string]bool{}
	var invalid []string
	var invalidPages []string
	langs := map[string]bool{}
	prefixes := map[string]bool{}
	for _, sp := range s.pages {
		pageURL := normalizeURL(mustURL(sp.resp.URL))
		byURL[pageURL] = true
		if html := sp.page.find("html"); len(html) > 0 {
			if l := strings.ToLower(strings.SplitN(html[0].attr("lang"), "-", 2)[0]); iso639[l] {
				langs[l] = true
			}
		}
		if m := pathLangPrefix.FindStringSubmatch(mustURL(sp.resp.URL).Path); m != nil && iso639[m[1]] {
			prefixes[m[1]] = true
		}
		for _, l := range sp.page.linkRel("alternate") {
			code := strings.TrimSpace(l.attr("hreflang"))
			if code == "" {
				continue
			}
			u, ok := sp.page.resolve(l.attr("href"))
			if !ok {
				continue
			}
			if !validHreflang(code) {
				invalid = appendOnce(invalid, fmt.Sprintf("%q on %s", code, shortURL(sp.resp.URL)))
				invalidPages = appendOnce(invalidPages, sp.resp.URL)
			}
			alts[pageURL] = append(alts[pageURL], alt{strings.ToLower(code), normalizeURL(u)})
		}
	}
	var findings []scanner.Finding
	if len(invalid) > 0 {
		findings = append(findings, siteFinding(ruleHreflangInvalid, t, invalidPages, fmt.Sprintf("%d invalid hreflang value(s): %s", len(invalid), joinLimited(invalid, 4)), ""))
	}
	if len(alts) == 0 {
		if len(langs) > 1 || len(prefixes) > 1 {
			var seen []string
			for l := range langs {
				seen = append(seen, l)
			}
			for l := range prefixes {
				seen = appendOnce(seen, l)
			}
			slices.Sort(seen)
			findings = append(findings, siteFinding(ruleHreflangMissing, t, nil, "pages in "+strings.Join(seen, ", ")+" but no hreflang links", ""))
		}
		return findings
	}
	var problems, pages []string
	returnMissing := false
	keys := make([]string, 0, len(alts))
	for k := range alts {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, page := range keys {
		list := alts[page]
		self := false
		for _, a := range list {
			if a.url == page {
				self = true
				continue
			}
			// Reciprocity can only be checked for crawled pages.
			if back, crawled := alts[a.url]; crawled || byURL[a.url] {
				ok := false
				for _, b := range back {
					if b.url == page {
						ok = true
					}
				}
				if !ok {
					returnMissing = true
					problems = append(problems, fmt.Sprintf("%s → %s (%s) has no link back", shortURL(page), shortURL(a.url), a.lang))
					pages = appendOnce(pages, page)
				}
			}
		}
		if !self {
			problems = append(problems, shortURL(page)+" does not list itself")
			pages = appendOnce(pages, page)
		}
	}
	if len(problems) > 0 {
		f := siteFinding(ruleHreflangIncomplete, t, pages, joinLimited(problems, 4), "")
		if !returnMissing {
			f.Severity = scanner.SeverityLow
		}
		findings = append(findings, f)
	}
	return findings
}

// --- Headings and lengths ---------------------------------------------------------

func headingsAndLengths(t *scanner.Target, s *site) []scanner.Finding {
	total := len(s.pages)
	var multi, longT, shortT, badDesc []string
	var multiPages, titlePages, descPages []string
	for _, sp := range s.pages {
		if n := len(sp.page.find("h1")); n > 1 {
			multi = append(multi, fmt.Sprintf("%s (%d)", shortURL(sp.resp.URL), n))
			multiPages = append(multiPages, sp.resp.URL)
		}
		if title := strings.TrimSpace(sp.page.title); title != "" {
			n := utf8.RuneCountInString(title)
			switch {
			case n > 60:
				longT = append(longT, fmt.Sprintf("%s (%d chars)", shortURL(sp.resp.URL), n))
				titlePages = appendOnce(titlePages, sp.resp.URL)
			case n < 15:
				shortT = append(shortT, fmt.Sprintf("%s (%q)", shortURL(sp.resp.URL), title))
				titlePages = appendOnce(titlePages, sp.resp.URL)
			}
		}
		if d, ok := sp.page.meta("description"); ok && strings.TrimSpace(d) != "" {
			if n := utf8.RuneCountInString(strings.TrimSpace(d)); n > 160 || n < 50 {
				badDesc = append(badDesc, fmt.Sprintf("%s (%d chars)", shortURL(sp.resp.URL), n))
				descPages = append(descPages, sp.resp.URL)
			}
		}
	}
	var findings []scanner.Finding
	if len(multi) > 0 {
		findings = append(findings, siteFinding(ruleMultipleH1, t, multiPages, fmt.Sprintf("%d page(s) with several h1: %s", len(multi), joinLimited(multi, 4)), ""))
	}
	if len(longT)+len(shortT) > 0 {
		var parts []string
		if len(longT) > 0 {
			parts = append(parts, "over 60 characters: "+joinLimited(longT, 3))
		}
		if len(shortT) > 0 {
			parts = append(parts, "under 15 characters: "+joinLimited(shortT, 3))
		}
		f := siteFinding(ruleTitleLength, t, titlePages, strings.Join(parts, "; ")+fmt.Sprintf(" (of %d pages)", total), "")
		if len(longT) == 0 {
			f.Severity = scanner.SeverityInfo
		}
		findings = append(findings, f)
	}
	if len(badDesc) > 0 {
		findings = append(findings, siteFinding(ruleDescriptionLength, t, descPages, fmt.Sprintf("outside 50-160 characters: %s", joinLimited(badDesc, 4)), ""))
	}
	return findings
}

// --- Link previews and icons ------------------------------------------------------

func previews(ctx context.Context, t *scanner.Target, pageURL string, p *page) []scanner.Finding {
	var findings []scanner.Finding
	_, hasOG := p.meta("og:title")
	img, hasImg := p.meta("og:image")
	if _, ok := p.meta("twitter:card"); !ok && (hasOG || hasImg) {
		findings = append(findings, scanner.NewFinding(ruleTwitterCard, pageURL, "Open Graph tags are set but twitter:card is not", ""))
	}
	if hasImg && strings.TrimSpace(img) != "" {
		if f, ok := checkOGImage(ctx, t, pageURL, p, strings.TrimSpace(img)); ok {
			findings = append(findings, f)
		}
	}

	var missing []string
	if len(p.linkRel("apple-touch-icon")) == 0 {
		missing = append(missing, "apple-touch-icon")
	}
	manifests := p.linkRel("manifest")
	if len(manifests) == 0 {
		missing = append(missing, "web app manifest")
	}
	if _, ok := p.meta("theme-color"); !ok {
		missing = append(missing, "theme-color")
	}
	if len(missing) > 0 {
		findings = append(findings, scanner.NewFinding(ruleAppIcons, pageURL, "missing: "+strings.Join(missing, ", "), ""))
	}
	if len(manifests) > 0 {
		if u, ok := p.resolve(manifests[0].attr("href")); ok {
			if f, bad := checkManifest(ctx, t, u.String()); bad {
				findings = append(findings, f)
			}
		}
	}
	return findings
}

func checkOGImage(ctx context.Context, t *scanner.Target, pageURL string, p *page, ref string) (scanner.Finding, bool) {
	fail := func(sev scanner.Severity, ev string) (scanner.Finding, bool) {
		f := scanner.NewFinding(ruleOGImage, pageURL, ev, "")
		f.Severity = sev
		return f, true
	}
	if !strings.HasPrefix(ref, "http://") && !strings.HasPrefix(ref, "https://") {
		return fail(scanner.SeverityLow, "og:image "+truncateRunes(ref, 80)+" is not an absolute URL; most platforms ignore relative image URLs")
	}
	status, ctype, body, err := fetchAnyHost(ctx, t, ref, 64<<10)
	switch {
	case err != nil:
		return fail(scanner.SeverityMedium, "og:image "+truncateRunes(ref, 80)+" could not be loaded: "+truncateRunes(err.Error(), 60))
	case status != 200:
		return fail(scanner.SeverityMedium, fmt.Sprintf("og:image %s answers %d", truncateRunes(ref, 80), status))
	case !strings.HasPrefix(ctype, "image/"):
		return fail(scanner.SeverityMedium, fmt.Sprintf("og:image %s is served as %q, not as an image", truncateRunes(ref, 80), ctype))
	}
	if cfg, _, err := image.DecodeConfig(bytes.NewReader(body)); err == nil && (cfg.Width < 600 || cfg.Height < 315) {
		return fail(scanner.SeverityLow, fmt.Sprintf("og:image is %dx%d; large previews need at least 600x315, ideally 1200x630", cfg.Width, cfg.Height))
	}
	return scanner.Finding{}, false
}

// Starter templates' default manifest names.
var defaultManifestNames = setOf("react_app create_react_app_sample vite_app")

func checkManifest(ctx context.Context, t *scanner.Target, manifestURL string) (scanner.Finding, bool) {
	fail := func(ev string) (scanner.Finding, bool) {
		return scanner.NewFinding(ruleManifestInvalid, manifestURL, ev, ""), true
	}
	status, _, body, err := fetchAnyHost(ctx, t, manifestURL, 64<<10)
	if err != nil || status != 200 {
		return fail(fmt.Sprintf("the manifest %s could not be loaded (status %d)", shortURL(manifestURL), status))
	}
	var m struct {
		Name      string `json:"name"`
		ShortName string `json:"short_name"`
		Icons     []struct {
			Sizes string `json:"sizes"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return fail("the manifest is not valid JSON: " + truncateRunes(err.Error(), 60))
	}
	var problems []string
	key := func(s string) string { return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), " ", "_")) }
	if defaultManifestNames[key(m.Name)] || defaultManifestNames[key(m.ShortName)] {
		problems = append(problems, fmt.Sprintf("the name is a starter template default (%q)", strings.TrimSpace(m.Name+" "+m.ShortName)))
	}
	if m.Name == "" && m.ShortName == "" {
		problems = append(problems, "no name")
	}
	sizes := ""
	for _, ic := range m.Icons {
		sizes += " " + ic.Sizes
	}
	for _, need := range []string{"192x192", "512x512"} {
		if !strings.Contains(sizes, need) {
			problems = append(problems, "no "+need+" icon")
		}
	}
	if len(problems) == 0 {
		return scanner.Finding{}, false
	}
	return fail("manifest " + shortURL(manifestURL) + ": " + strings.Join(problems, ", "))
}

// fetchAnyHost GETs a URL: through the target's client on the target host,
// and through a separate client elsewhere, so the user's -H headers never go
// to third parties.
func fetchAnyHost(ctx context.Context, t *scanner.Target, rawURL string, maxBody int64) (status int, contentType string, body []byte, err error) {
	if u := mustURL(rawURL); strings.EqualFold(u.Host, t.URL.Host) {
		r, err := t.Do(ctx, scanner.Request{URL: rawURL, MaxBody: maxBody})
		if err != nil {
			return 0, "", nil, err
		}
		return r.StatusCode, strings.ToLower(r.Header.Get("Content-Type")), r.Body, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, "", nil, err
	}
	req.Header.Set("User-Agent", "vulngo/"+version.String()+" (launch preflight scanner)")
	resp, err := externalClient.Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	body, _ = io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp.StatusCode, strings.ToLower(resp.Header.Get("Content-Type")), body, nil
}
