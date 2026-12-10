package checks

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleOversizedImages = scanner.Rule{
		ID: "assets.oversized-images", Title: "Images are larger than they are displayed", Severity: scanner.SeverityLow,
		Description: "Images are downloaded at a much higher resolution than the phone layout shows them (even counting high-density screens), wasting data and slowing down the page.",
		Remediation: "Serve resized versions with `srcset`/`sizes` (or your framework's image component: Next.js `<Image>`, Nuxt Image, Astro `<Image>`), or an image CDN that resizes on the fly.",
		References:  []string{"https://developer.chrome.com/docs/lighthouse/performance/uses-responsive-images"},
	}
	ruleLegacyImages = scanner.Rule{
		ID: "assets.legacy-image-format", Title: "Large images in JPEG/PNG instead of WebP/AVIF", Severity: scanner.SeverityLow,
		Description: "Large JPEG and PNG images could be roughly 25-50% smaller as WebP or AVIF at the same visual quality; every modern browser supports both.",
		Remediation: "Convert images to WebP or AVIF (build step, image CDN, or `<picture>` with a JPEG fallback).",
		References:  []string{"https://web.dev/articles/serve-images-webp"},
	}
	ruleOffscreenImages = scanner.Rule{
		ID: "assets.offscreen-not-lazy", Title: "Images far below the first screen load immediately", Severity: scanner.SeverityLow,
		Description: "Images well below the first screen are downloaded on page load, competing with the content visitors see first.",
		Remediation: "Add `loading=\"lazy\"` to images below the fold (never to the main above-the-fold image).",
		References:  []string{"https://web.dev/articles/browser-level-image-lazy-loading"},
	}
	ruleThirdParty = scanner.Rule{
		ID: "assets.third-party", Title: "Third-party services loaded by the pages", Severity: scanner.SeverityInfo,
		Description: "The external domains the pages load from (analytics, ads, chat widgets, fonts, CDNs) and how much they download. Each one costs loading time and is a party your visitors' data goes to.",
		Remediation: "Remove services you no longer use, load the rest after the main content (`async`/`defer`, after consent), and list them in your privacy notice.",
	}
	ruleFontDisplay = scanner.Rule{
		ID: "assets.font-display", Title: "Text is invisible while web fonts load", Severity: scanner.SeverityLow,
		Description: "Web fonts without `font-display` keep text invisible for up to three seconds while the font downloads (FOIT), which also delays First Contentful Paint.",
		Remediation: "Add `font-display: swap` (or `optional`) to your `@font-face` rules; for Google Fonts add `&display=swap` to the stylesheet URL.",
		References:  []string{"https://developer.chrome.com/docs/lighthouse/performance/font-display"},
	}
)

const (
	imageWasteMin   = 30 << 10  // per image
	legacyImageMin  = 100 << 10 // JPEG/PNG worth converting
	offscreenMin    = 20 << 10
	phoneViewportH  = 915
	heavyThirdParty = 1 << 20
)

type assetsCheck struct{}

// Assets analyses images, fonts and third-party downloads of rendered pages.
func Assets() scanner.Check { return assetsCheck{} }

func (assetsCheck) ID() string                 { return "assets" }
func (assetsCheck) Name() string               { return "Images, fonts & third parties" }
func (assetsCheck) Category() scanner.Category { return scanner.CategoryPerformance }
func (assetsCheck) Description() string {
	return "Rendered pages: oversized images, JPEG/PNG instead of WebP/AVIF, images below the fold without lazy loading, unused JavaScript/CSS, fonts without font-display, third-party download inventory"
}
func (assetsCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleOversizedImages, ruleLegacyImages, ruleOffscreenImages, ruleUnusedCode, ruleThirdParty, ruleFontDisplay}
}

func (assetsCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	s, rendered, err := renderedSite(ctx, t)
	if err != nil {
		return nil, err
	}
	total := len(s.pages)
	type imgStat struct {
		label string
		bytes int64
	}
	var (
		oversized, legacy, offscreen       []imgStat
		oversizedPages, legacyPg, offPages []string
		waste, legacyBytes, offBytes       int64
		fonts                              []string
		fontPages                          []string
	)
	seen := map[string]bool{}
	third := map[string]*struct {
		bytes    int64
		requests int
	}{}
	seenReq := map[string]bool{}

	for _, sp := range rendered {
		p := sp.rendered
		size := map[string]int64{}
		mime := map[string]string{}
		for _, r := range p.Requests {
			size[r.URL], mime[r.URL] = r.Bytes, r.MimeType
			if !r.SameSite && !seenReq[r.URL] {
				seenReq[r.URL] = true
				if u, err := url.Parse(r.URL); err == nil && u.Hostname() != "" {
					d := registrableDomain(strings.ToLower(u.Hostname()))
					if third[d] == nil {
						third[d] = &struct {
							bytes    int64
							requests int
						}{}
					}
					third[d].bytes += r.Bytes
					third[d].requests++
				}
			}
		}
		dpr := max(p.DPR, 1)
		for _, img := range p.Images {
			b := size[img.Src]
			if img.Hidden || b == 0 || seen[img.Src] {
				continue
			}
			seen[img.Src] = true
			label := shortURL(img.Src)
			natural := float64(img.NaturalW * img.NaturalH)
			needed := float64(img.DisplayW) * dpr * float64(img.DisplayH) * dpr
			if natural > 0 && needed < natural {
				if w := int64(float64(b) * (1 - needed/natural)); w >= imageWasteMin {
					oversized = append(oversized, imgStat{fmt.Sprintf("%s %dx%d shown at %dx%d (≈%s extra)", label, img.NaturalW, img.NaturalH, img.DisplayW, img.DisplayH, formatBytes(int(w))), w})
					waste += w
					oversizedPages = appendOnce(oversizedPages, sp.resp.URL)
				}
			}
			m := strings.ToLower(mime[img.Src])
			if (m == "image/jpeg" || m == "image/png") && b >= legacyImageMin {
				legacy = append(legacy, imgStat{fmt.Sprintf("%s (%s)", label, formatBytes(int(b))), b})
				legacyBytes += b
				legacyPg = appendOnce(legacyPg, sp.resp.URL)
			}
			if !img.Lazy && img.Top > phoneViewportH*3/2 && b >= offscreenMin {
				offscreen = append(offscreen, imgStat{fmt.Sprintf("%s (%s)", label, formatBytes(int(b))), b})
				offBytes += b
				offPages = appendOnce(offPages, sp.resp.URL)
			}
		}
		for _, f := range p.BlockingFonts {
			if !slices.Contains(fonts, f) {
				fonts = append(fonts, f)
			}
			fontPages = appendOnce(fontPages, sp.resp.URL)
		}
	}

	labels := func(stats []imgStat) []string {
		slices.SortStableFunc(stats, func(a, b imgStat) int { return int(b.bytes - a.bytes) })
		out := make([]string, len(stats))
		for i, s := range stats {
			out[i] = s.label
		}
		return out
	}
	var findings []scanner.Finding
	if len(oversized) > 0 {
		f := siteFinding(ruleOversizedImages, t, oversizedPages, fmt.Sprintf("%d image(s) on %s waste about %s: %s",
			len(oversized), pageList(oversizedPages, total), formatBytes(int(waste)), joinLimited(labels(oversized), 3)), "")
		if waste > 1<<20 {
			f.Severity = scanner.SeverityMedium
		}
		findings = append(findings, f)
	}
	if len(legacy) > 0 {
		findings = append(findings, siteFinding(ruleLegacyImages, t, legacyPg, fmt.Sprintf("%d JPEG/PNG image(s), %s in total (WebP/AVIF would save roughly %s): %s",
			len(legacy), formatBytes(int(legacyBytes)), formatBytes(int(legacyBytes*3/10)), joinLimited(labels(legacy), 3)), ""))
	}
	if len(offscreen) > 0 {
		findings = append(findings, siteFinding(ruleOffscreenImages, t, offPages, fmt.Sprintf("%d image(s) below the first screen load immediately (%s): %s",
			len(offscreen), formatBytes(int(offBytes)), joinLimited(labels(offscreen), 3)), ""))
	}
	if f, ok := unusedCode(t, rendered, total); ok {
		findings = append(findings, f)
	}
	if len(fonts) > 0 {
		findings = append(findings, siteFinding(ruleFontDisplay, t, fontPages, fmt.Sprintf("%d font(s) without font-display: %s",
			len(fonts), joinLimited(fonts, 4)), ""))
	}
	if len(third) > 0 {
		domains := make([]string, 0, len(third))
		var bytes int64
		requests := 0
		for d, st := range third {
			domains = append(domains, d)
			bytes += st.bytes
			requests += st.requests
		}
		slices.SortFunc(domains, func(a, b string) int {
			if c := third[b].bytes - third[a].bytes; c != 0 {
				return int(c)
			}
			return strings.Compare(a, b)
		})
		parts := make([]string, len(domains))
		for i, d := range domains {
			parts[i] = fmt.Sprintf("%s %s (%d)", d, formatBytes(int(third[d].bytes)), third[d].requests)
		}
		f := siteFinding(ruleThirdParty, t, []string{s.pages[0].resp.URL}, fmt.Sprintf("%d domain(s), %s in %d request(s): %s",
			len(domains), formatBytes(int(bytes)), requests, joinLimited(parts, 5)), "")
		if bytes > heavyThirdParty {
			f.Severity = scanner.SeverityLow
			f.Evidence += " (over 1 MB from third parties)"
		}
		findings = append(findings, f)
	}
	return findings, ctx.Err()
}

func appendOnce(list []string, s string) []string {
	if slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

var ruleUnusedCode = scanner.Rule{
	ID: "assets.unused-code", Title: "JavaScript and CSS downloaded but not used", Severity: scanner.SeverityLow,
	Description: "Large parts of the JavaScript and CSS files are not executed or matched while the page loads (DevTools Coverage). Code needed only after a click also counts here, so treat the numbers as an upper bound; very high percentages usually mean whole libraries, old styles or other pages' code are shipped everywhere.",
	Remediation: "Split bundles by route (dynamic `import()`), remove unused libraries and dead CSS (PurgeCSS, Tailwind's content setting), and load widgets only when they are needed.",
	References:  []string{"https://developer.chrome.com/docs/lighthouse/performance/unused-javascript"},
}

const unusedCodeMin = 20 << 10 // wasted transfer bytes per file, like Lighthouse

// unusedCode reports files with a lot of unused code. A file used by several
// pages counts with its best (lowest) unused share.
func unusedCode(t *scanner.Target, rendered []sitePage, total int) (scanner.Finding, bool) {
	type file struct {
		typ   string
		bytes int64
		ratio float64
		pages []string
	}
	files := map[string]*file{}
	var order []string
	for _, sp := range rendered {
		size := map[string]int64{}
		for _, r := range sp.rendered.Requests {
			size[r.URL] = r.Bytes
		}
		for _, c := range sp.rendered.Coverage {
			b := size[c.URL]
			if b == 0 || c.Total == 0 {
				continue
			}
			ratio := float64(c.Unused) / float64(c.Total)
			f, ok := files[c.URL]
			if !ok {
				f = &file{typ: c.Type, bytes: b, ratio: ratio}
				files[c.URL] = f
				order = append(order, c.URL)
			}
			f.ratio = min(f.ratio, ratio)
			f.pages = appendOnce(f.pages, sp.resp.URL)
		}
	}
	type waste struct {
		label string
		bytes int64
		typ   string
	}
	var list []waste
	var pages []string
	var js, cssBytes int64
	for _, u := range order {
		f := files[u]
		w := int64(float64(f.bytes) * f.ratio)
		if w < unusedCodeMin {
			continue
		}
		list = append(list, waste{fmt.Sprintf("%s %.0f%% unused (%s)", shortURL(stripQuery(u)), f.ratio*100, formatBytes(int(w))), w, f.typ})
		for _, p := range f.pages {
			pages = appendOnce(pages, p)
		}
		if f.typ == "js" {
			js += w
		} else {
			cssBytes += w
		}
	}
	if len(list) == 0 {
		return scanner.Finding{}, false
	}
	slices.SortStableFunc(list, func(a, b waste) int { return int(b.bytes - a.bytes) })
	labels := make([]string, len(list))
	for i, w := range list {
		labels[i] = w.label
	}
	f := siteFinding(ruleUnusedCode, t, pages, fmt.Sprintf("about %s of JavaScript and %s of CSS unused on load on %s: %s",
		formatBytes(int(js)), formatBytes(int(cssBytes)), pageList(pages, total), joinLimited(labels, 4)), "")
	if js+cssBytes >= 500<<10 {
		f.Severity = scanner.SeverityMedium
	}
	return f, true
}
