package checks

import (
	"context"
	"fmt"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleHorizontalScroll = scanner.Rule{
		ID: "mobile.horizontal-scroll", Title: "Page is wider than a phone screen", Severity: scanner.SeverityMedium,
		Description: "On a phone the page scrolls sideways: an element is wider than the screen, so text is cut off and the layout looks broken. Google's mobile-first indexing ranks pages by their phone version.",
		Remediation: "Find the element named in the evidence (often a table, a wide image, a fixed-width container or a long URL) and give it `max-width: 100%`, wrap tables in a scrollable container (`overflow-x: auto`), and use `overflow-wrap: anywhere` for long words.",
		References:  []string{"https://web.dev/articles/responsive-web-design-basics"},
	}
	ruleTapTargets = scanner.Rule{
		ID: "mobile.tap-targets", Title: "Buttons and links are too small to tap", Severity: scanner.SeverityLow,
		Description: "Interactive elements smaller than 24x24 CSS pixels sit too close to each other, so visitors tap the wrong one. WCAG 2.2 success criterion 2.5.8 (Target Size, Minimum) requires 24x24 px or enough spacing.",
		Remediation: "Give icons and small links at least 24x24 px of tappable area (padding counts), ideally 44-48 px for primary actions, and keep space between neighbouring targets.",
		References:  []string{"https://www.w3.org/WAI/WCAG22/Understanding/target-size-minimum.html"},
	}
	ruleSmallText = scanner.Rule{
		ID: "mobile.small-text", Title: "Text is too small to read on a phone", Severity: scanner.SeverityMedium,
		Description: "Much of the text is set below 12 px on the phone layout, so visitors have to pinch-zoom to read it.",
		Remediation: "Use a base font size of 16 px for body text on mobile and avoid going below 12 px for anything people need to read.",
		References:  []string{"https://developer.chrome.com/docs/lighthouse/seo/font-size"},
	}
	ruleInterstitial = scanner.Rule{
		ID: "mobile.intrusive-popup", Title: "A popup covers the page on phones", Severity: scanner.SeverityMedium,
		Description: "As soon as the page loads, a popup or overlay covers a large part of the phone screen (newsletter, app download, discount). Google demotes pages with intrusive interstitials on mobile, and many visitors leave. Cookie and age banners required by law are exempt and not reported.",
		Remediation: "Show the offer as a small banner, after a delay or on exit intent instead of covering the content on arrival, or only on desktop.",
		References:  []string{"https://developers.google.com/search/docs/appearance/avoid-intrusive-interstitials"},
	}
)

type mobileCheck struct{}

// Mobile checks the phone layout of every rendered page.
func Mobile() scanner.Check { return mobileCheck{} }

func (mobileCheck) ID() string                 { return "mobile" }
func (mobileCheck) Name() string               { return "Mobile layout" }
func (mobileCheck) Category() scanner.Category { return scanner.CategoryMobile }
func (mobileCheck) Description() string {
	return "Phone layout of every rendered page: sideways scrolling, tap targets under 24 px, text under 12 px, popups covering the screen"
}
func (mobileCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleHorizontalScroll, ruleTapTargets, ruleSmallText, ruleInterstitial}
}

func (mobileCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	s, rendered, err := renderedSite(ctx, t)
	if err != nil {
		return nil, err
	}
	total := len(s.pages)
	var wide, popups, small a11yIssue
	smallChars, chars := 0, 0
	var smallTextPages []string
	for _, sp := range rendered {
		p := sp.rendered
		if p.Desktop || p.Viewport == 0 {
			continue
		}
		if p.ScrollWidth > p.Viewport+2 {
			ex := fmt.Sprintf("%d px wide on a %d px screen", p.ScrollWidth, p.Viewport)
			if len(p.WideElements) > 0 {
				ex += " (" + strings.Join(p.WideElements, ", ") + ")"
			}
			wide.add(sp.resp.URL, ex)
		}
		for i := 0; i < p.SmallTargetCount; i++ {
			ex := ""
			if i < len(p.SmallTargets) {
				ex = p.SmallTargets[i]
			}
			small.add(sp.resp.URL, ex)
		}
		if p.Interstitial != "" {
			popups.add(sp.resp.URL, p.Interstitial)
		}
		chars += p.TextChars
		smallChars += p.SmallTextChars
		if p.TextChars > 200 && float64(p.SmallTextChars) > 0.4*float64(p.TextChars) {
			smallTextPages = append(smallTextPages, sp.resp.URL)
		}
	}

	var findings []scanner.Finding
	if wide.count > 0 {
		findings = append(findings, siteFinding(ruleHorizontalScroll, t, wide.pages, wide.evidence("page(s) scroll sideways", total), ""))
	}
	if small.count > 0 {
		f := siteFinding(ruleTapTargets, t, small.pages, small.evidence("crowded tap target(s) under 24x24 px", total), "")
		if small.count >= 10 {
			f.Severity = scanner.SeverityMedium
		}
		findings = append(findings, f)
	}
	if len(smallTextPages) > 0 {
		findings = append(findings, siteFinding(ruleSmallText, t, smallTextPages, fmt.Sprintf(
			"%d%% of the text is under 12 px on %s", 100*smallChars/max(chars, 1), pageList(smallTextPages, total)), ""))
	}
	if popups.count > 0 {
		findings = append(findings, siteFinding(ruleInterstitial, t, popups.pages, popups.evidence("popup(s) on arrival", total), ""))
	}
	return findings, ctx.Err()
}
