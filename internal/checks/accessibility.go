package checks

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

func wcag(slug string) []string {
	return []string{"https://www.w3.org/WAI/WCAG22/Understanding/" + slug + ".html"}
}

var (
	ruleImgAlt = scanner.Rule{
		ID: "accessibility.img-alt-missing", Title: "Images without alternative text", Severity: scanner.SeverityMedium,
		Description: "Screen readers announce images without an alt attribute by their file name (or skip them), so blind visitors miss their content. Search engines use alt text for image search too. WCAG 2.2 success criterion 1.1.1.",
		Remediation: "Add a short `alt` describing the image (`alt=\"Red running shoe, side view\"`). Purely decorative images get an empty `alt=\"\"` so screen readers skip them.",
		References:  wcag("non-text-content"),
	}
	ruleFormLabel = scanner.Rule{
		ID: "accessibility.form-label-missing", Title: "Form fields without a label", Severity: scanner.SeverityMedium,
		Description: "Inputs, selects and text areas without a label are announced only as \"edit text\", so screen-reader users cannot tell what to type. Labels also make the field bigger to tap. WCAG 2.2 criteria 1.3.1 and 4.1.2.",
		Remediation: "Connect a visible `<label for=\"email\">` to the field's `id`, wrap the field in a `<label>`, or (for icon-only search boxes) add `aria-label`.",
		References:  wcag("info-and-relationships"),
	}
	ruleButtonName = scanner.Rule{
		ID: "accessibility.button-name-missing", Title: "Buttons without an accessible name", Severity: scanner.SeverityMedium,
		Description: "Icon-only buttons (a hamburger menu, a close X, a cart icon) with no text or label are announced as just \"button\". WCAG 2.2 criterion 4.1.2.",
		Remediation: "Add `aria-label=\"Open menu\"` to the button, or visually hidden text inside it (`<span class=\"sr-only\">Open menu</span>`).",
		References:  wcag("name-role-value"),
	}
	ruleLinkName = scanner.Rule{
		ID: "accessibility.link-name-missing", Title: "Links without text", Severity: scanner.SeverityMedium,
		Description: "Links that contain only an icon or an image without alt text are announced as their URL or as \"link\". Typical for social-media icons in footers. WCAG 2.2 criterion 2.4.4.",
		Remediation: "Give icon links an `aria-label` (\"Instagram\"), alt text on the image inside, or visually hidden text.",
		References:  wcag("link-purpose-in-context"),
	}
	ruleZoomDisabled = scanner.Rule{
		ID: "accessibility.zoom-disabled", Title: "Pinch-to-zoom is disabled", Severity: scanner.SeverityMedium,
		Description: "The viewport meta tag blocks zooming (`user-scalable=no` or `maximum-scale` below 2). Visitors with low vision cannot enlarge the text on their phones. WCAG 2.2 criterion 1.4.4.",
		Remediation: "Use `<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">` without `user-scalable=no` or `maximum-scale`.",
		References:  wcag("resize-text"),
	}
	ruleIframeTitle = scanner.Rule{
		ID: "accessibility.iframe-title-missing", Title: "Embedded frames without a title", Severity: scanner.SeverityLow,
		Description: "Screen readers announce iframes (maps, videos, payment widgets) by their title; without one, users cannot tell what the frame contains. WCAG 2.2 criterion 4.1.2.",
		Remediation: "Add a `title` describing the embed, e.g. `<iframe title=\"Store location map\" …>`.",
		References:  wcag("name-role-value"),
	}
	rulePositiveTabindex = scanner.Rule{
		ID: "accessibility.positive-tabindex", Title: "Custom keyboard order (tabindex above 0)", Severity: scanner.SeverityLow,
		Description: "A positive tabindex forces elements to the front of the keyboard order, so Tab jumps around the page unpredictably for keyboard and screen-reader users. WCAG 2.2 criterion 2.4.3.",
		Remediation: "Use `tabindex=\"0\"` (or none) and fix the order in the HTML source instead.",
		References:  wcag("focus-order"),
	}
)

var (
	tabindexPattern = regexp.MustCompile(`(?i)\stabindex\s*=\s*["']?\s*([1-9]\d*)`)
	maxScalePattern = regexp.MustCompile(`(?i)maximum-scale\s*=\s*([\d.]+)`)
	userScalableNo  = regexp.MustCompile(`(?i)user-scalable\s*=\s*(?:no|0)\b`)
)

type accessibilityCheck struct{}

// Accessibility looks for barriers that a static HTML analysis can prove.
func Accessibility() scanner.Check { return accessibilityCheck{} }

func (accessibilityCheck) ID() string                 { return "accessibility" }
func (accessibilityCheck) Name() string               { return "Accessibility" }
func (accessibilityCheck) Category() scanner.Category { return scanner.CategoryAccessibility }
func (accessibilityCheck) Description() string {
	return "WCAG 2.2 basics on every crawled page: image alt text, form labels, button and link names, zoom, frame titles, keyboard order (European Accessibility Act)"
}
func (accessibilityCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleImgAlt, ruleFormLabel, ruleButtonName, ruleLinkName, ruleZoomDisabled, ruleIframeTitle, rulePositiveTabindex}
}

// a11yIssue aggregates one rule's occurrences across the crawl.
type a11yIssue struct {
	count    int
	pages    []string
	examples []string
}

func (i *a11yIssue) add(pageURL, example string) {
	i.count++
	if len(i.pages) == 0 || i.pages[len(i.pages)-1] != pageURL {
		i.pages = append(i.pages, pageURL)
	}
	if example != "" && len(i.examples) < 3 {
		for _, e := range i.examples {
			if e == example {
				return
			}
		}
		i.examples = append(i.examples, example)
	}
}

func (i *a11yIssue) evidence(noun string, total int) string {
	ev := fmt.Sprintf("%d %s on %s", i.count, noun, pageList(i.pages, total))
	if len(i.examples) > 0 {
		ev += ", e.g. " + strings.Join(i.examples, ", ")
	}
	return ev
}

func (accessibilityCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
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
	var img, label, button, link, zoom, iframe, tabindex a11yIssue
	for _, sp := range s.pages {
		auditPage(sp.page, sp.resp.URL, &img, &label, &button, &link, &zoom, &iframe, &tabindex)
	}

	total := len(s.pages)
	var findings []scanner.Finding
	report := func(rule scanner.Rule, issue *a11yIssue, noun string) {
		if issue.count > 0 {
			findings = append(findings, siteFinding(rule, t, issue.pages, issue.evidence(noun, total), ""))
		}
	}
	report(ruleImgAlt, &img, "image(s) without alt")
	report(ruleFormLabel, &label, "unlabelled field(s)")
	report(ruleButtonName, &button, "button(s) without a name")
	report(ruleLinkName, &link, "link(s) without text")
	report(ruleZoomDisabled, &zoom, "viewport tag(s) blocking zoom")
	report(ruleIframeTitle, &iframe, "frame(s) without a title")
	report(rulePositiveTabindex, &tabindex, "element(s) with tabindex > 0")
	return findings, ctx.Err()
}

func auditPage(p *page, pageURL string, img, label, button, link, zoom, iframe, tabindex *a11yIssue) {
	for _, tag := range p.tags {
		if hidden(tag.attrs) {
			continue
		}
		switch tag.name {
		case "img":
			role := strings.ToLower(tag.attr("role"))
			if !tag.has("alt") && tag.attr("aria-label") == "" && tag.attr("aria-labelledby") == "" && role != "presentation" && role != "none" {
				img.add(pageURL, shortURL(tag.attr("src")))
			}
		case "input":
			switch typ := strings.ToLower(tag.attr("type")); typ {
			case "hidden", "submit", "button", "reset":
			case "image":
				if strings.TrimSpace(tag.attr("alt")) == "" && tag.attr("aria-label") == "" {
					img.add(pageURL, shortURL(tag.attr("src")))
				}
			default:
				if !labelled(p, tag) {
					label.add(pageURL, fieldName(tag))
				}
			}
		case "select", "textarea":
			if !labelled(p, tag) {
				label.add(pageURL, fieldName(tag))
			}
		case "iframe":
			if strings.TrimSpace(tag.attr("title")) == "" && tag.attr("aria-label") == "" {
				iframe.add(pageURL, shortURL(tag.attr("src")))
			}
		case "meta":
			if strings.EqualFold(tag.attr("name"), "viewport") && blocksZoom(tag.attr("content")) {
				zoom.add(pageURL, tag.attr("content"))
			}
		}
	}
	for _, a := range p.anchors {
		if _, ok := a.attrs["href"]; ok && !hidden(a.attrs) && accessibleName(a.attrs, a.inner) == "" {
			link.add(pageURL, a.attrs["href"])
		}
	}
	for _, b := range p.buttons {
		if !hidden(b.attrs) && accessibleName(b.attrs, b.inner) == "" {
			button.add(pageURL, describeElement("button", b.attrs))
		}
	}
	for range tabindexPattern.FindAllStringIndex(p.stripped, -1) {
		tabindex.add(pageURL, "")
	}
}

// labelled reports whether a form field has an accessible name. A placeholder
// counts, as it does for Lighthouse and axe, though a visible label is better.
func labelled(p *page, tag htmlTag) bool {
	for _, k := range []string{"aria-label", "aria-labelledby", "title", "placeholder"} {
		if strings.TrimSpace(tag.attr(k)) != "" {
			return true
		}
	}
	if id := tag.attr("id"); id != "" && p.labelFor[id] {
		return true
	}
	return p.insideLabel(tag.pos)
}

func blocksZoom(content string) bool {
	if userScalableNo.MatchString(content) {
		return true
	}
	if m := maxScalePattern.FindStringSubmatch(content); m != nil {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil && v < 2 {
			return true
		}
	}
	return false
}

func fieldName(tag htmlTag) string {
	for _, k := range []string{"name", "id"} {
		if v := tag.attr(k); v != "" {
			return tag.name + " " + strconv.Quote(v)
		}
	}
	if typ := tag.attr("type"); typ != "" {
		return tag.name + " type=" + typ
	}
	return tag.name
}

func describeElement(name string, attrs map[string]string) string {
	if id := attrs["id"]; id != "" {
		return name + "#" + id
	}
	if class := strings.Fields(attrs["class"]); len(class) > 0 {
		return name + "." + class[0]
	}
	return name
}
