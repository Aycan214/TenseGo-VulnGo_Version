package checks

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var ruleWCAG = scanner.Rule{
	ID: "wcag.violation", Title: "Accessibility rule violated (WCAG, axe-core)", Severity: scanner.SeverityMedium,
	Description: "An automated WCAG 2.2 A/AA or best-practice rule from axe-core (the engine behind Lighthouse, Microsoft Accessibility Insights and most accessibility audits) failed on the rendered page. Automated rules catch roughly a third to half of WCAG issues; the rest needs a manual review. The European Accessibility Act makes WCAG AA a legal requirement for many online shops and services in the EU.",
	Remediation: "Open the linked axe-core guidance for the rule, fix the listed elements, and re-scan. Browser extensions such as axe DevTools or Accessibility Insights show the same rule on the live page.",
	References:  []string{"https://www.w3.org/WAI/standards-guidelines/wcag/"},
}

// axeCovered lists axe-core rules that vulngo's own checks already report
// (they also work without a browser), so they are not reported twice.
var axeCovered = map[string]bool{
	"color-contrast": true, "image-alt": true, "input-image-alt": true, "label": true, "select-name": true,
	"button-name": true, "link-name": true, "meta-viewport": true, "meta-viewport-large": true, "frame-title": true,
	"tabindex": true, "html-has-lang": true, "document-title": true, "target-size": true, "page-has-heading-one": true,
}

type wcagCheck struct{}

// WCAG runs axe-core's automated accessibility rules on every rendered page.
func WCAG() scanner.Check { return wcagCheck{} }

func (wcagCheck) ID() string                 { return "wcag" }
func (wcagCheck) Name() string               { return "WCAG audit (axe-core)" }
func (wcagCheck) Category() scanner.Category { return scanner.CategoryAccessibility }
func (wcagCheck) Description() string {
	return "axe-core's automated WCAG 2.2 A/AA and best-practice rules on every rendered page (ARIA, landmarks, headings, lists, tables, forms, media…)"
}
func (wcagCheck) Rules() []scanner.Rule { return []scanner.Rule{ruleWCAG} }

type axeIssue struct {
	id, help, url, impact string
	wcag                  []string
	nodes                 int
	pages                 []string
	targets               []string
}

var impactRank = map[string]int{"minor": 0, "moderate": 1, "serious": 2, "critical": 3}

func (wcagCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	s, rendered, err := renderedSite(ctx, t)
	if err != nil {
		return nil, err
	}
	issues := map[string]*axeIssue{}
	var order []string
	ran := 0
	for _, sp := range rendered {
		if !sp.rendered.AxeRan {
			continue
		}
		ran++
		for _, v := range sp.rendered.Axe {
			if axeCovered[v.ID] {
				continue
			}
			is, ok := issues[v.ID]
			if !ok {
				is = &axeIssue{id: v.ID, help: v.Help, url: v.HelpURL, impact: v.Impact}
				issues[v.ID] = is
				order = append(order, v.ID)
			}
			if impactRank[v.Impact] > impactRank[is.impact] {
				is.impact = v.Impact
			}
			for _, w := range v.WCAG {
				if !slices.Contains(is.wcag, w) {
					is.wcag = append(is.wcag, w)
				}
			}
			is.nodes += v.Count
			is.pages = appendOnce(is.pages, sp.resp.URL)
			for _, tg := range v.Targets {
				if len(is.targets) < 3 && !slices.Contains(is.targets, tg) {
					is.targets = append(is.targets, tg)
				}
			}
		}
	}
	if ran == 0 {
		return nil, fmt.Errorf("axe-core could not run on any rendered page")
	}

	// Most severe first, then by how many elements fail.
	slices.SortStableFunc(order, func(a, b string) int {
		if c := impactRank[issues[b].impact] - impactRank[issues[a].impact]; c != 0 {
			return c
		}
		return issues[b].nodes - issues[a].nodes
	})
	total := len(s.pages)
	var findings []scanner.Finding
	for _, id := range order {
		is := issues[id]
		ev := fmt.Sprintf("%d element(s) on %s", is.nodes, pageList(is.pages, total))
		if crit := wcagCriteria(is.wcag); crit != "" {
			ev += " (WCAG " + crit + ")"
		} else {
			ev += " (best practice)"
		}
		if len(is.targets) > 0 {
			ev += ", e.g. " + strings.Join(is.targets, " | ")
		}
		f := siteFinding(ruleWCAG, t, is.pages, ev, id)
		f.Title = is.help + " [" + id + "]"
		f.Severity = axeSeverity(is.impact, len(is.wcag) > 0)
		if is.url != "" {
			f.References = []string{is.url}
		}
		findings = append(findings, f)
	}
	return findings, ctx.Err()
}

// axeSeverity maps axe-core's impact to vulngo's scale. Accessibility issues
// stay at medium or below so they weigh like vulngo's own accessibility
// rules; best-practice rules (no WCAG criterion) weigh less.
func axeSeverity(impact string, wcag bool) scanner.Severity {
	switch {
	case wcag && (impact == "critical" || impact == "serious"):
		return scanner.SeverityMedium
	case wcag && impact == "moderate", !wcag && (impact == "critical" || impact == "serious"):
		return scanner.SeverityLow
	default:
		return scanner.SeverityInfo
	}
}

// wcagCriteria turns axe tags (wcag143, wcag2411) into "1.4.3, 2.4.11".
func wcagCriteria(tags []string) string {
	var out []string
	for _, tg := range tags {
		d := strings.TrimPrefix(tg, "wcag")
		if len(d) < 3 {
			continue
		}
		out = append(out, d[:1]+"."+d[1:2]+"."+d[2:])
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}
