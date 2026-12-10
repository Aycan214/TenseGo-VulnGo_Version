package checks

import (
	"context"
	"fmt"
	"strings"

	"github.com/Errtu0/vulngo/internal/browser"
	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleFocusInvisible = scanner.Rule{
		ID: "keyboard.focus-invisible", Title: "No visible focus indicator", Severity: scanner.SeverityMedium,
		Description: "When these links, buttons or fields get keyboard focus (Tab), nothing on screen changes: no outline, border, shadow or color. People who use a keyboard or switch device can't tell where they are on the page (WCAG 2.4.7, required by the European Accessibility Act). Usually a global outline: none removed the browser's default.",
		Remediation: "Don't remove the focus outline without a replacement; style :focus-visible, e.g. a:focus-visible, button:focus-visible { outline: 2px solid currentColor; outline-offset: 2px; }.",
		References:  []string{"https://www.w3.org/WAI/WCAG22/Understanding/focus-visible.html"},
	}
	ruleKeyboardTrap = scanner.Rule{
		ID: "keyboard.trap", Title: "Keyboard focus gets stuck", Severity: scanner.SeverityHigh,
		Description: "Pressing Tab stops moving at an element, or keeps cycling through a small group outside a dialog, so keyboard users can't reach the rest of the page (WCAG 2.1.2, a level A failure).",
		Remediation: "Remove the script or widget that grabs focus (often an embedded player, map, chat widget or a custom select), or make focus leave it with Tab and Escape.",
		References:  []string{"https://www.w3.org/WAI/WCAG22/Understanding/no-keyboard-trap.html"},
	}
	ruleSkipLink = scanner.Rule{
		ID: "keyboard.skip-link", Title: "No \"skip to content\" link", Severity: scanner.SeverityLow,
		Description: "The page starts with a long navigation, and the first Tab stop is not a link that jumps to the main content, so keyboard and screen reader users must go through every menu item on every page (WCAG 2.4.1).",
		Remediation: "Add <a class=\"skip-link\" href=\"#main\">Skip to content</a> as the first element, visible when focused, and id=\"main\" on the main content.",
	}
)

type keyboardCheck struct{}

// Keyboard presses Tab through the start page and a second page in the
// browser and checks focus visibility, traps and the skip link.
func Keyboard() scanner.Check { return keyboardCheck{} }

func (keyboardCheck) ID() string                 { return "keyboard" }
func (keyboardCheck) Name() string               { return "Keyboard access" }
func (keyboardCheck) Category() scanner.Category { return scanner.CategoryAccessibility }
func (keyboardCheck) Description() string {
	return "Presses Tab through pages in the browser: links, buttons and fields without a visible focus indicator, focus that gets stuck (keyboard trap), long navigation without a skip link (WCAG 2.4.7, 2.1.2, 2.4.1)"
}
func (keyboardCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleFocusInvisible, ruleKeyboardTrap, ruleSkipLink}
}

func (keyboardCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	main, p, err := mainPage(ctx, t)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errNotHTML
	}
	if st := browserFor(t); st.b == nil {
		return nil, st.unavailable()
	}
	urls := []string{main.URL}
	if s, err := siteCrawl(ctx, t); err == nil {
		urls = append(urls, templatePages(s, 1)...)
	}
	var invisible, invisiblePages, traps, noSkip []string
	walked := 0
	for _, u := range urls {
		pg, err := renderWith(ctx, t, u, browser.RenderOptions{Desktop: true, Keyboard: true})
		if err != nil || pg.Keyboard == nil {
			continue
		}
		kb := pg.Keyboard
		walked++
		for _, el := range kb.NoIndicator {
			invisible = appendOnce(invisible, el)
			invisiblePages = appendOnce(invisiblePages, u)
		}
		if kb.Trap != "" {
			traps = appendOnce(traps, fmt.Sprintf("%s on %s", kb.Trap, shortURL(u)))
		}
		if !kb.SkipLink && kb.NavLinks >= 8 && kb.Stops > 0 {
			noSkip = appendOnce(noSkip, u)
		}
	}
	if walked == 0 {
		return nil, fmt.Errorf("the browser could not walk any page with the keyboard")
	}
	var findings []scanner.Finding
	if len(traps) > 0 {
		findings = append(findings, siteFinding(ruleKeyboardTrap, t, nil, strings.Join(traps, "; "), ""))
	}
	if len(invisible) > 0 {
		findings = append(findings, siteFinding(ruleFocusInvisible, t, invisiblePages, fmt.Sprintf("%d element(s) look the same when focused: %s", len(invisible), joinLimited(quoteAll(invisible), 5)), ""))
	}
	if len(noSkip) > 0 {
		findings = append(findings, siteFinding(ruleSkipLink, t, noSkip, "the first Tab stop is not a skip link, and the navigation has 8 or more links ("+joinLimited(shortURLs(noSkip), 3)+")", ""))
	}
	return findings, ctx.Err()
}

func quoteAll(list []string) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = fmt.Sprintf("%q", s)
	}
	return out
}
