package browser

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/chromedp/chromedp"
)

// axe-core 4.14.1 (MPL-2.0, Deque Systems), unmodified; see axe/README.md.
//
//go:embed axe/axe.min.js
var axeSource string

// axeRun runs the WCAG 2.0/2.1/2.2 A and AA rules plus best practices.
// "region" (all content inside landmarks) is off: it flags nearly every site
// and drowns the real problems.
const axeRun = `(async () => {
  const r = await axe.run(document, {
    runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] },
    rules: { region: { enabled: false } },
    resultTypes: ['violations'],
  });
  return JSON.stringify(r.violations.map((v) => ({
    id: v.id, impact: v.impact || 'minor', help: v.help, url: v.helpUrl,
    wcag: v.tags.filter((t) => /^wcag\d{3,4}$/.test(t)),
    count: v.nodes.length,
    targets: v.nodes.slice(0, 3).map((n) => n.target.join(' ')),
  })));
})()`

// AxeViolation is one axe-core rule that failed on the page.
type AxeViolation struct {
	ID      string   `json:"id"`
	Impact  string   `json:"impact"` // minor, moderate, serious, critical
	Help    string   `json:"help"`
	HelpURL string   `json:"url"`
	WCAG    []string `json:"wcag"` // tags like wcag143 (empty: best practice)
	Count   int      `json:"count"`
	Targets []string `json:"targets"` // CSS selectors of the first elements
}

// runAxe injects axe-core into the page and returns its violations. CDP
// evaluation is not subject to the page's Content-Security-Policy.
func runAxe(ctx context.Context) ([]AxeViolation, error) {
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](axeSource+"\n;true")); err != nil {
		return nil, fmt.Errorf("inject axe-core: %w", err)
	}
	raw, err := chromedp.Run(ctx, chromedp.Evaluate[string](axeRun, chromedp.EvalAwaitPromise))
	if err != nil {
		return nil, fmt.Errorf("run axe-core: %w", err)
	}
	var out []AxeViolation
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("decode axe-core results: %w", err)
	}
	return out, nil
}
