package browser

import (
	"context"
	"slices"
	"strings"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/css"
	"github.com/chromedp/cdproto/dom"
	"github.com/chromedp/cdproto/profiler"
	"github.com/chromedp/chromedp"
)

// FileCoverage is how much of a JavaScript or CSS file the page used while
// loading (DevTools' Coverage panel).
type FileCoverage struct {
	URL    string
	Type   string // "js" or "css"
	Total  int64  // characters
	Unused int64  // characters never executed / rules never matched
}

func startCoverage(ctx context.Context, t *chromedp.Target) error {
	if _, err := cdp.Call(ctx, t, profiler.Enable, cdp.Empty{}); err != nil {
		return err
	}
	detailed, calls := true, false
	if _, err := cdp.Call(ctx, t, profiler.StartPreciseCoverage, profiler.StartPreciseCoverageParams{Detailed: &detailed, CallCount: &calls}); err != nil {
		return err
	}
	if _, err := cdp.Call(ctx, t, dom.Enable, dom.EnableParams{}); err != nil {
		return err
	}
	if _, err := cdp.Call(ctx, t, css.Enable, cdp.Empty{}); err != nil {
		return err
	}
	_, err := cdp.Call(ctx, t, css.StartRuleUsageTracking, cdp.Empty{})
	return err
}

// takeCoverage reads JavaScript block coverage and CSS rule usage. Inline
// scripts and styles (no separate file) are left out.
func takeCoverage(ctx context.Context, pageURL string, sheets map[cdp.StyleSheetID]sheetInfo) []FileCoverage {
	var out []FileCoverage
	_, _ = chromedp.Run(ctx, chromedp.Action[chromedp.Void](func(ctx context.Context, t *chromedp.Target) (chromedp.Void, error) {
		if res, err := cdp.Call(ctx, t, profiler.TakePreciseCoverage, cdp.Empty{}); err == nil {
			for _, s := range res.Result {
				if !strings.HasPrefix(s.URL, "http") || s.URL == pageURL {
					continue
				}
				var total int64
				var zero [][2]int64
				for _, f := range s.Functions {
					for _, r := range f.Ranges {
						total = max(total, r.EndOffset)
						if r.Count == 0 {
							zero = append(zero, [2]int64{r.StartOffset, r.EndOffset})
						}
					}
				}
				if total > 0 {
					out = append(out, FileCoverage{URL: s.URL, Type: "js", Total: total, Unused: mergedLength(zero)})
				}
			}
		}
		if res, err := cdp.Call(ctx, t, css.StopRuleUsageTracking, cdp.Empty{}); err == nil {
			unused := map[cdp.StyleSheetID]float64{}
			for _, u := range res.RuleUsage {
				if !u.Used {
					unused[u.StyleSheetID] += u.EndOffset - u.StartOffset
				}
			}
			for id, info := range sheets {
				if !strings.HasPrefix(info.url, "http") || info.url == pageURL || info.length <= 0 {
					continue
				}
				out = append(out, FileCoverage{URL: info.url, Type: "css", Total: int64(info.length), Unused: int64(min(unused[id], info.length))})
			}
		}
		return chromedp.Void{}, nil
	}))
	slices.SortFunc(out, func(a, b FileCoverage) int { return strings.Compare(a.URL, b.URL) })
	return out
}

type sheetInfo struct {
	url    string
	length float64
}

// mergedLength sums the length of possibly overlapping ranges.
func mergedLength(r [][2]int64) int64 {
	slices.SortFunc(r, func(a, b [2]int64) int { return int(a[0] - b[0]) })
	var total, end int64 = 0, -1
	for _, x := range r {
		if x[0] > end {
			total += x[1] - x[0]
			end = x[1]
		} else if x[1] > end {
			total += x[1] - end
			end = x[1]
		}
	}
	return total
}
