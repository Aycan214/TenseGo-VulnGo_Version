package checks

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Errtu0/vulngo/internal/browser"
	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/version"
)

// browserState is the scan's headless browser, or why there is none.
type browserState struct {
	b      *browser.Browser
	reason string // skip note when b is nil
	err    error  // with --browser on, a missing browser fails the checks
}

// unavailable is what a browser-only check returns without a browser.
func (s browserState) unavailable() error {
	if s.err != nil {
		return s.err
	}
	return scanner.Unavailable(s.reason)
}

// browserFor starts the shared browser on first use. It lives until the scan
// ends (Target.Close).
func browserFor(t *scanner.Target) browserState {
	v, _ := t.Memo("browser", func() (any, error) {
		mode := t.BrowserMode()
		if mode == "off" {
			return browserState{reason: "browser mode is off (--browser off); drop the flag to run these checks"}, nil
		}
		b, err := browser.Start(browser.Options{
			ExecPath:   t.BrowserPath(),
			TargetHost: t.URL.Host,
			Headers:    t.Headers(),
			Resolve:    t.ResolveMap(),
			Insecure:   t.Insecure(),
			UserAgent:  "vulngo/" + version.String() + " (launch preflight scanner)",
			Tabs:       scanner.BrowserTabs,
		})
		if err != nil {
			reason := "the browser did not start: " + strings.TrimPrefix(err.Error(), browser.ErrStartFailed.Error()+" ") +
				". Run `vulngo install-browser` to get vulngo's own copy (Chrome for Testing, about 100 MB), or pass --browser-path"
			if errors.Is(err, browser.ErrNotFound) {
				reason = "no Chrome, Edge or Chromium on this machine. Run `vulngo install-browser` once (downloads Chrome for Testing, about 100 MB) or install Chrome/Edge, then scan again"
			}
			st := browserState{reason: reason}
			if mode == "on" {
				st.err = errors.New(reason)
			}
			return st, nil
		}
		t.AddCleanup(b.Close)
		return browserState{b: b}, nil
	})
	return v.(browserState)
}

// renderPage renders rawURL once per scan. measure throttles the page like a
// mid-range phone on slow 4G for Core Web Vitals.
func renderPage(ctx context.Context, t *scanner.Target, rawURL string, measure bool) (*browser.Page, error) {
	return renderWith(ctx, t, rawURL, browser.RenderOptions{Measure: measure, Axe: !measure, Coverage: !measure})
}

// renderWith renders rawURL with the given options, once per scan and option set.
func renderWith(ctx context.Context, t *scanner.Target, rawURL string, ro browser.RenderOptions) (*browser.Page, error) {
	st := browserFor(t)
	if st.b == nil {
		return nil, st.unavailable()
	}
	key := fmt.Sprintf("render|%t|%t|%t|%t|%t|%t|%t|%s", ro.Measure, ro.Desktop, ro.Screenshot, ro.Axe, ro.Coverage, ro.Keyboard, ro.CPUProfile, rawURL)
	v, err := t.Memo(key, func() (any, error) {
		return st.b.Render(ctx, rawURL, ro)
	})
	if err != nil {
		return nil, err
	}
	return v.(*browser.Page), nil
}
