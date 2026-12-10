package browser

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/chromedp"
)

// KeyboardResult is what pressing Tab through a page showed: where focus
// went, which elements show no focus indicator, whether focus got stuck, and
// whether a "skip to content" link comes first.
type KeyboardResult struct {
	Stops       int      // focus stops visited
	NoIndicator []string // elements that look the same focused and unfocused
	Trap        string   // element (or group) focus could not leave
	SkipLink    bool     // the first stop is a skip link
	NavLinks    int      // links in header/nav before the content
	Focusable   int      // visible tabbable elements on the page
}

const maxTabStops = 40

// keyboardStep inspects the focused element after a Tab press: its id, and
// whether its look (or its parent's) changes between focused and unfocused.
const keyboardStep = `(() => {
  const el = document.activeElement;
  if (!el || el === document.body || el === document.documentElement) return JSON.stringify({none: true});
  const pick = s => [s.outlineStyle, s.outlineWidth, s.outlineColor, s.boxShadow, s.borderTopColor, s.borderBottomColor,
    s.borderBottomWidth, s.backgroundColor, s.color, s.textDecorationLine, s.transform, s.opacity].join('|');
  let id = '';
  if (el.id) id = '#' + el.id; else {
    const parts = []; let n = el;
    while (n && n.nodeType === 1 && parts.length < 5) { let i = 1, s = n; while ((s = s.previousElementSibling)) i++; parts.unshift(n.tagName.toLowerCase() + ':nth-child(' + i + ')'); n = n.parentElement; }
    id = parts.join('>');
  }
  const parent = el.parentElement;
  const f = pick(getComputedStyle(el)), pf = parent ? pick(getComputedStyle(parent)) : '';
  const fb = pick(getComputedStyle(el, '::before')) + pick(getComputedStyle(el, '::after'));
  el.blur();
  const u = pick(getComputedStyle(el)), pu = parent ? pick(getComputedStyle(parent)) : '';
  const ub = pick(getComputedStyle(el, '::before')) + pick(getComputedStyle(el, '::after'));
  el.focus();
  const r = el.getBoundingClientRect();
  const label = (el.getAttribute('aria-label') || el.innerText || el.value || el.getAttribute('title') || el.getAttribute('placeholder') || el.getAttribute('href') || el.tagName).trim().replace(/\s+/g, ' ').slice(0, 50);
  const dialog = !!el.closest('[aria-modal="true"],dialog[open],[role="dialog"],[role="alertdialog"]');
  return JSON.stringify({id, label, tag: el.tagName.toLowerCase(), href: el.getAttribute('href') || '', visible: r.width > 0 && r.height > 0,
    indicator: f !== u || pf !== pu || fb !== ub, dialog});
})()`

// keyboardSetup stops transitions (a fading outline would read as "no
// indicator") and counts what a keyboard user would visit.
const keyboardSetup = `(() => {
  const st = document.createElement('style');
  st.textContent = '*,*::before,*::after{transition:none!important;animation:none!important}';
  document.head.appendChild(st);
  if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
  window.scrollTo(0, 0);
  const sel = 'a[href],button,input:not([type=hidden]),select,textarea,[tabindex]:not([tabindex="-1"]),summary,[contenteditable="true"]';
  const visible = [...document.querySelectorAll(sel)].filter(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && !e.disabled; });
  const nav = document.querySelectorAll('header a[href], nav a[href]').length;
  return JSON.stringify({focusable: visible.length, nav});
})()`

func isSkipLink(href, label string) bool {
	l := strings.ToLower(label)
	return strings.HasPrefix(href, "#") && (strings.Contains(l, "skip") || strings.Contains(l, "jump") || strings.Contains(l, "content") ||
		strings.Contains(l, "main") || strings.Contains(l, "içeri") || strings.Contains(l, "atla") || strings.Contains(l, "zum inhalt"))
}

// keyboardProbe presses Tab through the page in ctx's tab.
func keyboardProbe(ctx context.Context) (*KeyboardResult, error) {
	setupJSON, err := chromedp.Run(ctx, chromedp.Evaluate[string](keyboardSetup))
	if err != nil {
		return nil, err
	}
	var setup struct {
		Focusable int `json:"focusable"`
		Nav       int `json:"nav"`
	}
	_ = json.Unmarshal([]byte(setupJSON), &setup)
	res := &KeyboardResult{Focusable: setup.Focusable, NavLinks: setup.Nav}
	if setup.Focusable == 0 {
		return res, nil
	}
	press := chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		for _, typ := range []input.DispatchKeyEventType{input.DispatchKeyEventTypeKeyDown, input.DispatchKeyEventTypeKeyUp} {
			if _, err := cdp.Call(ctx, t, input.DispatchKeyEvent, input.DispatchKeyEventParams{Type: typ, Key: "Tab", Code: "Tab", WindowsVirtualKeyCode: 9, NativeVirtualKeyCode: 9}); err != nil {
				return err
			}
		}
		return nil
	})
	type stop struct {
		None      bool   `json:"none"`
		ID        string `json:"id"`
		Label     string `json:"label"`
		Href      string `json:"href"`
		Visible   bool   `json:"visible"`
		Indicator bool   `json:"indicator"`
		Dialog    bool   `json:"dialog"`
	}
	seen := map[string]int{} // id -> first stop index
	var order []stop
	same := 0
	for i := 0; i < maxTabStops; i++ {
		if err := chromedp.Do(ctx, press); err != nil {
			return res, err
		}
		raw, err := chromedp.Run(ctx, chromedp.Evaluate[string](keyboardStep))
		if err != nil {
			return res, err
		}
		var s stop
		if json.Unmarshal([]byte(raw), &s) != nil {
			break
		}
		if s.None {
			if len(order) > 0 {
				break // focus left the page: the end of the tab order
			}
			continue
		}
		if len(order) == 0 {
			res.SkipLink = isSkipLink(s.Href, s.Label)
		}
		if len(order) > 0 && order[len(order)-1].ID == s.ID {
			same++
			if same >= 2 && !s.Dialog {
				res.Trap = s.Label
				break
			}
			continue
		}
		same = 0
		if first, ok := seen[s.ID]; ok {
			// Back at an element already visited before reaching the end:
			// focus cycles in a group. Inside an open dialog that is the
			// expected behaviour; elsewhere it traps keyboard users.
			cycle := order[first:]
			dialog := true
			for _, c := range cycle {
				dialog = dialog && c.Dialog
			}
			if !dialog && len(cycle) < setup.Focusable {
				var labels []string
				for _, c := range cycle {
					labels = append(labels, c.Label)
				}
				res.Trap = strings.Join(labels, " → ")
			}
			break
		}
		seen[s.ID] = len(order)
		order = append(order, s)
		if s.Visible && !s.Indicator && len(res.NoIndicator) < 12 {
			res.NoIndicator = append(res.NoIndicator, s.Label)
		}
	}
	res.Stops = len(order)
	return res, nil
}
