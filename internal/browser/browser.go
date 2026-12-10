// Package browser renders pages in a headless Chrome / Edge / Chromium to see
// what a visitor sees: the DOM after JavaScript ran, Core Web Vitals, colour
// contrast, cookies set by scripts, the requests the page makes and its
// JavaScript errors.
//
// The browser only navigates to the URLs it is given; it never clicks, types
// or submits anything. Extra request headers (the user's -H, typically an auth
// cookie) are sent only to the target host, never to third parties the page
// loads.
package browser

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/css"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	cdpruntime "github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/chromedp"
)

//go:embed vitals.js
var vitalsScript string

//go:embed collect.js
var collectScript string

// ErrNotFound means no Chromium-based browser is installed.
var ErrNotFound = errors.New("no Chrome, Edge or Chromium found")

// Options configure a browser session.
type Options struct {
	ExecPath   string            // "" finds Chrome, Edge or Chromium
	TargetHost string            // host[:port] that receives Headers
	Headers    map[string]string // sent only to TargetHost
	Resolve    map[string]string // host:port -> IP, like curl --resolve
	Insecure   bool              // accept invalid certificates
	UserAgent  string            // appended to the browser's own user agent
	Tabs       int               // pages rendered in parallel (default 2)
}

// Browser is one running headless browser shared by a scan.
type Browser struct {
	opts    Options
	ctx     context.Context
	cancels []context.CancelFunc
	tabs    chan struct{}
	path    string
	once    sync.Once
}

// ErrStartFailed means browsers were found but none of them started.
var ErrStartFailed = errors.New("the browser did not start")

// Find returns the path of an installed Chromium-based browser.
func Find(explicit string) (string, error) {
	list, err := FindAll(explicit)
	if err != nil {
		return "", err
	}
	return list[0], nil
}

// FindAll returns every usable browser in order of preference: the explicit
// path (--browser-path or VULNGO_BROWSER) alone if given, otherwise Chrome,
// Chromium, Edge and Brave, then the copy installed by vulngo
// install-browser.
func FindAll(explicit string) ([]string, error) {
	if explicit == "" {
		explicit = os.Getenv("VULNGO_BROWSER")
	}
	if explicit != "" {
		if _, err := os.Stat(explicit); err != nil {
			return nil, fmt.Errorf("browser not found at %s", explicit)
		}
		return []string{explicit}, nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		key := strings.ToLower(filepath.Clean(p))
		if !seen[key] {
			seen[key] = true
			out = append(out, p)
		}
	}
	for _, c := range candidates() {
		if p, err := exec.LookPath(c); err == nil {
			add(p)
		}
	}
	if p := installedBrowser(); p != "" {
		add(p)
	}
	if len(out) == 0 {
		return nil, ErrNotFound
	}
	return out, nil
}

func candidates() []string {
	switch runtime.GOOS {
	case "windows":
		var out []string
		for _, base := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LOCALAPPDATA"), `C:\Program Files`, `C:\Program Files (x86)`} {
			if base == "" {
				continue
			}
			out = append(out,
				filepath.Join(base, `Google\Chrome\Application\chrome.exe`),
				filepath.Join(base, `Chromium\Application\chrome.exe`),
				filepath.Join(base, `Microsoft\Edge\Application\msedge.exe`),
				filepath.Join(base, `BraveSoftware\Brave-Browser\Application\brave.exe`),
			)
		}
		return append([]string{"chrome", "msedge"}, out...)
	case "darwin":
		home, _ := os.UserHomeDir()
		var out []string
		for _, base := range []string{"/Applications", filepath.Join(home, "Applications")} {
			out = append(out,
				filepath.Join(base, "Google Chrome.app/Contents/MacOS/Google Chrome"),
				filepath.Join(base, "Chromium.app/Contents/MacOS/Chromium"),
				filepath.Join(base, "Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
				filepath.Join(base, "Brave Browser.app/Contents/MacOS/Brave Browser"),
			)
		}
		return out
	default:
		return []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "headless_shell", "headless-shell",
			"microsoft-edge", "microsoft-edge-stable", "brave-browser", "/snap/bin/chromium", "chrome"}
	}
}

// Start launches the first browser that works: each one found is tried,
// and each twice (the second time with more time to start and flags that help
// in containers and on locked-down machines).
func Start(opts Options) (*Browser, error) {
	paths, err := FindAll(opts.ExecPath)
	if err != nil {
		return nil, err
	}
	if opts.Tabs <= 0 {
		opts.Tabs = 2
	}
	var errs []string
	for _, path := range paths {
		for _, safe := range []bool{false, true} {
			b, err := start(opts, path, safe)
			if err == nil {
				return b, nil
			}
			if !safe {
				continue
			}
			errs = append(errs, filepath.Base(path)+": "+firstLine(err.Error()))
		}
	}
	return nil, fmt.Errorf("%w (%s)", ErrStartFailed, strings.Join(errs, "; "))
}

func start(opts Options, path string, safe bool) (*Browser, error) {
	allocOpts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(path),
		chromedp.WindowSize(412, 915),
		chromedp.Flag("mute-audio", true),
		chromedp.Flag("hide-scrollbars", true),
		chromedp.WSURLReadTimeout(30*time.Second),
	)
	if safe {
		allocOpts = append(allocOpts,
			chromedp.WSURLReadTimeout(90*time.Second),
			chromedp.Flag("disable-dev-shm-usage", true),
			chromedp.Flag("disable-software-rasterizer", true),
		)
		if runtime.GOOS == "linux" && os.Geteuid() == 0 {
			allocOpts = append(allocOpts, chromedp.NoSandbox) // Chrome refuses to run as root otherwise
		}
	}
	if opts.Insecure {
		allocOpts = append(allocOpts, chromedp.Flag("ignore-certificate-errors", true))
	}
	if rules := resolverRules(opts.Resolve); rules != "" {
		allocOpts = append(allocOpts, chromedp.Flag("host-resolver-rules", rules))
	}
	allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), allocOpts...)
	ctx, cancel := chromedp.NewContext(allocCtx)
	b := &Browser{opts: opts, ctx: ctx, cancels: []context.CancelFunc{cancel, allocCancel}, tabs: make(chan struct{}, opts.Tabs), path: path}
	// The first action allocates the browser on ctx itself: a timeout context
	// here would close the browser when it expired. WSURLReadTimeout bounds
	// the start instead.
	if err := chromedp.Do(ctx); err != nil {
		b.Close()
		return nil, fmt.Errorf("start %s: %w", filepath.Base(path), err)
	}
	return b, nil
}

// Path is the browser executable in use.
func (b *Browser) Path() string { return b.path }

// Close stops the browser. It is safe to call more than once.
func (b *Browser) Close() {
	b.once.Do(func() {
		for _, c := range b.cancels {
			c()
		}
	})
}

func resolverRules(m map[string]string) string {
	var rules []string
	for hostport, ip := range m {
		host := hostport
		if i := strings.LastIndex(hostport, ":"); i > 0 && !strings.HasSuffix(hostport, "]") {
			host = hostport[:i]
		}
		rules = append(rules, "MAP "+strings.Trim(host, "[]")+" "+ip)
	}
	slices.Sort(rules)
	return strings.Join(rules, ", ")
}

// StorageItem is a localStorage or sessionStorage key that holds a token.
type StorageItem struct {
	Area string `json:"area"`
	Key  string `json:"key"`
	JWT  bool   `json:"jwt"`
}

// Vitals are lab measurements of the page load on an emulated mid-range phone
// on a slow 4G connection.
type Vitals struct {
	LCP time.Duration // Largest Contentful Paint
	FCP time.Duration // First Contentful Paint
	TBT time.Duration // Total Blocking Time (lab stand-in for INP)
	CLS float64       // Cumulative Layout Shift
}

// Cookie is a cookie present after the page loaded, before any interaction.
type Cookie struct {
	Name       string
	HTTPOnly   bool
	Secure     bool
	Domain     string
	ThirdParty bool
}

// Request is one network request made while the page loaded.
type Request struct {
	URL      string
	Method   string
	Type     string // Document, Script, XHR, Fetch, Image…
	Status   int
	Failed   string // network error, if the request failed
	SameSite bool
	Bytes    int64 // transferred size
	MimeType string
}

// ContrastIssue is text whose contrast is below WCAG AA.
type ContrastIssue struct {
	Text  string  `json:"text"`
	Ratio float64 `json:"ratio"`
	FG    string  `json:"fg"`
	BG    string  `json:"bg"`
	Need  float64 `json:"need"`
}

// Page is the result of rendering one URL.
type Page struct {
	// Keyboard is the Tab walk through the page (RenderOptions.Keyboard).
	Keyboard   *KeyboardResult
	URL        string // final URL after redirects
	Title      string
	HTML       string // the DOM after JavaScript ran
	Measured   bool   // Vitals were measured with throttling
	Desktop    bool   // rendered with the desktop profile
	Screenshot []byte // JPEG of the first screen, when requested
	Coverage   []FileCoverage
	AxeRan     bool // axe-core ran (Axe holds its violations)
	Axe        []AxeViolation

	// With ClickReject: the label clicked, and the requests and cookies after.
	RejectClicked      string
	AfterReject        []Request
	CookiesAfterReject []Cookie
	Vitals             Vitals
	TransferBytes      int64
	Requests           []Request
	Cookies            []Cookie
	Exceptions         []string // uncaught JavaScript errors
	ConsoleErrors      []string
	Contrast           []ContrastIssue
	ContrastChecked    int // text elements checked
	ContrastFailing    int // text elements below AA (Contrast holds examples)

	// Layout on this viewport (412 px wide on the phone profile).
	Viewport         int      // CSS width of the viewport
	ScrollWidth      int      // width of the page; more than Viewport = sideways scrolling
	WideElements     []string // outermost elements sticking out on the right
	TapTargets       int      // interactive elements checked
	SmallTargets     []string // crowded targets under 24x24 px (examples)
	SmallTargetCount int
	TextChars        int    // visible text characters
	SmallTextChars   int    // of which in fonts under 12 px
	Interstitial     string // popup covering the first screen, if any
	Images           []Image
	BlockingFonts    []string // web fonts without font-display (text invisible while loading)
	// Storage lists web storage keys that hold tokens (names only).
	Storage []StorageItem
	// ScriptCPU is the main-thread JavaScript time per script host in ms
	// (RenderOptions.CPUProfile).
	ScriptCPU map[string]float64
	DPR       float64
}

// RenderOptions select what a render measures.
type RenderOptions struct {
	// Measure throttles CPU (4x) and network (slow 4G) like Lighthouse's
	// mobile profile and waits longer, for Core Web Vitals.
	Measure bool
	// Desktop renders at 1350x940 without phone emulation; with Measure it
	// throttles like Lighthouse's desktop profile (40 ms RTT, 10 Mbps).
	Desktop bool
	// Coverage records how much of each JavaScript and CSS file the page used.
	Coverage bool
	// Axe runs the axe-core WCAG rules after the page settled.
	Axe bool
	// Screenshot captures the first screen as a JPEG.
	Screenshot bool
	// ClickReject clicks the cookie banner's Reject button after the page
	// settled and records what happens next (opt-in: it is an interaction).
	ClickReject bool
	// CPUProfile samples the main thread during the load and reports the
	// JavaScript time per script host (Page.ScriptCPU).
	CPUProfile bool
	// Keyboard presses Tab through the page at the end of the render and
	// records focus indicators, traps and the skip link.
	Keyboard bool
	Timeout  time.Duration
}

const (
	maxMessages = 20
	quietFor    = 600 * time.Millisecond
)

// Render loads rawURL in a fresh, isolated tab (its own cookie jar) and
// collects what the page did.
func (b *Browser) Render(ctx context.Context, rawURL string, ro RenderOptions) (*Page, error) {
	select {
	case b.tabs <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-b.tabs }()

	if ro.Timeout <= 0 {
		ro.Timeout = 25 * time.Second
		if ro.Measure {
			ro.Timeout = 60 * time.Second
		}
	}
	tab, closeTab := chromedp.NewContext(b.ctx, chromedp.WithNewBrowserContext())
	defer closeTab()
	stop := context.AfterFunc(ctx, closeTab) // Ctrl+C closes the tab
	defer stop()

	start, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	col := newCollector(start.Hostname())
	if err := chromedp.Listen(tab, col.on); err != nil {
		return nil, err
	}
	run, cancel := context.WithTimeout(tab, ro.Timeout)
	defer cancel()

	setup := chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		if _, err := cdp.Call(ctx, t, network.Enable, network.EnableParams{}); err != nil {
			return err
		}
		if _, err := cdp.Call(ctx, t, cdpruntime.Enable, cdp.Empty{}); err != nil {
			return err
		}
		metrics := emulation.SetDeviceMetricsOverrideParams{Width: 412, Height: 915, DeviceScaleFactor: 2.625, Mobile: true}
		if ro.Desktop {
			metrics = emulation.SetDeviceMetricsOverrideParams{Width: 1350, Height: 940, DeviceScaleFactor: 1}
		}
		if _, err := cdp.Call(ctx, t, emulation.SetDeviceMetricsOverride, metrics); err != nil {
			return err
		}
		if b.opts.UserAgent != "" {
			ua, err := chromedp.Run(ctx, chromedp.Evaluate[string]("navigator.userAgent"))
			if err == nil {
				ua = strings.Replace(ua, "HeadlessChrome", "Chrome", 1)
				if !ro.Desktop && !strings.Contains(ua, "Mobile") {
					ua += " Mobile"
				}
				_, _ = cdp.Call(ctx, t, emulation.SetUserAgentOverride, emulation.SetUserAgentOverrideParams{UserAgent: ua + " " + b.opts.UserAgent})
			}
		}
		if ro.Measure {
			// Lighthouse's profiles: mobile = 4x slower CPU on slow 4G
			// (150 ms RTT, 1.6 Mbps); desktop = full CPU, 40 ms RTT, 10 Mbps.
			cond := network.Conditions{Latency: 150, DownloadThroughput: 1638.4 * 1024 / 8, UploadThroughput: 675 * 1024 / 8}
			if ro.Desktop {
				cond = network.Conditions{Latency: 40, DownloadThroughput: 10240 * 1024 / 8, UploadThroughput: 10240 * 1024 / 8}
			} else if _, err := cdp.Call(ctx, t, emulation.SetCPUThrottlingRate, emulation.SetCPUThrottlingRateParams{Rate: 4}); err != nil {
				return err
			}
			if _, err := cdp.Call(ctx, t, network.EmulateNetworkConditionsByRule, network.EmulateNetworkConditionsByRuleParams{
				MatchedNetworkConditions: []*network.Conditions{&cond},
			}); err != nil {
				return err
			}
		}
		if ro.Coverage {
			if err := startCoverage(ctx, t); err != nil {
				return err
			}
		}
		if _, err := cdp.Call(ctx, t, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: vitalsScript}); err != nil {
			return err
		}
		if ro.CPUProfile {
			if err := startCPUProfile(ctx, t); err != nil {
				return err
			}
		}
		if len(b.opts.Headers) > 0 && b.opts.TargetHost != "" {
			return b.injectHeaders(ctx, tab, t)
		}
		return nil
	})
	if err := chromedp.Do(run, setup); err != nil {
		return nil, fmt.Errorf("browser setup: %w", err)
	}
	go dismissDialogs(tab)

	if err := chromedp.Do(run, chromedp.Navigate(rawURL)); err != nil {
		return nil, fmt.Errorf("browser: load %s: %w", rawURL, err)
	}
	maxWait := 4 * time.Second
	if ro.Measure {
		maxWait = 12 * time.Second
	}
	col.waitQuiet(run, quietFor, maxWait)
	var scriptCPU map[string]float64
	if ro.CPUProfile {
		scriptCPU = stopCPUProfile(run)
	}

	raw, err := chromedp.Run(run, chromedp.Evaluate[string](collectScript))
	if err != nil {
		return nil, fmt.Errorf("browser: read page: %w", err)
	}
	var out struct {
		URL      string          `json:"url"`
		Title    string          `json:"title"`
		HTML     string          `json:"html"`
		LCP      float64         `json:"lcp"`
		FCP      float64         `json:"fcp"`
		CLS      float64         `json:"cls"`
		TBT      float64         `json:"tbt"`
		Contrast []ContrastIssue `json:"contrast"`
		Checked  int             `json:"checked"`
		Failing  int             `json:"failing"`
		Viewport int             `json:"viewport"`
		Visual   float64         `json:"visualWidth"`
		Scroll   int             `json:"scrollWidth"`
		Wide     []string        `json:"wide"`
		Targets  int             `json:"targets"`
		Small    []string        `json:"smallTargets"`
		SmallN   int             `json:"smallTargetCount"`
		Chars    int             `json:"textChars"`
		SmallTxt int             `json:"smallChars"`
		Popup    string          `json:"interstitial"`
		Images   []Image         `json:"images"`
		Fonts    []string        `json:"blockingFonts"`
		DPR      float64         `json:"dpr"`
		Storage  []StorageItem   `json:"storage"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("browser: decode page data: %w", err)
	}
	p := &Page{
		URL: out.URL, Title: out.Title, HTML: out.HTML, Measured: ro.Measure,
		Vitals: Vitals{
			LCP: time.Duration(out.LCP * float64(time.Millisecond)), FCP: time.Duration(out.FCP * float64(time.Millisecond)),
			TBT: time.Duration(out.TBT * float64(time.Millisecond)), CLS: out.CLS,
		},
		Contrast: out.Contrast, ContrastChecked: out.Checked, ContrastFailing: out.Failing,
		Viewport: out.Viewport, ScrollWidth: out.Scroll, WideElements: out.Wide, TapTargets: out.Targets,
		SmallTargets: out.Small, SmallTargetCount: out.SmallN, TextChars: out.Chars, SmallTextChars: out.SmallTxt,
		Interstitial: out.Popup, Images: out.Images, BlockingFonts: out.Fonts, DPR: out.DPR, Storage: out.Storage, ScriptCPU: scriptCPU,
	}
	col.fill(p)
	p.Desktop = ro.Desktop
	if ro.Screenshot {
		// The first screen, scaled down to keep the HTML report small.
		// Capture what the screen shows: a page without a viewport meta tag
		// (or with overflowing content) is zoomed out, so the visible area
		// is wider than 412 CSS px.
		w := max(out.Visual, 412)
		// Scale counts device pixels (2.625 per CSS px on the phone profile);
		// aim for a 540 px wide image.
		clip := &page.Viewport{Width: w, Height: w * 915 / 412, Scale: 540 / (w * 2.625)}
		if ro.Desktop {
			clip = &page.Viewport{Width: 1350, Height: 940, Scale: 0.6} // 810 px wide
		}
		quality := int64(62)
		shot, err := chromedp.Run(run, chromedp.Action[page.CaptureScreenshotResult](func(ctx context.Context, t *chromedp.Target) (page.CaptureScreenshotResult, error) {
			return cdp.Call(ctx, t, page.CaptureScreenshot, page.CaptureScreenshotParams{Format: page.CaptureScreenshotFormatJpeg, Quality: &quality, Clip: clip})
		}))
		if err == nil {
			p.Screenshot = shot.Data
		}
	}

	if ro.Coverage {
		col.mu.Lock()
		sheets := maps.Clone(col.sheets)
		col.mu.Unlock()
		p.Coverage = takeCoverage(run, p.URL, sheets)
	}
	if ro.Axe {
		// After the page data was read, because it adds a script to the page.
		if v, err := runAxe(run); err == nil {
			p.Axe, p.AxeRan = v, true
		}
	}

	// Cookies of this tab's own browser context: what was set before any
	// consent click, by the server and by scripts.
	p.Cookies = tabCookies(run, tab, siteOf(start.Hostname()))

	if ro.ClickReject {
		// Click the banner's Reject button like a visitor, then watch what
		// the page still loads and sets.
		col.mu.Lock()
		mark := len(col.order)
		col.mu.Unlock()
		clicked, err := chromedp.Run(run, chromedp.Evaluate[string](rejectScript))
		if err == nil && clicked != "" {
			p.RejectClicked = clicked
			col.mu.Lock()
			col.lastChange = time.Now()
			col.mu.Unlock()
			col.waitQuiet(run, quietFor, 6*time.Second)
			col.mu.Lock()
			for _, id := range col.order[mark:] {
				p.AfterReject = append(p.AfterReject, *col.requests[id])
			}
			col.mu.Unlock()
			p.CookiesAfterReject = tabCookies(run, tab, siteOf(start.Hostname()))
		}
	}
	if ro.Keyboard {
		p.Keyboard, _ = keyboardProbe(run)
	}
	return p, nil
}

// tabCookies lists the cookies of the tab's own browser context.
func tabCookies(ctx context.Context, tab context.Context, site string) []Cookie {
	c := chromedp.FromContext(tab)
	if c == nil || c.Browser == nil {
		return nil
	}
	res, err := cdp.Call(ctx, c.Browser, storage.GetCookies, storage.GetCookiesParams{BrowserContextID: c.BrowserContextID})
	if err != nil {
		return nil
	}
	var out []Cookie
	for _, ck := range res.Cookies {
		d := strings.TrimPrefix(strings.ToLower(ck.Domain), ".")
		out = append(out, Cookie{Name: ck.Name, Domain: d, ThirdParty: siteOf(d) != site, HTTPOnly: ck.HTTPOnly, Secure: ck.Secure})
	}
	return out
}

// rejectScript clicks the first visible Reject / Decline / Only-necessary
// control (open shadow roots included) and returns its label. Banners in
// cross-origin iframes are out of reach.
const rejectScript = `(() => {
  const re = /^(?:reddet|tümünü reddet|hepsini reddet|kabul etmiyorum|reject|reject all|decline|decline all|deny|deny all|refuse|refuse all|ablehnen|alle ablehnen|refuser|tout refuser|continuer sans accepter|rechazar|rechazar todo|rifiuta|rifiuta tutto|only necessary|only essential|necessary only|essential only|use necessary cookies only|sadece gerekli|sadece zorunlu|yalnızca gerekli|yalnızca zorunlu|zorunlu çerezler|nur notwendige)/i;
  const roots = [document];
  for (let i = 0; i < roots.length && i < 200; i++) {
    for (const el of roots[i].querySelectorAll('*')) if (el.shadowRoot) roots.push(el.shadowRoot);
  }
  for (const root of roots) {
    for (const el of root.querySelectorAll('button, a, [role=button], input[type=button], input[type=submit]')) {
      const t = (el.innerText || el.value || el.getAttribute('aria-label') || '').trim().replace(/\s+/g, ' ');
      if (!t || t.length > 60 || !re.test(t)) continue;
      const r = el.getBoundingClientRect(), cs = getComputedStyle(el);
      if (r.width < 1 || r.height < 1 || cs.visibility !== 'visible' || cs.display === 'none') continue;
      el.click();
      return t;
    }
  }
  return '';
})()`

// injectHeaders adds the user's headers to requests for the target host only,
// through request interception, so they never reach third parties.
func (b *Browser) injectHeaders(ctx context.Context, tab context.Context, t *chromedp.Target) error {
	host := b.opts.TargetHost
	patterns := []*fetch.RequestPattern{{URLPattern: "http://" + host + "/*"}, {URLPattern: "https://" + host + "/*"}}
	events := chromedp.Events(tab, fetch.RequestPaused)
	if _, err := cdp.Call(ctx, t, fetch.Enable, fetch.EnableParams{Patterns: patterns}); err != nil {
		return err
	}
	go func() {
		for ev, err := range events {
			if err != nil {
				return
			}
			u, perr := url.Parse(ev.Request.URL)
			headers := []*fetch.HeaderEntry{}
			for k, v := range ev.Request.Headers {
				headers = append(headers, &fetch.HeaderEntry{Name: k, Value: fmt.Sprint(v)})
			}
			if perr == nil && strings.EqualFold(u.Host, host) {
				for k, v := range b.opts.Headers {
					headers = slices.DeleteFunc(headers, func(h *fetch.HeaderEntry) bool { return strings.EqualFold(h.Name, k) })
					headers = append(headers, &fetch.HeaderEntry{Name: k, Value: v})
				}
			}
			_, _ = cdp.Call(tab, t, fetch.ContinueRequest, fetch.ContinueRequestParams{RequestID: ev.RequestID, Headers: headers})
		}
	}()
	return nil
}

// dismissDialogs closes alert/confirm/prompt dialogs, which would otherwise
// block the page.
func dismissDialogs(tab context.Context) {
	for _, err := range chromedp.Events(tab, page.JavascriptDialogOpening) {
		if err != nil {
			return
		}
		_ = chromedp.Do(tab, chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
			_, err := cdp.Call(ctx, t, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: false})
			return err
		}))
	}
}

// siteOf approximates the registrable domain (last two labels, three for
// two-letter second levels like co.uk / com.tr).
func siteOf(host string) string {
	labels := strings.Split(strings.Trim(strings.ToLower(host), "."), ".")
	if len(labels) <= 2 {
		return strings.Join(labels, ".")
	}
	n := 2
	if sl := labels[len(labels)-2]; len(sl) <= 3 && len(labels[len(labels)-1]) == 2 {
		n = 3
	}
	return strings.Join(labels[len(labels)-n:], ".")
}

// collector gathers events of one tab. on runs on chromedp's read loop, so it
// only records under a lock.
type collector struct {
	mu         sync.Mutex
	site       string
	requests   map[network.RequestID]*Request
	order      []network.RequestID
	inflight   map[network.RequestID]bool
	lastChange time.Time
	bytes      int64
	exceptions []string
	console    []string
	sheets     map[cdp.StyleSheetID]sheetInfo
}

func newCollector(host string) *collector {
	return &collector{site: siteOf(host), requests: map[network.RequestID]*Request{}, inflight: map[network.RequestID]bool{}, lastChange: time.Now(), sheets: map[cdp.StyleSheetID]sheetInfo{}}
}

func (c *collector) on(ev any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch e := ev.(type) {
	case *network.EventRequestWillBeSent:
		if _, ok := c.requests[e.RequestID]; !ok {
			c.order = append(c.order, e.RequestID)
		}
		r := &Request{URL: e.Request.URL, Type: string(e.Type), Method: e.Request.Method}
		if u, err := url.Parse(e.Request.URL); err == nil {
			r.SameSite = siteOf(u.Hostname()) == c.site
		}
		c.requests[e.RequestID] = r
		c.inflight[e.RequestID] = true
		c.lastChange = time.Now()
	case *network.EventResponseReceived:
		if r, ok := c.requests[e.RequestID]; ok && e.Response != nil {
			r.Status = int(e.Response.Status)
			r.MimeType = e.Response.MimeType
		}
	case *network.EventLoadingFinished:
		c.bytes += int64(e.EncodedDataLength)
		if r, ok := c.requests[e.RequestID]; ok {
			r.Bytes = int64(e.EncodedDataLength)
		}
		delete(c.inflight, e.RequestID)
		c.lastChange = time.Now()
	case *network.EventLoadingFailed:
		if r, ok := c.requests[e.RequestID]; ok && !e.Canceled {
			r.Failed = e.ErrorText
			if e.CorsErrorStatus != nil {
				r.Failed = "CORS error: " + string(e.CorsErrorStatus.CorsError)
			}
		}
		delete(c.inflight, e.RequestID)
		c.lastChange = time.Now()
	case *css.EventStyleSheetAdded:
		if h := e.Header; h != nil {
			c.sheets[h.StyleSheetID] = sheetInfo{url: h.SourceURL, length: h.Length}
		}
	case *cdpruntime.EventExceptionThrown:
		if d := e.ExceptionDetails; d != nil && len(c.exceptions) < maxMessages {
			msg := d.Text
			if d.Exception != nil && d.Exception.Description != "" {
				msg = d.Exception.Description
			}
			c.exceptions = append(c.exceptions, firstLine(msg))
		}
	case *cdpruntime.EventConsoleAPICalled:
		if e.Type == cdpruntime.ConsoleAPICalledTypeError && len(c.console) < maxMessages {
			var parts []string
			for _, a := range e.Args {
				switch {
				case a.Description != "":
					parts = append(parts, a.Description)
				case len(a.Value) > 0:
					parts = append(parts, strings.Trim(string(a.Value), `"`))
				}
			}
			c.console = append(c.console, firstLine(strings.Join(parts, " ")))
		}
	}
}

// waitQuiet waits until no request has started or finished for quiet, at
// most max.
func (c *collector) waitQuiet(ctx context.Context, quiet, max time.Duration) {
	deadline := time.Now().Add(max)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for time.Now().Before(deadline) {
		c.mu.Lock()
		idle := len(c.inflight) <= 1 && time.Since(c.lastChange) >= quiet // one long-poll / beacon is fine
		c.mu.Unlock()
		if idle {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (c *collector) fill(p *Page) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, id := range c.order {
		p.Requests = append(p.Requests, *c.requests[id])
	}
	p.TransferBytes = c.bytes
	p.Exceptions = slices.Clone(c.exceptions)
	p.ConsoleErrors = slices.Clone(c.console)
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "…"
	}
	return s
}

// Image is an <img> as the browser laid it out.
type Image struct {
	Src      string `json:"src"`
	NaturalW int    `json:"nw"`
	NaturalH int    `json:"nh"`
	DisplayW int    `json:"dw"`
	DisplayH int    `json:"dh"`
	Top      int    `json:"top"` // distance from the top of the page
	Lazy     bool   `json:"lazy"`
	Hidden   bool   `json:"hidden"`
}
