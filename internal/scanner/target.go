package scanner

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Errtu0/vulngo/internal/codebase"
	"github.com/Errtu0/vulngo/internal/version"
)

const defaultMaxBody int64 = 2 << 20 // 2 MiB

// Options configures how vulngo talks to the target.
type Options struct {
	// Timeout bounds every request and TLS handshake.
	Timeout time.Duration
	// Headers are sent with every request (e.g. Authorization or Cookie to scan
	// pages behind a login).
	Headers map[string]string
	// Insecure skips certificate verification for content checks. Certificate
	// problems are still reported by the TLS check.
	Insecure bool
	// Concurrency caps in-flight requests across all checks.
	Concurrency int
	// RootCAs overrides the system trust store (used by tests).
	RootCAs *x509.CertPool
	// MaxBodyBytes caps how much of each response body is read.
	MaxBodyBytes int64
	// Resolve pins "host:port" to an IP address, like curl --resolve: scan a
	// new server under its real hostname before switching DNS to it.
	Resolve map[string]string
	// Browser selects headless rendering: "off" (or empty), "auto" (use Chrome,
	// Edge or Chromium when installed) or "on" (required).
	Browser string
	// BrowserPath points at the browser executable ("" finds one).
	BrowserPath string
	// Repo is the path of the project's source repository for the code
	// checks (repo mode).
	Repo string
	// RepoLabel names the repository in reports when Repo is a temporary
	// download (the link the user gave).
	RepoLabel string
	// Offline keeps the code checks from querying vulnerability and license
	// databases (OSV, deps.dev).
	Offline bool
	// OldURLs is a file (URL list or sitemap XML) or the URL of the old site's
	// sitemap: those addresses must keep working on the new site.
	OldURLs string
	// ConsentTest lets browser mode click the cookie banner's Reject button
	// and check that tracking stops (an interaction, so it is opt-in).
	ConsentTest bool
	// BrowserPages caps how many crawled pages are rendered in the browser
	// (0 renders every crawled page).
	BrowserPages int
	// MaxPages caps how many same-site HTML pages checks may crawl (default 20;
	// 1 analyses only the start page).
	MaxPages int
}

// Response is a fully read HTTP response.
type Response struct {
	URL        string
	StatusCode int
	Header     http.Header
	Body       []byte
	Truncated  bool
	TLS        *tls.ConnectionState
	Cookies    []*http.Cookie
	// Proto is the protocol the server answered with, e.g. "HTTP/2.0".
	Proto string
	// Duration is the time until the response headers arrived (time to first
	// byte, including any new connection setup).
	Duration time.Duration
}

// MediaType returns the lowercase media type of the Content-Type header.
func (r *Response) MediaType() string {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	}
	return mt
}

// ProtoMajor returns the HTTP major version of the response (1, 2 or 3).
func (r *Response) ProtoMajor() int {
	if major, _, ok := http.ParseHTTPVersion(r.Proto); ok {
		return major
	}
	if strings.HasPrefix(r.Proto, "HTTP/2") {
		return 2
	}
	return 1
}

// IsHTML reports whether the response is an HTML document.
func (r *Response) IsHTML() bool {
	mt := r.MediaType()
	if mt == "text/html" || mt == "application/xhtml+xml" {
		return true
	}
	if mt == "" {
		head := strings.ToLower(string(r.Body[:min(len(r.Body), 512)]))
		return strings.Contains(head, "<html") || strings.Contains(head, "<!doctype html")
	}
	return false
}

// Request describes one request a check wants to send.
type Request struct {
	Method string
	// URL is absolute, or a path resolved against the target's origin.
	URL        string
	Header     map[string]string
	NoRedirect bool
	// RawQuery, when set, replaces the query string verbatim (allows
	// deliberately malformed queries).
	RawQuery string
	MaxBody  int64
}

// Target is the site being scanned. It is safe for concurrent use by checks.
type Target struct {
	URL  *url.URL
	opts Options

	client     *http.Client
	noRedirect *http.Client
	sem        chan struct{}
	dialer     *net.Dialer

	mainOnce sync.Once
	main     *Response
	mainErr  error

	notFoundOnce sync.Once
	notFound     *Response
	notFoundErr  error

	cacheMu sync.Mutex
	cache   map[string]*cacheEntry

	memoMu   sync.Mutex
	cleanups []func()
	memo     map[string]*memoEntry

	pagesMu sync.Mutex
	pages   []string
	shots   []Screenshot

	// codeOnly marks a repo-mode target without a site.
	codeOnly   bool
	codeOnce   sync.Once
	codeLoaded atomic.Bool
	code       *codebase.Repo
	codeErr    error
}

// NewCodeTarget creates a target for repo mode without a site: only code
// checks can run against it.
func NewCodeTarget(opts Options) (*Target, error) {
	if strings.TrimSpace(opts.Repo) == "" {
		return nil, errors.New("a repository path is required")
	}
	abs, err := filepath.Abs(opts.Repo)
	if err != nil {
		return nil, err
	}
	opts.Repo = abs
	return &Target{URL: &url.URL{Scheme: "file", Path: filepath.ToSlash(abs)}, opts: opts, codeOnly: true}, nil
}

// CodeOnly reports whether the target is a repository without a site.
func (t *Target) CodeOnly() bool { return t.codeOnly }

// Label names the target in reports: the URL, or the repository.
func (t *Target) Label() string {
	if t.codeOnly {
		return t.RepoName()
	}
	return t.URL.String()
}

// RepoName names the scanned repository: the link it was downloaded from,
// or its folder.
func (t *Target) RepoName() string {
	if t.opts.RepoLabel != "" {
		return t.opts.RepoLabel
	}
	return t.opts.Repo
}

// Codebase returns the indexed repository, or nil without --repo. The index
// is built once and shared by all code checks.
func (t *Target) Codebase(ctx context.Context) (*codebase.Repo, error) {
	if t.opts.Repo == "" {
		return nil, nil
	}
	t.codeOnce.Do(func() {
		t.code, t.codeErr = codebase.Open(ctx, t.opts.Repo)
		t.codeLoaded.Store(true)
	})
	return t.code, t.codeErr
}

// loadedCodebase returns the repository index if a check built it.
func (t *Target) loadedCodebase() *codebase.Repo {
	if !t.codeLoaded.Load() {
		return nil
	}
	return t.code
}

// Offline reports whether code checks must stay off the network.
func (t *Target) Offline() bool { return t.opts.Offline }

// ParseTargetURL normalizes user input into an http(s) URL. A missing scheme
// defaults to https.
func ParseTargetURL(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("target URL is required")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("invalid target URL %q: scheme must be http or https", raw)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("invalid target URL %q: missing host", raw)
	}
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

// NewTarget prepares HTTP clients for scanning raw.
func NewTarget(raw string, opts Options) (*Target, error) {
	u, err := ParseTargetURL(raw)
	if err != nil {
		return nil, err
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 5
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = defaultMaxBody
	}
	if opts.MaxPages <= 0 {
		opts.MaxPages = DefaultMaxPages
	}

	resolve := make(map[string]string, len(opts.Resolve))
	for k, v := range opts.Resolve {
		resolve[strings.ToLower(k)] = v
	}
	opts.Resolve = resolve
	t := &Target{URL: u, opts: opts, dialer: &net.Dialer{Timeout: opts.Timeout, KeepAlive: 30 * time.Second}}

	transport := &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			if _, pinned := t.pinned(req.URL.Host, req.URL.Scheme); pinned {
				return nil, nil // a pinned host is reached directly
			}
			return http.ProxyFromEnvironment(req)
		},
		DialContext:           t.DialContext,
		TLSHandshakeTimeout:   opts.Timeout,
		ResponseHeaderTimeout: opts.Timeout,
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   opts.Concurrency,
		IdleConnTimeout:       30 * time.Second,
		TLSClientConfig: &tls.Config{
			RootCAs:            opts.RootCAs,
			InsecureSkipVerify: opts.Insecure, //nolint:gosec // explicit user opt-in via --insecure
			MinVersion:         tls.VersionTLS12,
		},
	}

	t.client = &http.Client{Transport: transport, Timeout: opts.Timeout}
	t.noRedirect = &http.Client{
		Transport: transport,
		Timeout:   opts.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	t.sem = make(chan struct{}, opts.Concurrency)
	return t, nil
}

// pinned returns the --resolve address for hostport ("host" or "host:port").
func (t *Target) pinned(hostport, scheme string) (string, bool) {
	if len(t.opts.Resolve) == 0 {
		return "", false
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = hostport, "80"
		if scheme == "https" {
			port = "443"
		}
	}
	ip, ok := t.opts.Resolve[strings.ToLower(net.JoinHostPort(strings.Trim(host, "[]"), port))]
	if !ok {
		return "", false
	}
	return net.JoinHostPort(ip, port), true
}

// DialContext opens a TCP connection to addr ("host:port"), honouring
// Options.Resolve. Checks that speak raw TLS use it too.
func (t *Target) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if pinned, ok := t.pinned(addr, ""); ok {
		addr = pinned
	}
	return t.dialer.DialContext(ctx, network, addr)
}

// Timeout returns the per-request timeout.
func (t *Target) Timeout() time.Duration { return t.opts.Timeout }

// RootCAs returns the trust store override, or nil for the system store.
func (t *Target) RootCAs() *x509.CertPool { return t.opts.RootCAs }

// Origin returns scheme://host of the target.
func (t *Target) Origin() string {
	return t.URL.Scheme + "://" + t.URL.Host
}

// Resolve turns a path ("/.env") into an absolute URL on the target's origin.
// Absolute URLs are returned unchanged.
func (t *Target) Resolve(ref string) string {
	if strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") {
		return ref
	}
	if !strings.HasPrefix(ref, "/") {
		ref = "/" + ref
	}
	return t.Origin() + ref
}

// Do sends a request, honoring the global concurrency limit, and reads the body.
func (t *Target) Do(ctx context.Context, spec Request) (*Response, error) {
	method := spec.Method
	if method == "" {
		method = http.MethodGet
	}
	target := spec.URL
	if target == "" {
		target = t.URL.String()
	} else {
		target = t.Resolve(target)
	}

	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return nil, err
	}
	if spec.RawQuery != "" {
		req.URL.RawQuery = spec.RawQuery
	}
	req.Header.Set("User-Agent", "vulngo/"+version.String()+" (launch preflight scanner)")
	req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
	applyHeaders(req, t.opts.Headers)
	applyHeaders(req, spec.Header)

	select {
	case t.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-t.sem }()

	client := t.client
	if spec.NoRedirect {
		client = t.noRedirect
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	ttfb := time.Since(start)
	defer resp.Body.Close()

	limit := spec.MaxBody
	if limit <= 0 {
		limit = t.opts.MaxBodyBytes
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	truncated := int64(len(body)) > limit
	if truncated {
		body = body[:limit]
	}

	return &Response{
		URL:        resp.Request.URL.String(),
		StatusCode: resp.StatusCode,
		Header:     resp.Header,
		Body:       body,
		Truncated:  truncated,
		TLS:        resp.TLS,
		Cookies:    resp.Cookies(),
		Proto:      resp.Proto,
		Duration:   ttfb,
	}, nil
}

type cacheEntry struct {
	once sync.Once
	resp *Response
	err  error
}

// Fetch GETs rawURL once per scan and shares the response between checks, so a
// JavaScript bundle inspected by several checks is downloaded only once. The
// first caller's maxBody applies; callers fetching the same kind of resource
// should pass the same limit.
func (t *Target) Fetch(ctx context.Context, rawURL string, maxBody int64) (*Response, error) {
	t.cacheMu.Lock()
	if t.cache == nil {
		t.cache = make(map[string]*cacheEntry)
	}
	e, ok := t.cache[rawURL]
	if !ok {
		e = &cacheEntry{}
		t.cache[rawURL] = e
	}
	t.cacheMu.Unlock()
	e.once.Do(func() {
		e.resp, e.err = t.Do(ctx, Request{URL: rawURL, MaxBody: maxBody})
	})
	return e.resp, e.err
}

func applyHeaders(req *http.Request, headers map[string]string) {
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v // net/http ignores a "Host" entry in req.Header
			continue
		}
		req.Header.Set(k, v)
	}
}

// Main returns the target page (following redirects). It is fetched once and
// shared by all checks.
func (t *Target) Main(ctx context.Context) (*Response, error) {
	t.mainOnce.Do(func() {
		t.main, t.mainErr = t.Do(ctx, Request{})
	})
	return t.main, t.mainErr
}

// NotFoundPath is a path that should not exist on any site. It is fixed (not
// random) so findings on the 404 page keep a stable fingerprint across runs.
const NotFoundPath = "/vulngo-not-found-check-7f3a9c"

// NotFound returns the response for NotFoundPath. Checks use it to recognise
// "soft 404" pages (SPAs answering 200 for every URL) and to look for leaked
// error details.
func (t *Target) NotFound(ctx context.Context) (*Response, error) {
	t.notFoundOnce.Do(func() {
		t.notFound, t.notFoundErr = t.Do(ctx, Request{URL: NotFoundPath, NoRedirect: true, MaxBody: 256 << 10})
	})
	return t.notFound, t.notFoundErr
}

// IsCertificateError reports whether err is a TLS certificate verification failure.
func IsCertificateError(err error) bool {
	var verr *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	return errors.As(err, &verr) || errors.As(err, &unknown) || errors.As(err, &host) || errors.As(err, &invalid)
}

// Preflight fetches the main page so an unreachable target fails fast with a
// clear error instead of every check failing. Certificate errors are not fatal:
// the TLS check reports them as findings.
func Preflight(ctx context.Context, t *Target) error {
	if t.opts.Repo != "" {
		if _, err := t.Codebase(ctx); err != nil {
			return err
		}
	}
	if t.codeOnly {
		return nil
	}
	_, err := t.Main(ctx)
	if err == nil || IsCertificateError(err) {
		return nil
	}
	return fmt.Errorf("cannot reach %s: %w", t.URL, err)
}

// RandomToken returns n random bytes hex-encoded.
func RandomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// DefaultMaxPages is the crawl budget when Options.MaxPages is not set.
const DefaultMaxPages = 20

// MaxPages returns the crawl budget (at least 1).
func (t *Target) MaxPages() int { return t.opts.MaxPages }

type memoEntry struct {
	once sync.Once
	val  any
	err  error
}

// Memo runs fn once per scan for key and shares its result between checks,
// e.g. the site crawl that several checks analyse.
func (t *Target) Memo(key string, fn func() (any, error)) (any, error) {
	t.memoMu.Lock()
	if t.memo == nil {
		t.memo = make(map[string]*memoEntry)
	}
	e, ok := t.memo[key]
	if !ok {
		e = &memoEntry{}
		t.memo[key] = e
	}
	t.memoMu.Unlock()
	e.once.Do(func() { e.val, e.err = fn() })
	return e.val, e.err
}

// SetPages records the pages that were crawled, for the report.
func (t *Target) SetPages(urls []string) {
	t.pagesMu.Lock()
	defer t.pagesMu.Unlock()
	t.pages = append([]string(nil), urls...)
}

// Pages returns the pages recorded with SetPages.
func (t *Target) Pages() []string {
	t.pagesMu.Lock()
	defer t.pagesMu.Unlock()
	return append([]string(nil), t.pages...)
}

// Authenticated reports whether the scan sends credentials (a Cookie,
// Authorization or token header), i.e. the user scans behind a login.
func (t *Target) Authenticated() bool {
	for name := range t.opts.Headers {
		n := strings.ToLower(name)
		if n == "cookie" || n == "authorization" || strings.Contains(n, "token") || strings.Contains(n, "api-key") || strings.Contains(n, "session") {
			return true
		}
	}
	return false
}

// BrowserTabs is how many pages the browser renders in parallel.
const BrowserTabs = 4

// BrowserMode is "off", "auto" or "on".
func (t *Target) BrowserMode() string {
	if t.opts.Browser == "" {
		return "off"
	}
	return t.opts.Browser
}

// BrowserPath is the browser executable chosen by the user ("" = find one).
func (t *Target) BrowserPath() string { return t.opts.BrowserPath }

// BrowserPages is how many crawled pages are rendered in the browser: every
// crawled page unless the user set a lower number.
func (t *Target) BrowserPages() int {
	if t.opts.BrowserPages <= 0 {
		return t.MaxPages()
	}
	return min(t.opts.BrowserPages, t.MaxPages())
}

// Insecure reports whether certificate verification is off for content.
func (t *Target) Insecure() bool { return t.opts.Insecure }

// Headers returns a copy of the extra request headers (-H).
func (t *Target) Headers() map[string]string { return maps.Clone(t.opts.Headers) }

// ResolveMap returns a copy of the --resolve pins.
func (t *Target) ResolveMap() map[string]string { return maps.Clone(t.opts.Resolve) }

// AddCleanup registers fn to run when the scan ends (for example to stop a
// headless browser started by a check).
func (t *Target) AddCleanup(fn func()) {
	t.memoMu.Lock()
	t.cleanups = append(t.cleanups, fn)
	t.memoMu.Unlock()
}

// Close runs the cleanups and forgets memoized results, so a target used for
// another scan starts fresh. Run calls it when the checks are done.
func (t *Target) Close() {
	t.memoMu.Lock()
	fns := t.cleanups
	t.cleanups, t.memo = nil, nil
	t.memoMu.Unlock()
	for i := len(fns) - 1; i >= 0; i-- {
		fns[i]()
	}
}

// Screenshot is a picture of a page taken during the scan (for the HTML report).
type Screenshot struct {
	Label string
	URL   string
	JPEG  []byte
}

// AddScreenshot records a screenshot for the report.
func (t *Target) AddScreenshot(s Screenshot) {
	t.pagesMu.Lock()
	t.shots = append(t.shots, s)
	t.pagesMu.Unlock()
}

// Screenshots returns the screenshots taken so far.
func (t *Target) Screenshots() []Screenshot {
	t.pagesMu.Lock()
	defer t.pagesMu.Unlock()
	return slices.Clone(t.shots)
}

// ConsentTest reports whether the cookie banner's Reject button may be clicked.
func (t *Target) ConsentTest() bool { return t.opts.ConsentTest }

// OldURLs is the source of the old site's URLs for a migration check.
func (t *Target) OldURLs() string { return t.opts.OldURLs }
