package checks

import (
	"context"
	"html"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/Errtu0/vulngo/internal/scanner"
)

// A deliberately small regex scanner for the parts of a page vulngo inspects
// (head tags, links, scripts, images). It is not a full HTML parser, but it
// needs no dependency and never executes anything from the target.
var (
	tagPattern     = regexp.MustCompile(`(?is)<(a|link|script|img|iframe|source|video|audio|embed|meta|html|h1|input|select|textarea|button|form)\b([^>]*)>`)
	anchorPattern  = regexp.MustCompile(`(?is)<a\b([^>]*)>(.*?)</a\s*>`)
	buttonPattern  = regexp.MustCompile(`(?is)<button\b([^>]*)>(.*?)</button\s*>`)
	labelPattern   = regexp.MustCompile(`(?is)<label\b([^>]*)>.*?</label\s*>`)
	innerTagRe     = regexp.MustCompile(`(?is)<([a-z][a-z0-9-]*)\b([^>]*)>`)
	svgTitleRe     = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	attrPattern    = regexp.MustCompile(`(?is)([a-z_:][-a-z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+)))?`)
	commentPattern = regexp.MustCompile(`(?s)<!--.*?-->`)
	titlePattern   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	blockPattern   = regexp.MustCompile(`(?is)<(script|style|template)\b[^>]*>.*?</(?:script|style|template)>`)
	anyTagPattern  = regexp.MustCompile(`(?s)<[^>]*>`)
)

// Limits shared by every check, so the response cache (scanner.Target.Fetch)
// always stores a resource with the same body limit.
const (
	maxScripts     = 25
	maxScriptBytes = 5 << 20
	assetMaxBody   = 256 << 10
)

type htmlTag struct {
	name  string
	attrs map[string]string
	pos   int // offset in page.stripped
}

// element is a tag with its inner HTML (links and buttons).
type element struct {
	attrs map[string]string
	inner string
}

// hidden reports whether assistive technology ignores the element.
func hidden(attrs map[string]string) bool {
	_, h := attrs["hidden"]
	return h || strings.EqualFold(attrs["aria-hidden"], "true")
}

// accessibleName approximates the name a screen reader announces for a link
// or button: ARIA label, title, visible text, or the alt text / label of an
// image or icon inside it.
func accessibleName(attrs map[string]string, inner string) string {
	for _, k := range []string{"aria-label", "aria-labelledby", "title"} {
		if v := strings.TrimSpace(attrs[k]); v != "" {
			return v
		}
	}
	if text := strings.TrimSpace(html.UnescapeString(anyTagPattern.ReplaceAllString(inner, " "))); text != "" {
		return text
	}
	for _, m := range innerTagRe.FindAllStringSubmatch(inner, -1) {
		a := parseAttrs(m[2])
		if v := strings.TrimSpace(a["aria-label"]); v != "" {
			return v
		}
		if strings.EqualFold(m[1], "img") && strings.TrimSpace(a["alt"]) != "" {
			return a["alt"]
		}
	}
	if m := svgTitleRe.FindStringSubmatch(inner); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func (t htmlTag) attr(name string) string { return t.attrs[name] }

func (t htmlTag) has(name string) bool {
	_, ok := t.attrs[name]
	return ok
}

type page struct {
	url      *url.URL
	host     string
	tags     []htmlTag
	title    string
	hasTitle bool
	// stripped is the HTML without comments and without the content of
	// <script>/<style>/<template> blocks (their opening tags are kept).
	stripped string
	// raw is the original HTML, inline scripts included.
	raw         string
	anchors     []element
	buttons     []element
	labelRanges [][2]int
	labelFor    map[string]bool
}

// insideLabel reports whether offset pos lies within a <label> element.
func (p *page) insideLabel(pos int) bool {
	for _, r := range p.labelRanges {
		if pos > r[0] && pos < r[1] {
			return true
		}
	}
	return false
}

func parsePage(rawURL string, body []byte) *page {
	doc := commentPattern.ReplaceAllString(string(body), "")
	// Inline JavaScript often contains HTML snippets ('<a href="...">') that
	// are not real links; keep only the opening tag of such blocks.
	doc = blockPattern.ReplaceAllStringFunc(doc, func(block string) string {
		if i := strings.IndexByte(block, '>'); i >= 0 {
			return block[:i+1]
		}
		return ""
	})
	p := &page{stripped: doc, raw: string(body), labelFor: make(map[string]bool)}
	p.url, _ = url.Parse(rawURL)
	if p.url != nil {
		p.host = strings.ToLower(p.url.Hostname())
	}
	for _, m := range tagPattern.FindAllStringSubmatchIndex(doc, -1) {
		p.tags = append(p.tags, htmlTag{name: strings.ToLower(doc[m[2]:m[3]]), attrs: parseAttrs(doc[m[4]:m[5]]), pos: m[0]})
	}
	for _, m := range anchorPattern.FindAllStringSubmatch(doc, -1) {
		p.anchors = append(p.anchors, element{attrs: parseAttrs(m[1]), inner: m[2]})
	}
	for _, m := range buttonPattern.FindAllStringSubmatch(doc, -1) {
		p.buttons = append(p.buttons, element{attrs: parseAttrs(m[1]), inner: m[2]})
	}
	for _, m := range labelPattern.FindAllStringSubmatchIndex(doc, -1) {
		p.labelRanges = append(p.labelRanges, [2]int{m[0], m[1]})
		if id := parseAttrs(doc[m[2]:m[3]])["for"]; id != "" {
			p.labelFor[id] = true
		}
	}
	if m := titlePattern.FindStringSubmatch(string(body)); m != nil {
		p.hasTitle = true
		p.title = strings.TrimSpace(html.UnescapeString(anyTagPattern.ReplaceAllString(m[1], "")))
	}
	return p
}

func parseAttrs(s string) map[string]string {
	attrs := make(map[string]string)
	for _, m := range attrPattern.FindAllStringSubmatch(s, -1) {
		name := strings.ToLower(m[1])
		if _, dup := attrs[name]; dup {
			continue
		}
		attrs[name] = strings.TrimSpace(html.UnescapeString(m[2] + m[3] + m[4]))
	}
	return attrs
}

// find returns the tags named name.
func (p *page) find(name string) []htmlTag {
	var out []htmlTag
	for _, t := range p.tags {
		if t.name == name {
			out = append(out, t)
		}
	}
	return out
}

// meta returns the content of <meta name=key> or <meta property=key>.
func (p *page) meta(key string) (string, bool) {
	for _, t := range p.find("meta") {
		if strings.EqualFold(t.attr("name"), key) || strings.EqualFold(t.attr("property"), key) {
			return t.attr("content"), true
		}
	}
	return "", false
}

// linkRel returns <link> tags whose rel contains token (e.g. "icon").
func (p *page) linkRel(token string) []htmlTag {
	var out []htmlTag
	for _, t := range p.find("link") {
		for _, r := range strings.Fields(strings.ToLower(t.attr("rel"))) {
			if r == token {
				out = append(out, t)
				break
			}
		}
	}
	return out
}

// resolve turns a reference into an absolute http(s) URL without fragment.
func (p *page) resolve(ref string) (*url.URL, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" || p.url == nil {
		return nil, false
	}
	r, err := url.Parse(ref)
	if err != nil {
		return nil, false
	}
	abs := p.url.ResolveReference(r)
	if abs.Scheme != "http" && abs.Scheme != "https" {
		return nil, false
	}
	abs.Fragment = ""
	return abs, true
}

// refs returns the absolute URLs in attr of every tag named name, de-duplicated.
func (p *page) refs(name, attr string) []*url.URL {
	seen := make(map[string]bool)
	var out []*url.URL
	for _, t := range p.find(name) {
		u, ok := p.resolve(t.attr(attr))
		if !ok || seen[u.String()] {
			continue
		}
		seen[u.String()] = true
		out = append(out, u)
	}
	return out
}

// sameSite reports whether u is on the page's host or one of its subdomains.
func (p *page) sameSite(u *url.URL) bool {
	h := strings.ToLower(u.Hostname())
	return h == p.host || strings.HasSuffix(h, "."+p.host)
}

func (p *page) filterSameSite(us []*url.URL, limit int) []string {
	var out []string
	for _, u := range us {
		if p.sameSite(u) {
			out = append(out, u.String())
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out
}

// scripts returns same-site <script src> URLs (third-party CDNs are out of scope).
func (p *page) scripts() []string { return p.filterSameSite(p.refs("script", "src"), maxScripts) }

// stylesheets returns same-site stylesheet URLs.
func (p *page) stylesheets() []*url.URL {
	seen := make(map[string]bool)
	var out []*url.URL
	for _, t := range p.linkRel("stylesheet") {
		if u, ok := p.resolve(t.attr("href")); ok && !seen[u.String()] {
			seen[u.String()] = true
			out = append(out, u)
		}
	}
	return out
}

// text approximates the visible text of the page.
func (p *page) text() string {
	return html.UnescapeString(anyTagPattern.ReplaceAllString(p.stripped, " "))
}

type asset struct {
	url  string
	resp *scanner.Response
}

// fetchAll GETs urls concurrently through the shared cache and returns the
// 200 responses in input order.
func fetchAll(ctx context.Context, t *scanner.Target, urls []string, maxBody int64) []asset {
	results := make([]*scanner.Response, len(urls))
	var wg sync.WaitGroup
	for i, u := range urls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if resp, err := t.Fetch(ctx, u, maxBody); err == nil && resp.StatusCode == 200 {
				results[i] = resp
			}
		}()
	}
	wg.Wait()
	var out []asset
	for i, r := range results {
		if r != nil {
			out = append(out, asset{url: urls[i], resp: r})
		}
	}
	return out
}

// mainPage returns the parsed main page, or nil when it is not HTML.
func mainPage(ctx context.Context, t *scanner.Target) (*scanner.Response, *page, error) {
	main, err := t.Main(ctx)
	if err != nil {
		return nil, nil, mainPageError(err)
	}
	if !main.IsHTML() {
		return main, nil, nil
	}
	return main, parsePage(main.URL, main.Body), nil
}

// stagingLabels clearly mark a non-production host; previewLabels add looser
// ones that are only used to give a target the benefit of the doubt.
var (
	stagingLabels = map[string]bool{"staging": true, "stage": true, "stg": true, "dev": true, "qa": true, "uat": true, "preview": true}
	previewLabels = map[string]bool{"develop": true, "test": true, "testing": true, "sandbox": true, "demo": true}
)

func hasEnvLabel(host string, loose bool) bool {
	labels := strings.Split(strings.ToLower(host), ".")
	if len(labels) < 3 {
		return false // "dev.to" is a production site
	}
	for _, l := range labels[:len(labels)-2] {
		for _, part := range strings.Split(l, "-") {
			if stagingLabels[part] || (loose && previewLabels[part]) {
				return true
			}
		}
	}
	return false
}

// isStagingHost reports whether host is clearly a staging/dev environment.
func isStagingHost(host string) bool { return hasEnvLabel(host, false) }

// isPreviewHost reports whether host looks like a local, staging or preview
// environment, where things like noindex are expected (but must be removed
// before launch).
func isPreviewHost(host string) bool {
	return isLocalHost(host) || hasEnvLabel(host, true)
}

// errNotHTML skips page-content checks for APIs and files.
var errNotHTML = scanner.NotApplicable("the main URL does not return an HTML page")
