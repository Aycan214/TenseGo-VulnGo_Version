package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func startBrowser(t *testing.T, opts Options) *Browser {
	t.Helper()
	if testing.Short() {
		t.Skip("browser tests are skipped with -short")
	}
	if _, err := Find(opts.ExecPath); err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	b, err := Start(opts)
	if err != nil {
		t.Fatalf("start browser: %v", err)
	}
	t.Cleanup(b.Close)
	return b
}

const spa = `<!doctype html><html><head><title>Shell</title><meta name="viewport" content="width=device-width"></head>
<body style="background:#fff"><div id="root"></div>
<script>
document.cookie = "_ga=GA1.1.123; path=/";
console.error("failed to load config");
const root = document.getElementById("root");
root.innerHTML = '<h1>Rendered shop</h1><p style="color:#bbbbbb">Low contrast note</p>' +
  '<p style="color:#222">Readable text</p><a href="/products">Products</a>';
document.title = "Rendered title";
setTimeout(() => { throw new Error("boom in widget"); }, 10);
fetch("/api/missing");
</script></body></html>`

func TestRender(t *testing.T) {
	var gotAuth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = append(gotAuth, r.URL.Path+"="+r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, spa)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	b := startBrowser(t, Options{TargetHost: host, Headers: map[string]string{"Authorization": "Bearer test-token"}, UserAgent: "vulngo/test"})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	p, err := b.Render(ctx, srv.URL+"/", RenderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.HTML, "<h1>Rendered shop</h1>") || p.Title != "Rendered title" {
		t.Errorf("rendered DOM missing: title=%q html=%.200q", p.Title, p.HTML)
	}
	if len(p.Contrast) != 1 || p.Contrast[0].Text != "Low contrast note" || p.Contrast[0].Ratio > 2 {
		t.Errorf("contrast: %+v (checked %d)", p.Contrast, p.ContrastChecked)
	}
	if !slices.ContainsFunc(p.Cookies, func(c Cookie) bool { return c.Name == "_ga" && !c.ThirdParty }) {
		t.Errorf("cookie set by JavaScript not seen: %+v", p.Cookies)
	}
	if !slices.ContainsFunc(p.Exceptions, func(s string) bool { return strings.Contains(s, "boom in widget") }) {
		t.Errorf("exceptions: %v", p.Exceptions)
	}
	if !slices.ContainsFunc(p.ConsoleErrors, func(s string) bool { return strings.Contains(s, "failed to load config") }) {
		t.Errorf("console errors: %v", p.ConsoleErrors)
	}
	if !slices.ContainsFunc(p.Requests, func(r Request) bool { return strings.HasSuffix(r.URL, "/api/missing") && r.Status == 404 }) {
		t.Errorf("requests: %+v", p.Requests)
	}
	if !slices.Contains(gotAuth, "/=Bearer test-token") {
		t.Errorf("auth header must reach the target host: %v", gotAuth)
	}
}

func TestRenderMeasuresVitals(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!doctype html><html><head><title>v</title></head><body><h1 style="font-size:40px">Hello vitals</h1>
<div id="late"></div><script>setTimeout(() => { document.getElementById("late").innerHTML = '<div style="height:300px;background:#eee">ad</div>'; }, 300);</script></body></html>`)
	}))
	defer srv.Close()
	b := startBrowser(t, Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	p, err := b.Render(ctx, srv.URL, RenderOptions{Measure: true})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Measured || p.Vitals.LCP <= 0 || p.Vitals.FCP <= 0 {
		t.Errorf("vitals not measured: %+v", p.Vitals)
	}
	t.Logf("vitals: %+v, transfer %d bytes", p.Vitals, p.TransferBytes)
}

func TestHelpers(t *testing.T) {
	if siteOf("www.shop.example.com") != "example.com" || siteOf("a.b.example.com.tr") != "example.com.tr" || siteOf("localhost") != "localhost" {
		t.Error("siteOf")
	}
	if got := resolverRules(map[string]string{"shop.example.com:443": "10.0.0.5", "[::1]:8080": "127.0.0.1"}); got != "MAP ::1 127.0.0.1, MAP shop.example.com 10.0.0.5" {
		t.Errorf("resolverRules = %q", got)
	}
}

func TestMergedLength(t *testing.T) {
	if got := mergedLength([][2]int64{{10, 20}, {0, 5}, {15, 30}, {40, 50}, {42, 45}}); got != 35 {
		t.Errorf("mergedLength = %d, want 35", got)
	}
}
