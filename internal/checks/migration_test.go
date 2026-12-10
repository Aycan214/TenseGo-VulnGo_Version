package checks

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Errtu0/vulngo/internal/scanner"
)

func TestMigrationCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/about", "/shop", "/c", "/kept":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>page</body></html>")
		case "/old-about":
			http.Redirect(w, r, "/about", http.StatusMovedPermanently)
		case "/old-shop":
			http.Redirect(w, r, "/shop", http.StatusFound)
		case "/a":
			http.Redirect(w, r, "/b", http.StatusMovedPermanently)
		case "/b":
			http.Redirect(w, r, "/c", http.StatusMovedPermanently)
		case "/old-1", "/old-2", "/old-3":
			http.Redirect(w, r, "/", http.StatusMovedPermanently)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	list := filepath.Join(t.TempDir(), "old-urls.txt")
	content := "# old site\nhttps://old.example.com/old-about\n/old-shop\n/blog/post-1\n/a\n/old-1\n/old-2\n/old-3\n/kept,200\n/old-about\n"
	if err := os.WriteFile(list, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 5 * time.Second, OldURLs: list})
	if err != nil {
		t.Fatal(err)
	}
	got := ruleIDs(runChecks(t, target, Migration()))
	want := map[string]struct {
		sev  scanner.Severity
		text string
	}{
		"migration.summary":             {scanner.SeverityInfo, "8 old URL(s): 1 unchanged, 6 redirected, 1 missing"},
		"migration.missing-redirects":   {scanner.SeverityHigh, "/blog/post-1 (404)"},
		"migration.temporary-redirects": {scanner.SeverityMedium, "/old-shop (302)"},
		"migration.redirect-chains":     {scanner.SeverityLow, "/a (2 redirects)"},
		"migration.homepage-redirects":  {scanner.SeverityMedium, "3 old URL(s) end on the home page"},
	}
	for id, w := range want {
		f, ok := got[id]
		if !ok || f.Severity != w.sev || !strings.Contains(f.Evidence, w.text) {
			t.Errorf("%s: present=%v %s %q, want %s with %q", id, ok, f.Severity, f.Evidence, w.sev, w.text)
		}
	}

	plain, _ := scanner.NewTarget(srv.URL, scanner.Options{})
	if _, err := Migration().Run(context.Background(), plain); !errors.Is(err, scanner.ErrNotApplicable) {
		t.Errorf("without --old-urls or --resolve the check must be skipped: %v", err)
	}
}

func TestOldPathsFromSitemap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprintf(w, `<sitemapindex><sitemap><loc>http://%s/pages.xml</loc></sitemap></sitemapindex>`, r.Host)
		case "/pages.xml":
			fmt.Fprint(w, `<urlset><url><loc>https://old.example.com/</loc></url><url><loc>https://old.example.com/urun?id=5</loc></url></urlset>`)
		}
	}))
	defer srv.Close()
	paths, err := oldPaths(context.Background(), srv.URL+"/sitemap.xml")
	if err != nil || strings.Join(paths, " ") != "/ /urun?id=5" {
		t.Errorf("paths = %v, %v", paths, err)
	}
}

func TestDNSTTLBeforeSwitch(t *testing.T) {
	oldDoH := doh
	defer func() { doh = oldDoH }()
	doh = func(_ context.Context, name, typ string) (dohAnswer, error) {
		if typ == "A" {
			return dohAnswer{Answer: []dohRecord{{Type: 1, TTL: 86400, Data: "192.0.2.1"}}}, nil
		}
		return dohAnswer{}, nil
	}
	target, _ := scanner.NewTarget("https://shop.example.com/", scanner.Options{Resolve: map[string]string{"shop.example.com:443": "127.0.0.1"}})
	findings, err := Migration().Run(context.Background(), target)
	if err != nil || len(findings) != 1 || findings[0].RuleID != "migration.dns-ttl" || !strings.Contains(findings[0].Evidence, "86400 s (about 1 day(s))") {
		t.Errorf("dns-ttl: %+v, %v", findings, err)
	}
}
