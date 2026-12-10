package tui

import (
	"strings"
	"testing"

	"github.com/Errtu0/vulngo/internal/checks"
)

func TestChecksFor(t *testing.T) {
	site := checksFor(FormResult{URL: "https://example.com"})
	for _, c := range site {
		if checks.IsCode(c) {
			t.Fatalf("a site scan must not run code check %s (it would only say 'no repository')", c.ID())
		}
	}
	if len(site) != len(checks.Site()) {
		t.Errorf("site scan runs %d checks, want %d", len(site), len(checks.Site()))
	}
	if code := checksFor(FormResult{Repo: "."}); len(code) != len(checks.Code()) {
		t.Errorf("code-only scan runs %d checks, want %d", len(code), len(checks.Code()))
	}
	if both := checksFor(FormResult{URL: "https://example.com", Repo: "."}); len(both) != len(checks.All()) {
		t.Errorf("site and code runs %d checks, want %d", len(both), len(checks.All()))
	}
}

func TestFormBuild(t *testing.T) {
	m := newFormModel()
	if _, err := m.build(); err == nil || !strings.Contains(err.Error(), "URL, a code folder") {
		t.Errorf("an empty form must ask for a URL or a folder: %v", err)
	}
	m.inputs[fieldRepo].SetValue(t.TempDir())
	res, err := m.build()
	if err != nil || res.URL != "" || res.Repo == "" {
		t.Errorf("a folder alone is a code-only scan: %+v %v", res, err)
	}
	m.inputs[fieldRepo].SetValue("Z:/no/such/folder")
	if _, err := m.build(); err == nil {
		t.Error("a missing folder must be rejected before the scan")
	}
	m.inputs[fieldRepo].SetValue("https://github.com/acme/shop/tree/main/backend")
	if res, err := m.build(); err != nil || res.Repo == "" {
		t.Errorf("a GitHub link is accepted as code: %+v %v", res, err)
	}
	m.inputs[fieldRepo].SetValue("http://github.com/acme/shop")
	if _, err := m.build(); err == nil {
		t.Error("an unencrypted http link must be rejected")
	}
	m.inputs[fieldRepo].SetValue("")
	m.inputs[fieldURL].SetValue("example.com")
	if res, err := m.build(); err != nil || res.URL != "https://example.com/" || res.Repo != "" {
		t.Errorf("a URL alone is a site scan: %+v %v", res, err)
	}
}
