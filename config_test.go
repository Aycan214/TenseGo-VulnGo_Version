package main

import (
	"flag"
	"io"
	"strings"
	"testing"
	"time"
)

func TestParseConfig(t *testing.T) {
	cfg, err := parseConfig([]byte(`# vulngo settings
fail-on: high
max-pages: 50   # crawl more
skip: [domain, subdomains]
only:
  - seo
  - "privacy"
ignore:
  - rule: headers.csp-missing
    reason: "CSP is set by Cloudflare # not a comment"
  - rule: quality.*
    url: /legacy/*
    reason: old pages, removed in March
    until: 2027-03-31
  -
    rule: seo.noindex
    reason: 'staging until launch'
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.values["fail-on"] != "high" || cfg.values["max-pages"] != "50" {
		t.Errorf("values: %v", cfg.values)
	}
	if strings.Join(cfg.lists["skip"], ",") != "domain,subdomains" || strings.Join(cfg.lists["only"], ",") != "seo,privacy" {
		t.Errorf("lists: %v", cfg.lists)
	}
	if len(cfg.ignore) != 3 {
		t.Fatalf("ignore: %+v", cfg.ignore)
	}
	if cfg.ignore[0].Reason != "CSP is set by Cloudflare # not a comment" {
		t.Errorf("quoted # must not start a comment: %q", cfg.ignore[0].Reason)
	}
	if got := cfg.ignore[1]; got.URL != "/legacy/*" || got.Until.Format("2006-01-02 15:04") != "2027-03-31 23:59" {
		t.Errorf("second entry: %+v", got)
	}
	if cfg.ignore[2].Rule != "seo.noindex" || cfg.ignore[2].Reason != "staging until launch" {
		t.Errorf("third entry: %+v", cfg.ignore[2])
	}

	bad := map[string]string{
		"unknown setting": "fail-onn: high\n",
		"use spaces":      "only:\n\t- seo\n",
		"needs a reason":  "ignore:\n  - rule: seo.noindex\n",
		"until must be":   "ignore:\n  - rule: seo.noindex\n    reason: x\n    until: next week\n",
		"unknown ignore":  "ignore:\n  - rule: seo.noindex\n    reasn: x\n",
		"expected a list": "skip:\n  domain\n",
		"needs a value":   "fail-on:\n",
		"inconsistent":    "ignore:\n  - rule: seo.noindex\n      reason: x\n",
	}
	for want, input := range bad {
		if _, err := parseConfig([]byte(input)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got error %v, want one containing %q", input, err, want)
		}
	}
}

func TestApplyConfigCommandLineWins(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	failOn := fs.String("fail-on", "", "")
	maxPages := fs.Int("max-pages", 20, "")
	timeout := fs.Duration("t", 10*time.Second, "")
	skip := fs.String("skip", "", "")
	for _, name := range []string{"min-severity", "c", "only"} {
		fs.String(name, "", "")
	}
	if err := fs.Parse([]string{"--fail-on", "critical"}); err != nil {
		t.Fatal(err)
	}
	cfg, err := parseConfig([]byte("fail-on: low\nmax-pages: 7\ntimeout: 30s\nskip: [domain]\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.path = ".vulngo.yml"
	if err := applyConfig(fs, cfg); err != nil {
		t.Fatal(err)
	}
	if *failOn != "critical" || *maxPages != 7 || *timeout != 30*time.Second || *skip != "domain" {
		t.Errorf("fail-on=%s max-pages=%d t=%s skip=%s", *failOn, *maxPages, *timeout, *skip)
	}
	fresh := flag.NewFlagSet("t", flag.ContinueOnError)
	fresh.SetOutput(io.Discard)
	fresh.Int("max-pages", 20, "")
	cfg, _ = parseConfig([]byte("max-pages: lots\n"))
	cfg.path = ".vulngo.yml"
	if err := applyConfig(fresh, cfg); err == nil || !strings.Contains(err.Error(), "max-pages") {
		t.Errorf("an invalid value must name the setting, got %v", err)
	}
}
