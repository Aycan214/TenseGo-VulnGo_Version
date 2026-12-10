// Package checks contains vulngo's launch-readiness checks: security, privacy,
// SEO, performance, accessibility, content and email/domain. Every check is
// safe and non-destructive: it only sends GET (and one TRACE) requests to the
// target, including harmless wrong values to the API endpoints it finds and a
// read-only GraphQL introspection query; GETs to the home page of some of its
// subdomains, to links the pages make to other sites and to storage buckets
// they load from; public DNS lookups, RDAP (rdap.org), DNS-over-HTTPS
// (cloudflare-dns.com), certificate-log queries (Cert Spotter, crt.sh) and,
// for WordPress sites, api.wordpress.org. It never submits forms, credentials
// or attack payloads, and never requests endpoints that look state-changing.
package checks

import (
	"fmt"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

// All returns every available check in display order: site checks, then the
// repo-mode code checks.
func All() []scanner.Check {
	return append(Site(), Code()...)
}

// Site returns the checks that scan a URL.
func Site() []scanner.Check {
	return []scanner.Check{
		TLS(),
		Headers(),
		Cookies(),
		CORS(),
		Disclosure(),
		Exposure(),
		Frontend(),
		Methods(),
		Leaks(),
		WordPress(),
		Subdomains(),
		Libraries(),
		Privacy(),
		Legal(),
		SEO(),
		Migration(),
		Indexing(),
		Markup(),
		Performance(),
		Mobile(),
		Accessibility(),
		Contrast(),
		WCAG(),
		Keyboard(),
		Vitals(),
		Assets(),
		Quality(),
		Content(),
		Endpoints(),
		Runtime(),
		Domain(),
	}
}

// Select returns the checks to run given comma-separated --only and --skip lists.
func Select(only, skip string) ([]scanner.Check, error) {
	all := All()
	byID := make(map[string]scanner.Check, len(all))
	ids := make([]string, 0, len(all))
	for _, c := range all {
		byID[c.ID()] = c
		ids = append(ids, c.ID())
	}
	validate := func(list []string, flag string) error {
		for _, id := range list {
			if _, ok := byID[strings.ToLower(id)]; !ok {
				return fmt.Errorf("unknown check %q in %s (available: %s)", id, flag, strings.Join(ids, ", "))
			}
		}
		return nil
	}

	onlyList, skipList := splitList(only), splitList(skip)
	if err := validate(onlyList, "--only"); err != nil {
		return nil, err
	}
	if err := validate(skipList, "--skip"); err != nil {
		return nil, err
	}

	want := make(map[string]bool)
	for _, id := range onlyList {
		want[strings.ToLower(id)] = true
	}
	drop := make(map[string]bool)
	for _, id := range skipList {
		drop[strings.ToLower(id)] = true
	}

	var out []scanner.Check
	for _, c := range all {
		if (len(want) > 0 && !want[c.ID()]) || drop[c.ID()] {
			continue
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no checks selected")
	}
	return out, nil
}
