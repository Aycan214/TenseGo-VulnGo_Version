package checks

import (
	"context"
	"strconv"

	"github.com/Errtu0/vulngo/internal/scanner"
)

// siteProfile describes what is at stake on a site. Browser hardening headers
// (CSP, frame protection, HSTS) defend visitors' sessions and the data they
// type; on a brochure site without logins or forms they are good hygiene, not
// a launch blocker, so their severity follows the profile.
type siteProfile struct {
	reason string // why the site is sensitive; empty when it is not
}

func (p siteProfile) sensitive() bool { return p.reason != "" }

// adjust lowers a hardening finding to low on non-sensitive sites and says why
// in the evidence, so the rating is never a mystery.
func (p siteProfile) adjust(f scanner.Finding) scanner.Finding {
	if p.sensitive() {
		f.Evidence += " (the site has " + p.reason + ")"
		return f
	}
	if f.Severity > scanner.SeverityLow {
		f.Severity = scanner.SeverityLow
		f.Evidence += " (rated low: no login, personal-data form or session cookie was found)"
	}
	return f
}

func profileOf(ctx context.Context, t *scanner.Target) siteProfile {
	v, _ := t.Memo("profile", func() (any, error) { return buildProfile(ctx, t), nil })
	return v.(siteProfile)
}

func buildProfile(ctx context.Context, t *scanner.Target) siteProfile {
	if t.Authenticated() {
		return siteProfile{reason: "a login (the scan is authenticated)"}
	}
	main, err := t.Main(ctx)
	if err != nil {
		return siteProfile{}
	}
	for _, c := range main.Cookies {
		if isSensitiveCookie(c.Name) {
			return siteProfile{reason: "a session cookie " + strconv.Quote(c.Name)}
		}
	}
	if !main.IsHTML() {
		return siteProfile{}
	}
	s, err := siteCrawl(ctx, t)
	if err != nil {
		return siteProfile{}
	}
	personalPage := ""
	for _, sp := range s.pages {
		for _, c := range sp.resp.Cookies {
			if isSensitiveCookie(c.Name) {
				return siteProfile{reason: "a session cookie " + strconv.Quote(c.Name)}
			}
		}
		pw, personal := personalFields(sp.page)
		if pw {
			return siteProfile{reason: "a login or sign-up form on " + shortURL(sp.resp.URL)}
		}
		if personal && personalPage == "" {
			personalPage = shortURL(sp.resp.URL)
		}
	}
	if personalPage != "" {
		return siteProfile{reason: "a form collecting personal data on " + personalPage}
	}
	return siteProfile{}
}
