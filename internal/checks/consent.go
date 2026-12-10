package checks

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Errtu0/vulngo/internal/browser"
	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleRejectMissing = scanner.Rule{
		ID: "privacy.reject-missing", Title: "The cookie banner has no Reject button", Severity: scanner.SeverityMedium,
		Description: "The cookie banner lets visitors accept (or open settings) but offers no equally easy way to refuse. Most EU data protection authorities (EDPB cookie banner taskforce, 2023; CNIL) require a Reject button on the first layer, and consent obtained without a real choice is not valid consent under GDPR or KVKK.",
		Remediation: "Add a \"Reject all\" / \"Tümünü reddet\" button next to \"Accept\", with the same size and prominence; most consent platforms have a setting for it.",
		References:  []string{"https://www.edpb.europa.eu/system/files/2023-01/edpb_20230118_report_cookie_banner_taskforce_en.pdf"},
	}
	ruleRejectIgnored = scanner.Rule{
		ID: "privacy.reject-ignored", Title: "Tracking continues after clicking Reject", Severity: scanner.SeverityHigh,
		Description: "vulngo clicked the cookie banner's Reject button (--consent-test), and the page still loaded trackers or set tracking cookies afterwards. The refusal is ignored, which regulators treat as processing without consent.",
		Remediation: "Load analytics and advertising tags only after consent (consent platform blocking, Google Consent Mode default 'denied', tag manager consent triggers) and test the Reject path in a private window.",
	}
)

// rejectControl matches the labels of Reject / Decline / Only-necessary
// buttons in vulngo's market languages.
// consentButtonLabel matches Accept and Settings buttons, listed as evidence.
var consentButtonLabel = regexp.MustCompile(`(?i)kabul|accept|agree|allow|onay|tamam|ok\b|ayar|settings|preferences|tercih|özelleştir|customi`)

var rejectControl = regexp.MustCompile(`(?i)^\s*(?:reddet|tümünü reddet|hepsini reddet|kabul etmiyorum|reject|reject all|decline|decline all|deny|deny all|refuse|refuse all|ablehnen|alle ablehnen|refuser|tout refuser|continuer sans accepter|rechazar|rechazar todo|rifiuta|rifiuta tutto|only necessary|only essential|necessary only|essential only|use necessary cookies only|sadece gerekli|sadece zorunlu|yalnızca gerekli|yalnızca zorunlu|zorunlu çerezler|nur notwendige)`)

// consentChoices checks that a visible cookie banner offers Reject, and with
// --consent-test that clicking it stops tracking.
func consentChoices(ctx context.Context, t *scanner.Target, s *site, pageURL string) []scanner.Finding {
	if s == nil || len(s.pages) == 0 {
		return nil
	}
	start := s.pages[0].page
	var findings []scanner.Finding
	if bannerTextPattern.MatchString(start.text()) {
		var labels []string
		hasReject := false
		for _, el := range append(append([]element{}, start.buttons...), start.anchors...) {
			label := strings.Join(strings.Fields(anyTagPattern.ReplaceAllString(el.inner, " ")), " ")
			if label == "" {
				continue
			}
			if rejectControl.MatchString(label) {
				hasReject = true
				break
			}
			if len(labels) < 4 && len([]rune(label)) <= 30 && consentButtonLabel.MatchString(label) {
				labels = appendOnce(labels, label)
			}
		}
		for _, tag := range start.find("input") {
			if rejectControl.MatchString(tag.attr("value")) {
				hasReject = true
			}
		}
		if !hasReject {
			ev := "a cookie banner is shown without a Reject choice"
			if len(labels) > 0 {
				ev += " (buttons: " + strings.Join(labels, ", ") + ")"
			}
			findings = append(findings, scanner.NewFinding(ruleRejectMissing, pageURL, ev, ""))
		}
	}

	if t.ConsentTest() && browserFor(t).b != nil {
		p, err := renderWith(ctx, t, pageURL, browser.RenderOptions{ClickReject: true})
		if err == nil && p.RejectClicked != "" {
			if f, ok := rejectIgnored(pageURL, p); ok {
				findings = append(findings, f)
			}
		}
	}
	return findings
}

func rejectIgnored(pageURL string, p *browser.Page) (scanner.Finding, bool) {
	var trackersAfter []string
	for _, r := range p.AfterReject {
		for _, tr := range trackers {
			if tr.re.MatchString(r.URL) && !slices.Contains(trackersAfter, tr.name) {
				trackersAfter = append(trackersAfter, tr.name)
			}
		}
	}
	before := map[string]bool{}
	for _, c := range p.Cookies {
		before[c.Name+"@"+c.Domain] = true
	}
	var newCookies []string
	for _, c := range p.CookiesAfterReject {
		if before[c.Name+"@"+c.Domain] {
			continue
		}
		if trackingCookie.MatchString(c.Name) || (c.ThirdParty && hostIn(c.Domain, adCookieDomains)) {
			newCookies = appendOnce(newCookies, c.Name)
		}
	}
	if len(trackersAfter) == 0 && len(newCookies) == 0 {
		return scanner.Finding{}, false
	}
	var parts []string
	if len(trackersAfter) > 0 {
		parts = append(parts, "the page still loaded "+strings.Join(trackersAfter, ", "))
	}
	if len(newCookies) > 0 {
		parts = append(parts, "set "+strings.Join(newCookies, ", "))
	}
	return scanner.NewFinding(ruleRejectIgnored, pageURL, fmt.Sprintf("after clicking %q, %s", p.RejectClicked, strings.Join(parts, " and ")), ""), true
}
