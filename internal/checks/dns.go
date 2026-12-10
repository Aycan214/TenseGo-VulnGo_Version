package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/version"
)

var (
	ruleSPFMissing = scanner.Rule{
		ID: "domain.spf-missing", Title: "No SPF record: anyone can send email as this domain", Severity: scanner.SeverityMedium,
		CWE: "CWE-290", OWASP: owaspA07,
		Description: "Without SPF, receiving mail servers cannot tell which servers may send email for the domain. Phishing mails pretending to come from you are easier, and your own mails (sign-up, password reset) are more likely to land in spam.",
		Remediation: "Publish a TXT record such as `v=spf1 include:_spf.your-mail-provider.com -all`. If the domain never sends email: `v=spf1 -all`.",
		References:  []string{"https://www.cloudflare.com/learning/dns/dns-records/dns-spf-record/"},
	}
	ruleSPFWeak = scanner.Rule{
		ID: "domain.spf-weak", Title: "SPF record does not protect the domain", Severity: scanner.SeverityMedium,
		CWE: "CWE-290", OWASP: owaspA07,
		Description: "The SPF record allows any server to send mail (`+all`), leaves the result neutral (`?all`), has no `all` rule, or exists more than once (which makes SPF invalid).",
		Remediation: "Keep exactly one SPF TXT record and end it with `~all` (soft fail) or `-all` (fail).",
	}
	ruleDMARCMissing = scanner.Rule{
		ID: "domain.dmarc-missing", Title: "No DMARC policy", Severity: scanner.SeverityMedium,
		CWE: "CWE-290", OWASP: owaspA07,
		Description: "DMARC tells receivers what to do with mail that fails SPF/DKIM and sends you reports. Gmail and Yahoo require it for bulk senders, and without it spoofed mail is delivered.",
		Remediation: "Start with a monitoring policy: TXT record `_dmarc.your-domain` = `v=DMARC1; p=none; rua=mailto:dmarc@your-domain`, then move to `p=quarantine` or `p=reject`.",
		References:  []string{"https://dmarc.org/overview/"},
	}
	ruleDMARCNone = scanner.Rule{
		ID: "domain.dmarc-monitor-only", Title: "DMARC policy only monitors (p=none)", Severity: scanner.SeverityLow,
		CWE: "CWE-290", OWASP: owaspA07,
		Description: "`p=none` collects reports but still delivers spoofed mail. It is the right first step, not the end state.",
		Remediation: "Once the reports show your legitimate senders pass, switch to `p=quarantine` and then `p=reject`.",
	}
	ruleMXMissing = scanner.Rule{
		ID: "domain.mx-missing", Title: "Domain cannot receive email", Severity: scanner.SeverityInfo,
		Description: "There is no MX record, so replies to your sign-up or contact emails (and addresses like support@ or security@) bounce.",
		Remediation: "If you want to receive mail on this domain, add MX records from your mail provider.",
	}
	ruleDomainExpiry = scanner.Rule{
		ID: "domain.expiring", Title: "Domain registration expires soon", Severity: scanner.SeverityMedium,
		Description: "When a domain registration expires the site and its email stop working, and the name can be bought by someone else.",
		Remediation: "Renew the domain and enable auto-renew at your registrar; make sure the payment method and contact email are current.",
	}
)

// dnsResolver is the subset of *net.Resolver used here (replaced in tests).
type dnsResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
}

var (
	resolver    dnsResolver = net.DefaultResolver
	rdapBaseURL             = "https://rdap.org/domain/"
	// rdapClient is separate from the target's client on purpose: the user's
	// auth headers (-H) must never be sent to a third party.
	rdapClient = &http.Client{Timeout: 10 * time.Second}
	now        = time.Now
)

type domainCheck struct{}

// Domain checks email authentication DNS records and domain expiry.
func Domain() scanner.Check { return domainCheck{} }

func (domainCheck) ID() string                 { return "domain" }
func (domainCheck) Name() string               { return "Email & domain" }
func (domainCheck) Category() scanner.Category { return scanner.CategoryDomain }
func (domainCheck) Description() string {
	return "SPF, DMARC and DKIM (email spoofing / spam folder), MX, domain registration expiry, CAA and DNSSEC"
}
func (domainCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleSPFMissing, ruleSPFWeak, ruleDMARCMissing, ruleDMARCNone, ruleMXMissing, ruleDomainExpiry, ruleDKIMMissing, ruleCAAMissing, ruleDNSSECMissing, ruleMailTLS, ruleBIMI}
}

func (domainCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	host := strings.ToLower(strings.TrimSuffix(t.URL.Hostname(), "."))
	if isLocalHost(host) || isIPAddress(host) || !strings.Contains(host, ".") {
		return nil, scanner.NotApplicable("needs a public domain name (localhost and IP addresses have no email DNS records)")
	}
	if p := platformSuffix(host); p != "" {
		return nil, scanner.NotApplicable("the site runs on the shared platform domain " + p + ", whose email and domain records belong to the platform")
	}
	return analyzeDomain(ctx, registrableDomain(host))
}

var (
	ruleMailTLS = scanner.Rule{
		ID: "domain.mail-tls", Title: "Incoming mail encryption not enforced (MTA-STS / TLS-RPT)", Severity: scanner.SeverityInfo,
		Description: "The domain receives e-mail but publishes no MTA-STS policy (which tells other mail servers to deliver only over verified TLS) or no TLS-RPT address (where they report delivery problems). Without them, mail to you can be downgraded to plain text on the way.",
		Remediation: "Publish a _mta-sts TXT record and a policy file at https://mta-sts.<domain>/.well-known/mta-sts.txt (start with mode: testing), and a _smtp._tls TXT record with a rua= reporting address.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc8461"},
	}
	ruleBIMI = scanner.Rule{
		ID: "domain.bimi", Title: "No BIMI record for your logo in inboxes", Severity: scanner.SeverityInfo,
		Description: "DMARC is enforced, so the domain can show its logo next to its e-mails in Gmail, Apple Mail and Yahoo with a BIMI record, which makes your mail recognisable and harder to impersonate.",
		Remediation: "Publish default._bimi TXT \"v=BIMI1; l=https://.../logo.svg\" with an SVG Tiny PS logo (Gmail also requires a verified mark certificate).",
	}
)

// mailExtras checks MTA-STS and TLS-RPT for domains that receive mail, and
// BIMI for domains that already enforce DMARC.
func mailExtras(ctx context.Context, domain, loc string, hasMX bool, dmarcPolicy string) []scanner.Finding {
	var out []scanner.Finding
	has := func(name, prefix string) bool {
		txt, err := resolver.LookupTXT(ctx, name)
		if err != nil {
			return false
		}
		for _, r := range txt {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r)), prefix) {
				return true
			}
		}
		return false
	}
	if hasMX {
		var missing []string
		if !has("_mta-sts."+domain, "v=stsv1") {
			missing = append(missing, "MTA-STS (_mta-sts."+domain+")")
		}
		if !has("_smtp._tls."+domain, "v=tlsrptv1") {
			missing = append(missing, "TLS-RPT (_smtp._tls."+domain+")")
		}
		if len(missing) > 0 {
			out = append(out, scanner.NewFinding(ruleMailTLS, loc, "no "+strings.Join(missing, " and "), ""))
		}
	}
	if (dmarcPolicy == "quarantine" || dmarcPolicy == "reject") && !has("default._bimi."+domain, "v=bimi1") {
		out = append(out, scanner.NewFinding(ruleBIMI, loc, "DMARC p="+dmarcPolicy+" but no v=BIMI1 record at default._bimi."+domain, ""))
	}
	return out
}

func analyzeDomain(ctx context.Context, domain string) ([]scanner.Finding, error) {
	var findings []scanner.Finding
	loc := "dns://" + domain + "/"
	failures := 0

	mx, err := resolver.LookupMX(ctx, domain)
	if err != nil && !isNotFound(err) {
		failures++
	}
	hasMX := len(mx) > 0
	sendsMail := hasMX
	if err == nil && !hasMX || isNotFound(err) {
		findings = append(findings, scanner.NewFinding(ruleMXMissing, loc, "no MX record for "+domain, ""))
	}

	txt, err := resolver.LookupTXT(ctx, domain)
	if err != nil && !isNotFound(err) {
		failures++
	} else {
		var spf []string
		for _, r := range txt {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r)), "v=spf1") {
				spf = append(spf, strings.TrimSpace(r))
			}
		}
		if len(spf) > 0 && strings.Join(strings.Fields(strings.ToLower(spf[0])), " ") != "v=spf1 -all" {
			sendsMail = true
		}
		switch {
		case len(spf) == 0:
			f := scanner.NewFinding(ruleSPFMissing, loc, "no TXT record starting with v=spf1 on "+domain, "")
			if !hasMX {
				f.Severity = scanner.SeverityLow
				f.Evidence += " (the domain has no MX either; publish `v=spf1 -all` to forbid sending)"
			}
			findings = append(findings, f)
		case len(spf) > 1:
			findings = append(findings, scanner.NewFinding(ruleSPFWeak, loc, fmt.Sprintf("%d SPF records found; SPF requires exactly one", len(spf)), "multiple"))
		default:
			if f, ok := weakSPF(spf[0], loc); ok {
				findings = append(findings, f)
			}
		}
	}

	dmarcPolicyFound := ""
	dmarc, err := resolver.LookupTXT(ctx, "_dmarc."+domain)
	if err != nil && !isNotFound(err) {
		failures++
	} else {
		policy := ""
		for _, r := range dmarc {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r)), "v=dmarc1") {
				policy = dmarcPolicy(r)
				if policy == "" {
					policy = "none" // p= is required; treat a missing tag as no enforcement
				}
			}
		}
		dmarcPolicyFound = policy
		switch policy {
		case "":
			findings = append(findings, scanner.NewFinding(ruleDMARCMissing, loc, "no v=DMARC1 TXT record at _dmarc."+domain, ""))
		case "none":
			findings = append(findings, scanner.NewFinding(ruleDMARCNone, loc, "_dmarc."+domain+": p=none", ""))
		}
	}
	if failures == 3 {
		return findings, fmt.Errorf("DNS lookups for %s failed", domain)
	}

	findings = append(findings, dnsHardening(ctx, domain, sendsMail)...)
	findings = append(findings, mailExtras(ctx, domain, loc, hasMX, dmarcPolicyFound)...)

	if expiry, ok := domainExpiry(ctx, domain); ok {
		left := expiry.Sub(now())
		days := int(left.Hours() / 24)
		var sev scanner.Severity
		switch {
		case left <= 0:
			sev = scanner.SeverityCritical
		case days < 14:
			sev = scanner.SeverityHigh
		case days < 30:
			sev = scanner.SeverityMedium
		default:
			return findings, ctx.Err()
		}
		f := scanner.NewFinding(ruleDomainExpiry, loc, fmt.Sprintf("%s expires on %s (%d days left)", domain, expiry.UTC().Format("2006-01-02"), days), "")
		f.Severity = sev
		findings = append(findings, f)
	}
	return findings, ctx.Err()
}

func weakSPF(record, loc string) (scanner.Finding, bool) {
	fields := strings.Fields(strings.ToLower(record))
	all := ""
	for _, f := range fields[1:] {
		if strings.HasPrefix(f, "redirect=") {
			return scanner.Finding{}, false // the policy lives in the redirected record
		}
		if strings.HasSuffix(f, "all") && len(f) <= 4 {
			all = f
		}
	}
	switch all {
	case "+all", "all":
		f := scanner.NewFinding(ruleSPFWeak, loc, "SPF ends with "+all+": every server on the internet may send as this domain", "all")
		f.Severity = scanner.SeverityHigh
		return f, true
	case "?all":
		return scanner.NewFinding(ruleSPFWeak, loc, "SPF ends with ?all (neutral): spoofed mail is not rejected", "all"), true
	case "":
		f := scanner.NewFinding(ruleSPFWeak, loc, "SPF record has no all mechanism: "+record, "all")
		f.Severity = scanner.SeverityLow
		return f, true
	}
	return scanner.Finding{}, false
}

func dmarcPolicy(record string) string {
	for _, tag := range strings.Split(record, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(tag), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "p") {
			return strings.ToLower(strings.TrimSpace(v))
		}
	}
	return ""
}

func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// domainExpiry asks RDAP (the successor of WHOIS) for the expiration date.
// Not every registry supports RDAP; failures are silent.
func domainExpiry(ctx context.Context, domain string) (time.Time, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rdapBaseURL+domain, nil)
	if err != nil {
		return time.Time{}, false
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "vulngo/"+version.String())
	resp, err := rdapClient.Do(req)
	if err != nil {
		return time.Time{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return time.Time{}, false
	}
	var doc struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return time.Time{}, false
	}
	for _, e := range doc.Events {
		if e.Action == "expiration" {
			if t, err := time.Parse(time.RFC3339, e.Date); err == nil {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

// Second-level public suffixes common in vulngo's markets. Without the full
// Public Suffix List this is an approximation: shop.example.com.tr maps to
// example.com.tr, app.example.co.uk to example.co.uk.
var multiLabelSuffixes = map[string]bool{
	"com.tr": true, "net.tr": true, "org.tr": true, "edu.tr": true, "gov.tr": true, "gen.tr": true, "biz.tr": true,
	"info.tr": true, "web.tr": true, "av.tr": true, "bel.tr": true, "k12.tr": true, "tv.tr": true, "dr.tr": true,
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true, "me.uk": true, "ltd.uk": true, "plc.uk": true,
	"com.au": true, "net.au": true, "org.au": true, "edu.au": true, "gov.au": true, "co.nz": true, "org.nz": true,
	"co.jp": true, "ne.jp": true, "or.jp": true, "ac.jp": true, "co.kr": true, "or.kr": true,
	"com.br": true, "net.br": true, "org.br": true, "com.ar": true, "com.mx": true, "co.za": true,
	"com.cn": true, "net.cn": true, "org.cn": true, "com.hk": true, "com.tw": true, "com.sg": true, "com.my": true,
	"co.in": true, "net.in": true, "org.in": true, "co.id": true, "co.il": true, "org.il": true, "ac.il": true,
	"com.cy": true, "ac.cy": true, "com.ua": true, "com.pl": true, "com.gr": true, "com.es": true,
}

func registrableDomain(host string) string {
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	if multiLabelSuffixes[strings.Join(labels[len(labels)-2:], ".")] {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

var (
	ruleCAAMissing = scanner.Rule{
		ID: "domain.caa-missing", Title: "No CAA record", Severity: scanner.SeverityInfo,
		Description: "A CAA record lists the certificate authorities allowed to issue certificates for the domain. Without one, any CA may issue a certificate for it, which makes mis-issued certificates more likely.",
		Remediation: "Add a CAA record for the CA you use, e.g. `example.com. CAA 0 issue \"letsencrypt.org\"` (add every CA you use, including your CDN's).",
		References:  []string{"https://letsencrypt.org/docs/caa/"},
	}
	ruleDNSSECMissing = scanner.Rule{
		ID: "domain.dnssec-missing", Title: "DNSSEC is not enabled", Severity: scanner.SeverityInfo,
		Description: "DNSSEC signs DNS answers so resolvers can detect forged records (DNS spoofing / cache poisoning). Many registrars enable it with one click.",
		Remediation: "Enable DNSSEC at your DNS provider and publish the DS record at your registrar (often automatic when both are the same company).",
		References:  []string{"https://www.cloudflare.com/learning/dns/dnssec/how-dnssec-works/"},
	}
	ruleDKIMMissing = scanner.Rule{
		ID: "domain.dkim-not-found", Title: "No DKIM key found", Severity: scanner.SeverityInfo,
		Description: "DKIM signs outgoing mail so receivers can verify it really comes from you; Gmail and Yahoo require it for bulk senders. DKIM keys live under a selector chosen by the mail provider, so only common selectors can be checked from the outside.",
		Remediation: "Enable DKIM signing in your mail provider (Google Workspace, Microsoft 365, your newsletter and transactional mail services) and publish the TXT/CNAME records it gives you.",
		References:  []string{"https://support.google.com/a/answer/174124"},
	}
)

// dkimSelectors used by common mail providers (Google Workspace, Microsoft
// 365, Mailchimp/Mandrill, SendGrid, Zoho, Fastmail, Proton, Yandex…).
var dkimSelectors = []string{"google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2", "default", "dkim", "mail",
	"smtp", "mandrill", "mxvault", "zoho", "zmail", "fm1", "fm2", "protonmail", "protonmail2", "sig1", "everlytickey1", "mailjet"}

var (
	dohURL = "https://cloudflare-dns.com/dns-query"
	doh    = dohLookup
)

type dohAnswer struct {
	Status int         `json:"Status"`
	AD     bool        `json:"AD"` // the resolver validated the answer with DNSSEC
	Answer []dohRecord `json:"Answer"`
}

// dohLookup asks a public DNS-over-HTTPS resolver for record types the Go
// resolver cannot query (CAA) and for the DNSSEC validation flag.
func dohLookup(ctx context.Context, name, typ string) (dohAnswer, error) {
	var ans dohAnswer
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dohURL+"?name="+name+"&type="+typ, nil)
	if err != nil {
		return ans, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := rdapClient.Do(req)
	if err != nil {
		return ans, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ans, fmt.Errorf("DNS-over-HTTPS answered %d", resp.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ans)
	return ans, err
}

// dnsHardening reports CAA, DNSSEC and (for domains that send mail) DKIM.
// Lookup failures are silent: these are informational.
func dnsHardening(ctx context.Context, domain string, sendsMail bool) []scanner.Finding {
	loc := "dns://" + domain + "/"
	var findings []scanner.Finding
	if ans, err := doh(ctx, domain, "CAA"); err == nil && ans.Status == 0 {
		has := false
		for _, a := range ans.Answer {
			has = has || a.Type == 257
		}
		if !has {
			findings = append(findings, scanner.NewFinding(ruleCAAMissing, loc, "no CAA record on "+domain, ""))
		}
	}
	if ans, err := doh(ctx, domain, "SOA"); err == nil && ans.Status == 0 && !ans.AD {
		findings = append(findings, scanner.NewFinding(ruleDNSSECMissing, loc, domain+" is not DNSSEC-signed", ""))
	}
	if sendsMail && !hasDKIM(ctx, domain) {
		findings = append(findings, scanner.NewFinding(ruleDKIMMissing, loc,
			fmt.Sprintf("no DKIM key at %d common selectors (google, selector1, selector2, k1, s1…); your provider may use another selector", len(dkimSelectors)), ""))
	}
	return findings
}

func hasDKIM(ctx context.Context, domain string) bool {
	found := make(chan bool, len(dkimSelectors))
	for _, sel := range dkimSelectors {
		go func() {
			txt, err := resolver.LookupTXT(ctx, sel+"._domainkey."+domain)
			ok := false
			for _, r := range txt {
				l := strings.ToLower(r)
				ok = ok || strings.Contains(l, "v=dkim1") || strings.Contains(l, "p=")
			}
			found <- err == nil && ok
		}()
	}
	for range dkimSelectors {
		if <-found {
			return true
		}
	}
	return false
}

// dohRecord is one answer record of a DNS-over-HTTPS JSON response.
type dohRecord struct {
	Type int    `json:"type"`
	TTL  int    `json:"TTL"`
	Data string `json:"data"`
}
