package checks

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleNoHTTPS = scanner.Rule{
		ID: "tls.no-https", Title: "Site is served over plain HTTP", Severity: scanner.SeverityHigh,
		CWE: "CWE-319", OWASP: owaspA02,
		Description: "All traffic, including credentials and session cookies, travels unencrypted and can be read or modified on the network.",
		Remediation: "Serve the site over HTTPS (e.g. free certificates from Let's Encrypt) and redirect all HTTP requests to HTTPS.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"},
	}
	ruleNoHTTPSRedirect = scanner.Rule{
		ID: "tls.no-https-redirect", Title: "HTTP does not redirect to HTTPS", Severity: scanner.SeverityMedium,
		CWE: "CWE-319", OWASP: owaspA02,
		Description: "The site answers on plain HTTP without redirecting to HTTPS, so users who type the address or follow old links stay on an unencrypted connection.",
		Remediation: "Return a 301/308 redirect from http:// to the https:// URL for every path, and add an HSTS header on the HTTPS site.",
	}
	ruleCertInvalid = scanner.Rule{
		ID: "tls.cert-invalid", Title: "TLS certificate is not trusted", Severity: scanner.SeverityHigh,
		CWE: "CWE-295", OWASP: owaspA02,
		Description: "Browsers will show a security warning and API clients will refuse to connect (or users will learn to click through warnings, enabling man-in-the-middle attacks).",
		Remediation: "Install a certificate from a trusted CA that covers this hostname, and serve the full certificate chain including intermediates.",
	}
	ruleCertExpired = scanner.Rule{
		ID: "tls.cert-expired", Title: "TLS certificate has expired", Severity: scanner.SeverityHigh,
		CWE: "CWE-298", OWASP: owaspA02,
		Description: "Clients reject expired certificates, so the site is effectively down for browsers and API consumers.",
		Remediation: "Renew the certificate now and automate renewal (e.g. certbot, cert-manager or your cloud provider's managed certificates).",
	}
	ruleCertExpiring = scanner.Rule{
		ID: "tls.cert-expiring", Title: "TLS certificate expires soon", Severity: scanner.SeverityLow,
		CWE: "CWE-298", OWASP: owaspA02,
		Description: "The certificate will expire within 30 days. If renewal is not automated, the site will start failing for all clients.",
		Remediation: "Renew the certificate and set up automated renewal with expiry monitoring.",
	}
	ruleLegacyTLS = scanner.Rule{
		ID: "tls.legacy-protocol", Title: "Deprecated TLS 1.0/1.1 accepted", Severity: scanner.SeverityMedium,
		CWE: "CWE-326", OWASP: owaspA02,
		Description: "TLS 1.0 and 1.1 are deprecated (RFC 8996) and have known weaknesses. Accepting them allows downgrade attacks and fails compliance checks such as PCI DSS.",
		Remediation: "Allow only TLS 1.2 and 1.3. Nginx: `ssl_protocols TLSv1.2 TLSv1.3;`  Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`.",
	}
)

type tlsCheck struct{}

// TLS checks HTTPS usage, certificate validity and protocol versions.
func TLS() scanner.Check { return tlsCheck{} }

func (tlsCheck) ID() string   { return "tls" }
func (tlsCheck) Name() string { return "TLS & HTTPS" }
func (tlsCheck) Description() string {
	return "HTTPS usage, HTTP->HTTPS redirect, certificate trust and expiry, legacy TLS versions"
}
func (tlsCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleNoHTTPS, ruleNoHTTPSRedirect, ruleCertInvalid, ruleCertExpired, ruleCertExpiring, ruleLegacyTLS, ruleIncompleteChain, ruleWeakCipher}
}

func (tlsCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	host := t.URL.Hostname()
	local := isLocalHost(host)

	if t.URL.Scheme == "http" {
		if local {
			return nil, nil // plain HTTP on a dev machine is expected
		}
		return []scanner.Finding{scanner.NewFinding(ruleNoHTTPS, t.URL.String(), "target URL uses http://", "")}, nil
	}

	port := t.URL.Port()
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(host, port)
	origin := t.Origin() + "/"
	var findings []scanner.Finding
	var modernErr error

	// The chain exactly as the server sends it. Verification can't tell: on
	// Windows and macOS the system verifier downloads a missing intermediate
	// (like browsers do), while curl, Node, Python, Java and webhooks fail.
	var presented []*x509.Certificate
	if !local {
		probe := &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec // reading the presented chain only
		if st, err := handshake(ctx, t, addr, probe); err == nil {
			presented = st.PeerCertificates
		}
	}
	chainMissing := incompleteChain(presented)
	if chainMissing {
		findings = append(findings, scanner.NewFinding(ruleIncompleteChain, origin, chainEvidence(presented), ""))
	}

	state, err := handshake(ctx, t, addr, &tls.Config{ServerName: host, RootCAs: t.RootCAs(), MinVersion: tls.VersionTLS12})
	switch {
	case err == nil:
		leaf := state.PeerCertificates[0]
		left := time.Until(leaf.NotAfter)
		if left < 30*24*time.Hour {
			f := scanner.NewFinding(ruleCertExpiring, origin,
				fmt.Sprintf("certificate for %s expires %s (in %d days)", leaf.Subject.CommonName, leaf.NotAfter.UTC().Format("2006-01-02"), int(left.Hours()/24)), "")
			if left < 7*24*time.Hour {
				f.Severity = scanner.SeverityMedium
			}
			findings = append(findings, f)
		}
	case scanner.IsCertificateError(err):
		var invalid x509.CertificateInvalidError
		if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
			findings = append(findings, scanner.NewFinding(ruleCertExpired, origin, err.Error(), ""))
		} else if !chainMissing { // the missing intermediate is the reason, already reported
			f := scanner.NewFinding(ruleCertInvalid, origin, err.Error(), "")
			if local {
				f.Severity = scanner.SeverityInfo // self-signed dev certificates are normal locally
			}
			findings = append(findings, f)
		}
	case ctx.Err() != nil:
		return nil, ctx.Err()
	default:
		// Either the server refuses TLS 1.2+ (some old servers just close the
		// connection instead of sending an alert) or something else is wrong.
		// The legacy probe below tells the two apart.
		modernErr = err
	}

	legacy := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, //nolint:gosec // only probing which protocol versions are accepted
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS11,
		CipherSuites:       legacyCipherSuites,
	}
	legacyState, legacyErr := handshake(ctx, t, addr, legacy)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	switch {
	case legacyErr == nil && modernErr != nil:
		f := scanner.NewFinding(ruleLegacyTLS, origin,
			fmt.Sprintf("server only supports legacy TLS: accepted %s but refused TLS 1.2+ (%v)", describeTLS(legacyState), modernErr), "modern-missing")
		f.Severity = scanner.SeverityHigh
		findings = append(findings, f)
	case legacyErr == nil:
		findings = append(findings, scanner.NewFinding(ruleLegacyTLS, origin, "server accepted "+describeTLS(legacyState), ""))
	case modernErr != nil && isProtocolVersionError(modernErr):
		// No TLS 1.2+ and no protocol we can still speak either.
		f := scanner.NewFinding(ruleLegacyTLS, origin, "server does not support TLS 1.2 or newer: "+modernErr.Error(), "modern-missing")
		f.Severity = scanner.SeverityHigh
		findings = append(findings, f)
	case modernErr != nil:
		return nil, fmt.Errorf("TLS handshake with %s: %w", addr, modernErr)
	}

	if !local {
		if f, ok := checkHTTPRedirect(ctx, t, host); ok {
			findings = append(findings, f)
		}
		findings = append(findings, weakCiphers(ctx, t, addr, host, origin)...)
	}
	return findings, nil
}

var ruleWeakCipher = scanner.Rule{
	ID: "tls.weak-cipher", Title: "Weak TLS cipher suites accepted", Severity: scanner.SeverityMedium, CWE: "CWE-327", OWASP: "A02:2021",
	Description: "The server agrees to old cipher suites when a client offers only those: 3DES (Sweet32 attack, broken for long connections) or RSA key exchange without forward secrecy (a stolen server key decrypts all recorded past traffic). Modern browsers don't use them, but attackers can force old clients onto them.",
	Remediation: "Allow only ECDHE suites with AES-GCM or ChaCha20-Poly1305 for TLS 1.2 (TLS 1.3 suites are always safe); Mozilla's SSL Configuration Generator gives ready configs for nginx, Apache and others.",
	References:  []string{"https://ssl-config.mozilla.org/"},
}

// weakCiphers offers only weak suites, one family at a time, over TLS 1.2.
func weakCiphers(ctx context.Context, t *scanner.Target, addr, host, origin string) []scanner.Finding {
	families := []struct {
		name   string
		suites []uint16
		sev    scanner.Severity
	}{
		{"3DES (Sweet32)", []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA}, scanner.SeverityMedium},
		{"RSA key exchange without forward secrecy", []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA}, scanner.SeverityLow},
	}
	var out []scanner.Finding
	for _, fam := range families {
		cfg := &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: fam.suites} //nolint:gosec // probing what the server accepts
		st, err := handshake(ctx, t, addr, cfg)
		if err != nil {
			continue
		}
		f := scanner.NewFinding(ruleWeakCipher, origin, "server accepted "+tls.CipherSuiteName(st.CipherSuite)+" ("+fam.name+")", fam.name)
		f.Severity = fam.sev
		out = append(out, f)
	}
	return out
}

func checkHTTPRedirect(ctx context.Context, t *scanner.Target, host string) (scanner.Finding, bool) {
	httpURL := "http://" + host + "/"
	resp, err := t.Do(ctx, scanner.Request{URL: httpURL, NoRedirect: true, MaxBody: 4 << 10})
	if err != nil {
		return scanner.Finding{}, false // nothing listening on port 80 is fine
	}
	loc := resp.Header.Get("Location")
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && strings.HasPrefix(strings.ToLower(loc), "https://") {
		return scanner.Finding{}, false
	}
	evidence := fmt.Sprintf("GET %s returned %d", httpURL, resp.StatusCode)
	if loc != "" {
		evidence += " with Location: " + loc
	}
	return scanner.NewFinding(ruleNoHTTPSRedirect, httpURL, evidence, ""), true
}

func handshake(ctx context.Context, t *scanner.Target, addr string, cfg *tls.Config) (*tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, t.Timeout())
	defer cancel()
	raw, err := t.DialContext(ctx, "tcp", addr) // honours --resolve
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := conn.ConnectionState()
	return &st, nil
}

// legacyCipherSuites lists every suite Go can negotiate on TLS 1.0/1.1. It
// includes the insecure ones (RSA key exchange, 3DES, RC4) that Go no longer
// offers by default: servers old enough to accept TLS 1.0 often support nothing
// else, and the default list would let them pass unnoticed.
var legacyCipherSuites = func() []uint16 {
	var ids []uint16
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, s := range list {
			if slices.ContainsFunc(s.SupportedVersions, func(v uint16) bool { return v <= tls.VersionTLS11 }) {
				ids = append(ids, s.ID)
			}
		}
	}
	return ids
}()

func describeTLS(st *tls.ConnectionState) string {
	return fmt.Sprintf("a %s handshake (cipher %s)", tlsVersionName(st.Version), tls.CipherSuiteName(st.CipherSuite))
}

func isProtocolVersionError(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "protocol version") || strings.Contains(msg, "no supported versions")
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("TLS 0x%04x", v)
	}
}
