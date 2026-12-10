package checks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Errtu0/vulngo/internal/scanner"
)

func goLiveHandler(fakeKey string, devServer bool) http.Handler {
	head := `<script src="/app.js"></script><script>const stripe = Stripe('` + fakeKey + `')</script>`
	if devServer {
		head += `<script type="module" src="/@vite/client"></script>`
	}
	pages := map[string]string{
		"/": `<html><head><title>Shop</title>` + head + `</head><body><a href="/contact">Contact</a> <a href="/signup">Sign up</a> <a href="/news">News</a>
<form action="/search" method="get"><input type="search" name="q"></form>
<form method="post" action="/login"><input type="email" name="email"><input type="password" name="password"><button>Log in</button></form></body></html>`,
		"/contact": `<html><head><title>Contact</title></head><body><form method="post" action="/contact"><input name="name"><input type="email" name="email"><textarea name="message"></textarea><button>Send</button></form></body></html>`,
		"/signup":  `<html><head><title>Sign up</title><script src="https://www.google.com/recaptcha/api.js" async defer></script></head><body><form method="post" action="/signup"><input name="name"><input type="email" name="email"><input type="password" name="password"><div class="g-recaptcha" data-sitekey="x"></div><button>Create</button></form></body></html>`,
		"/news":    `<html><head><title>News</title></head><body><form method="post" action="/subscribe"><input type="email" name="email"><input type="text" name="_gotcha" style="display:none"><button>Subscribe</button></form></body></html>`,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app.js" {
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `console.warn("Download the React DevTools for a better development experience")`)
			return
		}
		body, ok := pages[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, body)
	})
}

func TestGoLiveSiteChecks(t *testing.T) {
	fakeKey := "pk_" + "test_" + strings.Repeat("51Hx9Kq", 4)
	srv := httptest.NewServer(goLiveHandler(fakeKey, false))
	defer srv.Close()
	got := ruleIDs(runChecks(t, pinnedTarget(t, srv, "shop.acme-store.net"), Content(), Performance()))

	pay, ok := got["content.payment-test-mode"]
	if !ok || pay.Severity != scanner.SeverityHigh || !strings.Contains(pay.Evidence, "Stripe test key") || strings.Contains(pay.Evidence, fakeKey) {
		t.Errorf("payment test mode: %v %s %q", ok, pay.Severity, pay.Evidence)
	}
	dev, ok := got["performance.dev-build"]
	if !ok || dev.Severity != scanner.SeverityMedium || !strings.Contains(dev.Evidence, "React development build") {
		t.Errorf("dev build: %v %s %q", ok, dev.Severity, dev.Evidence)
	}
	spam, ok := got["content.form-spam"]
	if !ok || !strings.Contains(spam.Evidence, "/contact") || strings.Contains(spam.Evidence, "/signup") || strings.Contains(spam.Evidence, "/news") {
		t.Errorf("only the contact form lacks protection (sign-up has reCAPTCHA, the newsletter a honeypot, search and login don't count): %v %q", ok, spam.Evidence)
	}

	// A dev server with hot reload is worse than a dev build.
	srv2 := httptest.NewServer(goLiveHandler(fakeKey, true))
	defer srv2.Close()
	got = ruleIDs(runChecks(t, pinnedTarget(t, srv2, "shop.acme-store.net"), Performance()))
	if f := got["performance.dev-build"]; f.Severity != scanner.SeverityHigh || f.Title != "Development server running in production" || !strings.Contains(f.Evidence, "Vite dev server") {
		t.Errorf("dev server: %s %q %q", f.Severity, f.Title, f.Evidence)
	}

	// On a local or staging site, test keys are expected.
	local, _ := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 5 * time.Second})
	got = ruleIDs(runChecks(t, local, Content()))
	if f := got["content.payment-test-mode"]; f.Severity != scanner.SeverityInfo {
		t.Errorf("test keys on localhost are informational: %s", f.Severity)
	}
}

func TestIncompleteCertificateChain(t *testing.T) {
	host := "shop.chain-test.net"
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	mk := func(tmpl, parent *x509.Certificate, pub, signer any) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	now := time.Now()
	rootKey, interKey, leafKey := newKey(), newKey(), newKey()
	rootT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root := mk(rootT, rootT, &rootKey.PublicKey, rootKey)
	interT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Intermediate R1"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	inter := mk(interT, root, &interKey.PublicKey, rootKey)
	leafT := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IssuingCertificateURL: []string{"http://ca.example/r1.der"}}
	leaf := mk(leafT, inter, &leafKey.PublicKey, interKey)
	roots := x509.NewCertPool()
	roots.AddCert(root)

	scan := func(chain ...*x509.Certificate) map[string]scanner.Finding {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		cert := tls.Certificate{PrivateKey: leafKey, Leaf: leaf}
		for _, c := range chain {
			cert.Certificate = append(cert.Certificate, c.Raw)
		}
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		srv.StartTLS()
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		_, port, _ := net.SplitHostPort(u.Host)
		target, err := scanner.NewTarget("https://"+net.JoinHostPort(host, port)+"/", scanner.Options{
			Timeout: 5 * time.Second, RootCAs: roots, Resolve: map[string]string{net.JoinHostPort(host, port): "127.0.0.1"}})
		if err != nil {
			t.Fatal(err)
		}
		return ruleIDs(runChecks(t, target, TLS()))
	}

	got := scan(leaf) // only the site certificate
	if f, ok := got["tls.incomplete-chain"]; !ok || !strings.Contains(f.Evidence, `"Test Intermediate R1"`) || !strings.Contains(f.Evidence, "ca.example") {
		t.Errorf("incomplete chain: %v %q", ok, f.Evidence)
	}
	if _, ok := got["tls.cert-invalid"]; ok {
		t.Error("the missing intermediate is the reason; it must not also be reported as an untrusted certificate")
	}
	got = scan(leaf, inter) // full chain
	if _, ok := got["tls.incomplete-chain"]; ok {
		t.Error("a full chain is complete")
	}
	if f, ok := got["tls.cert-invalid"]; ok {
		t.Errorf("the full chain is trusted: %s", f.Evidence)
	}
}

func TestCodePaymentTestMode(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"src/pay.js":       "const iyzipay = new Iyzipay({ uri: 'https://sandbox-api.iyzipay.com' })\n",
		"src/pay2.js":      "const uri = process.env.NODE_ENV === 'production' ? 'https://api.iyzipay.com' : 'https://sandbox-api.iyzipay.com'\n",
		"odeme/paytr.php":  "<?php\n$merchant_id = getenv('PAYTR_MERCHANT_ID');\n$test_mode = 1;\n",
		".env.production":  "STRIPE_SECRET_KEY=sk_" + "test_" + strings.Repeat("Ab3", 8) + "\nIYZICO_BASE_URL=https://sandbox-api.iyzipay.com\n",
		".env.development": "STRIPE_SECRET_KEY=sk_" + "test_" + strings.Repeat("Ab3", 8) + "\n",
	})
	var cfg scanner.Check
	for _, c := range Code() {
		if c.ID() == "config" {
			cfg = c
		}
	}
	got := byRule(runCode(t, dir, cfg))
	loc := locations(got["config.payment-test-mode"])
	for _, want := range []string{"src/pay.js:1", "odeme/paytr.php:3", ".env.production:1", ".env.production:2"} {
		if !strings.Contains(" "+loc+" ", " "+want+" ") {
			t.Errorf("missing %s in %s", want, loc)
		}
	}
	if strings.Contains(loc, "pay2.js") || strings.Contains(loc, ".env.development") {
		t.Errorf("an environment switch and development files are fine: %s", loc)
	}
	for _, f := range got["config.payment-test-mode"] {
		if strings.Contains(f.Evidence, "Ab3Ab3") {
			t.Errorf("key value printed: %s", f.Evidence)
		}
	}
}
