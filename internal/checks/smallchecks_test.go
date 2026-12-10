package checks

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Errtu0/vulngo/internal/scanner"
)

func TestHSTSPreload(t *testing.T) {
	if _, ok := hstsPreload("p", "max-age=31536000; includeSubDomains; preload"); ok {
		t.Error("a valid preload header needs nothing")
	}
	if f, ok := hstsPreload("p", "max-age=31536000; includeSubDomains"); !ok || f.Severity != scanner.SeverityInfo || !strings.Contains(f.Evidence, "add preload") {
		t.Errorf("eligible without preload: %v %q", ok, f.Evidence)
	}
	if f, ok := hstsPreload("p", "max-age=15552000; preload"); !ok || f.Severity != scanner.SeverityLow {
		t.Errorf("preload without the requirements: %v %s", ok, f.Severity)
	}
	if _, ok := hstsPreload("p", "max-age=15552000"); ok {
		t.Error("a 180-day header without preload is not a preload matter")
	}
}

func TestWeakCiphers(t *testing.T) {
	suite := tls.TLS_RSA_WITH_AES_128_GCM_SHA256
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{CipherSuites: []uint16{suite}, MaxVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	// Can this Go version negotiate the suite at all?
	if c, err := tls.Dial("tcp", u.Host, &tls.Config{InsecureSkipVerify: true, CipherSuites: []uint16{suite}, MaxVersion: tls.VersionTLS12}); err != nil { //nolint:gosec
		t.Skipf("this Go version doesn't negotiate RSA key exchange: %v", err)
	} else {
		c.Close()
	}
	_, port, _ := net.SplitHostPort(u.Host)
	host := "shop.cipher-test.net"
	target, _ := scanner.NewTarget("https://"+net.JoinHostPort(host, port)+"/", scanner.Options{Timeout: 5 * time.Second, Resolve: map[string]string{net.JoinHostPort(host, port): "127.0.0.1"}})
	got := weakCiphers(context.Background(), target, net.JoinHostPort(host, port), host, "https://"+host+"/")
	if len(got) != 1 || got[0].Severity != scanner.SeverityLow || !strings.Contains(got[0].Evidence, "forward secrecy") {
		t.Errorf("weak ciphers: %v", got)
	}
}

func TestDeliveryHints(t *testing.T) {
	old := doh
	defer func() { doh = old }()
	doh = func(_ context.Context, name, typ string) (dohAnswer, error) {
		if name == "v6.shop-example.com" {
			return dohAnswer{Answer: []dohRecord{{Type: 28, Data: "2001:db8::1"}}}, nil
		}
		return dohAnswer{}, nil
	}
	rules := func(host string, h http.Header) string {
		target, _ := scanner.NewTarget("https://"+host+"/", scanner.Options{})
		var ids []string
		for _, f := range deliveryHints(context.Background(), target, &scanner.Response{Header: h}) {
			ids = append(ids, f.RuleID)
		}
		return strings.Join(ids, ",")
	}
	if got := rules("www.shop-example.com", http.Header{"Server": {"nginx"}}); got != "performance.no-cdn,performance.no-http3,performance.no-ipv6" {
		t.Errorf("bare server: %s", got)
	}
	if got := rules("v6.shop-example.com", http.Header{"Cf-Ray": {"8a1b"}, "Alt-Svc": {`h3=":443"; ma=86400`}}); got != "" {
		t.Errorf("Cloudflare with HTTP/3 and IPv6: %s", got)
	}
	if got := rules("v6.shop-example.com", http.Header{"Via": {"1.1 varnish"}}); strings.Contains(got, "no-cdn") {
		t.Errorf("Via: varnish is a CDN: %s", got)
	}
}

func TestHealthDetails(t *testing.T) {
	ok := &scanner.Response{Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{"status":"ok"}`)}
	if _, leak := healthDetails(ok); leak {
		t.Error(`{"status":"ok"} is fine`)
	}
	detailed := &scanner.Response{Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{"status":"UP","components":{"db":{"status":"UP","details":{"database":"PostgreSQL"}},"diskSpace":{"status":"UP"}},"version":"2.3.1"}`)}
	if ev, leak := healthDetails(detailed); !leak || !strings.Contains(ev, "database") {
		t.Errorf("detailed health: %v %q", leak, ev)
	}
}

func TestNetlifyFormsElsewhere(t *testing.T) {
	netlifyHeader := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if netlifyHeader {
			w.Header().Set("X-Nf-Request-Id", "01H")
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>Contact</title></head><body><form name="contact" method="POST" data-netlify="true"><input name="email"><textarea name="msg"></textarea></form></body></html>`)
	}))
	defer srv.Close()
	target := pinnedTarget(t, srv, "agency-site.net")
	main, _ := target.Main(context.Background())
	if f, ok := netlifyForms(context.Background(), target, main); !ok || !strings.Contains(f.Evidence, "not served by Netlify") {
		t.Errorf("Netlify form elsewhere: %v %q", ok, f.Evidence)
	}
	netlifyHeader = true
	target2 := pinnedTarget(t, srv, "agency-site.net")
	main2, _ := target2.Main(context.Background())
	if _, ok := netlifyForms(context.Background(), target2, main2); ok {
		t.Error("on Netlify the form works")
	}
}
