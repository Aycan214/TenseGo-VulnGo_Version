package checks

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Errtu0/vulngo/internal/browser"
	"github.com/Errtu0/vulngo/internal/scanner"
)

// A Turkish shop with typical legal gaps.
var turkishShop = map[string]string{
	"/": `<html lang="tr"><head><title>Kupa Dükkanı - el yapımı kupalar</title>
<script async src="https://www.googletagmanager.com/gtag/js?id=G-SHOP1"></script></head><body>
<h1>El yapımı kupalar</h1><p>Mavi kupa 249,90 TL</p><button>Sepete ekle</button>
<form action="/iletisim-gonder" method="post"><input type="email" name="email"><input type="tel" name="telefon">
<label><input type="checkbox" name="kvkk"> KVKK aydınlatma metnini okudum ve kabul ediyorum</label><button>Gönder</button></form>
<form action="/teklif" method="post"><input type="email" name="email"><input type="tel" name="tel"><button>Teklif al</button></form>
<form action="/bulten" method="post"><p>Bültenimize abone olun</p><input type="email" name="email"><button>Abone ol</button></form>
<footer><a href="/kvkk-aydinlatma-metni">KVKK Aydınlatma Metni</a> <a href="/iletisim">İletişim</a></footer></body></html>`,
	"/kvkk-aydinlatma-metni": `<html lang="tr"><head><title>KVKK Aydınlatma Metni</title></head><body><h1>Aydınlatma Metni</h1><p>` +
		strings.Repeat("Kupa Dükkanı olarak veri sorumlusu sıfatıyla kişisel verilerinizi siparişlerinizi teslim etmek amacıyla işliyoruz ve kargo firmalarına aktarıyoruz. ", 6) + `</p></body></html>`,
	"/iletisim": `<html lang="tr"><head><title>İletişim - Kupa Dükkanı</title></head><body><h1>İletişim</h1>
<p>Atatürk Caddesi No: 5, İzmir</p><p>Telefon: +90 232 555 12 34</p><p>E-posta: destek@kupadukkani.example</p></body></html>`,
}

func TestLegalTurkishShop(t *testing.T) {
	rdap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"country":"DE","name":"HETZNER-NBG1-DC3"}`)
	}))
	defer rdap.Close()
	oldRDAP := rdapIPURL
	defer func() { rdapIPURL = oldRDAP }()
	rdapIPURL = rdap.URL + "/ip/"

	handler := siteHandler(t, turkishShop)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.SetCookie(w, &http.Cookie{Name: "_ga", Value: "GA1.1.1", Path: "/"})
		}
		handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	got := ruleIDs(runChecks(t, pinnedTarget(t, srv, "kupadukkani.com.tr"), Legal()))
	want := map[string]struct {
		sev  scanner.Severity
		text string
	}{
		"legal.notice-incomplete":        {scanner.SeverityMedium, "KVKK md. 10"},
		"legal.consent-bundled":          {scanner.SeverityMedium, "aydınlatma metnini okudum ve kabul"},
		"legal.form-notice-missing":      {scanner.SeverityLow, "without a link to the privacy notice"},
		"legal.cookie-policy-incomplete": {scanner.SeverityLow, "_ga"},
		"legal.terms-missing":            {scanner.SeverityLow, "no terms"},
		"legal.shop-info-missing":        {scanner.SeverityMedium, "MERSİS number"},
		"legal.distance-sales-missing":   {scanner.SeverityLow, "mesafeli satış sözleşmesi"},
		"legal.newsletter-consent":       {scanner.SeverityLow, "consent checkbox"},
		"legal.transfers-abroad":         {scanner.SeverityInfo, "Google Tag Manager (US)"},
		"legal.server-country":           {scanner.SeverityInfo, "in DE (network HETZNER-NBG1-DC3)"},
	}
	for id, w := range want {
		f, ok := got[id]
		if !ok || f.Severity != w.sev || !strings.Contains(f.Evidence, w.text) {
			t.Errorf("%s: present=%v %s %q, want %s with %q", id, ok, f.Severity, f.Evidence, w.sev, w.text)
		}
	}
	notice := got["legal.notice-incomplete"].Evidence
	if !strings.Contains(notice, "collection method and legal basis") || !strings.Contains(notice, "rights under article 11") || strings.Contains(notice, "identity of the data controller") {
		t.Errorf("notice evidence must list exactly what is missing: %q", notice)
	}
	shop := got["legal.shop-info-missing"].Evidence
	for _, item := range []string{"trade name", "KEP address", "professional chamber"} {
		if !strings.Contains(shop, item) {
			t.Errorf("shop info should miss %s: %q", item, shop)
		}
	}
	for _, item := range []string{"e-mail", "phone", "head office address"} {
		if strings.Contains(shop, item+",") || strings.HasSuffix(shop, item) {
			t.Errorf("%s is on the contact page: %q", item, shop)
		}
	}
}

func TestLegalGermanSite(t *testing.T) {
	pages := map[string]string{
		"/": `<html lang="de"><head><title>Tassen online kaufen</title></head><body><h1>Tassen</h1>
<p>Blaue Tasse 24,90 €</p><button>In den Warenkorb</button><a href="/datenschutz">Datenschutz</a> <a href="/agb">AGB</a> <a href="/widerruf">Widerrufsbelehrung</a></body></html>`,
	}
	srv := httptest.NewServer(siteHandler(t, pages))
	defer srv.Close()
	got := ruleIDs(runChecks(t, newTarget(t, srv.URL, 2), Legal()))
	if f, ok := got["legal.impressum-missing"]; !ok || f.Severity != scanner.SeverityMedium {
		t.Errorf("impressum: %+v", f)
	}
	if f, ok := got["legal.accessibility-statement"]; !ok || f.Severity != scanner.SeverityInfo {
		t.Errorf("accessibility statement: %+v", f)
	}
	for _, id := range []string{"legal.terms-missing", "legal.distance-sales-missing", "legal.shop-info-missing"} {
		if f, ok := got[id]; ok {
			t.Errorf("unexpected %s on a German shop with AGB and Widerruf links: %s", id, f.Evidence)
		}
	}
}

func TestRejectMissing(t *testing.T) {
	banner := `<html lang="tr"><head><title>Site</title></head><body><div class="cookie-bar">Bu sitede çerezler kullanılır. Devam ederek kabul edersiniz.
<button>Kabul Et</button><button>Ayarlar</button></div></body></html>`
	srv := httptest.NewServer(siteHandler(t, map[string]string{"/": banner}))
	defer srv.Close()
	f, ok := ruleIDs(runChecks(t, newTarget(t, srv.URL, 1), Privacy()))["privacy.reject-missing"]
	if !ok || !strings.Contains(f.Evidence, "Kabul Et, Ayarlar") {
		t.Errorf("reject-missing: present=%v %q", ok, f.Evidence)
	}

	fair := strings.Replace(banner, "<button>Ayarlar</button>", "<button>Tümünü reddet</button>", 1)
	srv2 := httptest.NewServer(siteHandler(t, map[string]string{"/": fair}))
	defer srv2.Close()
	if f, ok := ruleIDs(runChecks(t, newTarget(t, srv2.URL, 1), Privacy()))["privacy.reject-missing"]; ok {
		t.Errorf("a banner with a Reject button must pass: %q", f.Evidence)
	}
}

func TestRejectIgnored(t *testing.T) {
	if testing.Short() {
		t.Skip("browser tests are skipped with -short")
	}
	if _, err := browser.Find(""); err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	// Clicking "Reddet" still loads Google Analytics and sets _ga. The
	// analytics host is mapped to 127.0.0.1 so nothing leaves the machine.
	page := `<html lang="tr"><head><title>Site</title></head><body><h1>Merhaba</h1>
<div id="cb">Bu site çerez kullanır. <button id="ok">Kabul et</button> <button id="no">Reddet</button></div>
<script>document.getElementById('no').addEventListener('click', () => {
  document.cookie = "_ga=GA1.1.42; path=/";
  const s = document.createElement('script'); s.src = 'https://www.google-analytics.com/analytics.js'; document.head.appendChild(s);
  document.getElementById('cb').remove();
});</script></body></html>`
	srv := httptest.NewServer(siteHandler(t, map[string]string{"/": page}))
	defer srv.Close()
	target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 10 * time.Second, MaxPages: 1, Browser: "on", ConsentTest: true,
		Resolve: map[string]string{"www.google-analytics.com:443": "127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	f, ok := ruleIDs(runChecks(t, target, Privacy()))["privacy.reject-ignored"]
	if !ok || f.Severity != scanner.SeverityHigh || !strings.Contains(f.Evidence, `after clicking "Reddet"`) ||
		!strings.Contains(f.Evidence, "Google Analytics") || !strings.Contains(f.Evidence, "_ga") {
		t.Errorf("reject-ignored: present=%v %s %q", ok, f.Severity, f.Evidence)
	}
}
