// Command vulnerable-app is an INTENTIONALLY INSECURE demo server for trying
// vulngo locally and for the CI smoke test. Never expose it to a network.
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"flag"
	"fmt"
	"image"
	"image/png"
	"log"
	"math/rand/v2"
	"net/http"
	"net/http/pprof"
	"os"
	"strconv"
	"strings"
	"time"
)

// Fake credentials are assembled at runtime so secret scanners (and GitHub
// push protection) don't flag this repository.
var (
	fakeStripeKey = "sk_" + "live_" + strings.Repeat("4eC39HqLyjWDarjtT1zdp7dc", 1)
	// A Stripe test key in the production bundle: checkout takes no real money.
	fakeStripeTestKey = "pk_" + "test_" + strings.Repeat("51DemoKq", 4)
	fakeDBPass        = "demo-" + "password"
	// A Supabase service_role JWT: the admin key that bypasses row-level
	// security, shipped to the browser (a classic in AI-generated apps).
	fakeServiceRole = jwtPart(`{"alg":"HS256","typ":"JWT"}`) + "." + jwtPart(`{"iss":"supabase","ref":"demo","role":"service_`+`role"}`) + "." + strings.Repeat("D", 43)
)

// The page also carries typical launch mistakes: a leftover staging noindex,
// no description/viewport/lang, placeholder text, a dead link and an outdated
// jQuery from a CDN.
// It also loads analytics without a consent banner, uses Google Fonts, has an
// image without alt text and an icon-only link, and has no privacy policy.
const page = `<!DOCTYPE html>
<html><head><title>Demo Shop</title>
<script src="/static/vendor.js"></script>
<meta name="robots" content="noindex, nofollow">
<link href="https://fonts.googleapis.com/css2?family=Inter&display=swap" rel="stylesheet">
<style>@font-face { font-family: DemoBrand; src: url(/static/brand.woff2); } h1 { font-family: DemoBrand, sans-serif; }</style>
<script async src="https://www.googletagmanager.com/gtag/js?id=G-DEMO000000"></script>
<script>window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}gtag('js',new Date());gtag('config','G-DEMO000000');</script>
</head>
<body>
<h1>Demo Shop (intentionally vulnerable)</h1>
<img src="/static/hero.jpg">
<img src="/static/thumb.png" width="120" height="68" alt="Bestseller">
<ul class="badges"><span>Bestseller</span><span>Free returns</span></ul>
<p>New this week: test product (blue mug), more coming soon.</p>
<script type="application/ld+json">{"@context": "https://schema.org", "@type": "Organization", "name": "Demo Shop",}</script>
<p>Lorem ipsum dolor sit amet, consectetur adipiscing elit.</p>
<nav><a href="/pricing">Pricing</a> <a href="/uploads/">Downloads</a> <a href="/about">About</a> <a href="/signup">Sign up</a></nav>
<footer><a href="https://instagram.com/demo-shop"><i class="icon-instagram"></i></a>
<p style="color:#b8b8b8">Free shipping on orders over 50 EUR. Prices include VAT.</p>
<p>© 2023 Demo Shop</p>
<form action="/login"><input name="user" placeholder="User"> <input type="password" name="pass" placeholder="Password"> <button>Log in</button></form>
<a href="/account?access_token=demo1234token5678">My account</a>
<form action="/newsletter" method="post"><p>Subscribe to our newsletter</p><input type="email" name="email" placeholder="E-mail"> <button>Subscribe</button></form></footer>
<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>
<script src="/static/app.js"></script>
</body></html>`

// Inner pages: a copied title, a canonical pointing at the staging host, a
// sign-up form without labels, a table too wide for phones and a dead link.
const aboutPage = `<!DOCTYPE html>
<html><head><title>Demo Shop</title><link rel="canonical" href="https://staging.demo-shop.example/about"></head>
<body><h1>About us</h1><p>We sell demo things.</p><a href="/team">Our team</a></body></html>`

const signupPage = `<!DOCTYPE html>
<html><head><title>Sign up - Demo Shop</title><meta name="viewport" content="width=device-width, user-scalable=no"></head>
<body><h1>Create an account</h1>
<form action="/signup" method="post">
<input type="email" name="email"> <input type="password" name="password">
<button><svg viewBox="0 0 10 10"><path d="M1 5h8"/></svg></button>
<table style="width:760px"><tr><td>Plan</td><td>Monthly price</td><td>Yearly price</td></tr></table>
</form></body></html>`

const sitemap = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>http://%[1]s/</loc></url><url><loc>http://%[1]s/about</loc></url><url><loc>http://%[1]s/discontinued</loc></url>
</urlset>`

func main() {
	addr := flag.String("addr", "127.0.0.1:8088", "listen address (keep it on localhost)")
	flag.Parse()

	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodTrace {
			// Echo the request back (cross-site tracing).
			w.Header().Set("Content-Type", "message/http")
			fmt.Fprintf(w, "TRACE %s HTTP/1.1\r\n", r.URL.RequestURI())
			for k, v := range r.Header {
				fmt.Fprintf(w, "%s: %s\r\n", k, strings.Join(v, ","))
			}
			return
		}
		if r.URL.Path != "/" {
			// Leaky 404 handler with a stack trace.
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprintf(w, "panic: route not found: %s\n\ngoroutine 1 [running]:\nmain.router(0xc000012345)\n\t/srv/shop/router.go:42 +0x1d\n", r.URL.Path)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "demo-session", Path: "/"})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, page)
	})

	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		// A cart call to an API route that doesn't exist, and a newsletter
		// widget that crashes because its element is missing.
		fmt.Fprintf(w, "const stripe = %q;\nconst supabaseAdmin = %q;\nconst stripePublic = %q;\nconst API = \"http://localhost:3000/api\";\n"+
			"fetch('/api/listings/7').then(r => r.json()).then(l => console.log(l.title));\n"+
			"fetch('/api/cart').then(r => r.json()).then(c => console.log(c.items.length)).catch(e => console.error('cart failed', e.message));\n"+
			"document.querySelector('#newsletter').addEventListener('submit', () => {});\n"+
			"console.log('checkout ready');\n//# sourceMappingURL=app.js.map\n", fakeStripeKey, fakeServiceRole, fakeStripeTestKey)
	})
	html := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, body)
		}
	}
	// A listing API without input validation: a non-numeric ID panics and
	// the stack trace reaches the client.
	mux.HandleFunc("/api/listings/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/listings/")
		if _, err := strconv.Atoi(id); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, "panic: strconv.Atoi: parsing %q: invalid syntax\n\ngoroutine 7 [running]:\nmain.listing(0xc000098000)\n\t/srv/shop/api.go:31 +0x2a\n", id)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":%s,"title":"Blue mug","price":24.9}`, id)
	})
	// GraphQL with introspection left on.
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Query().Get("query"), "__schema") {
			fmt.Fprint(w, `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"},{"name":"AdminSettings"}]}}}`)
			return
		}
		fmt.Fprint(w, `{"errors":[{"message":"query missing"}]}`)
	})
	// Site migration: old addresses of the previous site (see old-urls.txt).
	// One redirects temporarily, one through a chain, the rest are missing.
	mux.Handle("/about-us.html", http.RedirectHandler("/about", http.StatusFound))
	mux.Handle("/register", http.RedirectHandler("/signup.php", http.StatusMovedPermanently))
	mux.Handle("/signup.php", http.RedirectHandler("/signup", http.StatusMovedPermanently))
	mux.HandleFunc("/about", html(aboutPage))
	mux.HandleFunc("/signup", html(signupPage))
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, sitemap, r.Host)
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "# staging robots.txt that was never replaced\nUser-agent: *\nDisallow: /\n")
	})
	mux.HandleFunc("/storage/logs/laravel.log", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "[2026-01-05 10:12:01] production.ERROR: SQLSTATE[HY000] [2002] Connection refused (SQL: select * from users where email = ?)\n")
	})
	mux.HandleFunc("/telescope", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>Telescope</title><script src="/vendor/telescope/app.js"></script></head><body></body></html>`)
	})
	// An 800x450 PNG shown as a 120x68 thumbnail: oversized, and PNG instead
	// of WebP. Random pixels keep it heavy (about 1.4 MB).
	thumb := noisePNG(800, 450)
	mux.HandleFunc("/static/thumb.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Write(thumb)
	})
	mux.HandleFunc("/static/vendor.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		// A React development build shipped to production.
		fmt.Fprint(w, "window.vendorReady = true;\nconsole.info('Download the React DevTools for a better development experience');\n")
	})
	mux.HandleFunc("/static/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"version":3,"sources":["src/checkout.ts","src/api/client.ts"],"names":[],"mappings":"AAAA"}`)
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "APP_ENV=staging\nDB_HOST=db.internal\nDB_PASSWORD=%s\nSTRIPE_SECRET=%s\n", fakeDBPass, fakeStripeKey)
	})
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ref: refs/heads/main\n")
	})
	mux.HandleFunc("/uploads/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>Index of /uploads/</title></head><body><a href="invoice-2024.pdf">invoice-2024.pdf</a></body></html>`)
	})
	mux.HandleFunc("/debug/pprof/", pprof.Index)

	// Misconfigured middleware: version headers and a CORS policy that trusts
	// every origin, with credentials.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		w.Header().Set("X-Powered-By", "Express")
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		mux.ServeHTTP(w, r)
	})

	srv := &http.Server{Addr: *addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("INTENTIONALLY VULNERABLE demo app on http://%s — do not expose it", *addr)
	log.Printf("Scan it with: vulngo http://%s   (close this window or press Ctrl+C to stop)", *addr)
	if err := srv.ListenAndServe(); err != nil {
		log.Printf("server stopped: %v", err)
		// Keep a double-clicked window open so the error can be read.
		fmt.Print("Press Enter to exit...")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
		os.Exit(1)
	}
}

func jwtPart(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func noisePNG(w, h int) []byte {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	rng := rand.New(rand.NewPCG(7, 7))
	for i := range img.Pix {
		img.Pix[i] = byte(rng.IntN(256))
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}
