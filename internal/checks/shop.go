package checks

import (
	"regexp"
	"strings"
)

var (
	// Cart and checkout wording in the languages of vulngo's markets.
	cartPattern = regexp.MustCompile(`(?i)\b(?:add to (?:cart|basket|bag)|buy now|checkout|sepete ekle|hemen al|satın al|sepetim|ödemeye geç|in den warenkorb|jetzt kaufen|ajouter au panier|añadir al carrito)\b`)
	// Prices: currency symbol or code next to a number.
	pricePattern = regexp.MustCompile(`(?i)(?:[₺$€£]\s?\d[\d.,]*|\d[\d.,]*\s?(?:[₺€£$]|(?:tl|try|eur|usd|gbp)\b))`)
)

// isShopPage reports whether a page looks like it sells something: a cart or
// buy button next to a price, or an Open Graph product type.
func isShopPage(p *page) bool {
	if t, ok := p.meta("og:type"); ok && strings.Contains(strings.ToLower(t), "product") {
		return true
	}
	text := p.text()
	return cartPattern.MatchString(text) && pricePattern.MatchString(text)
}

// shopPages returns the crawled pages that look like they sell something.
func shopPages(s *site) []sitePage {
	var out []sitePage
	for _, sp := range s.pages {
		if isShopPage(sp.page) {
			out = append(out, sp)
		}
	}
	return out
}
