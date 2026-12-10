package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/version"
)

var (
	rdapIPURL  = "https://rdap.org/ip/"
	cdnNetwork = regexp.MustCompile(`(?i)cloudflare|akamai|fastly|incapsula|imperva|sucuri|stackpath|cdn77|bunny|edgecast|limelight|cloudfront`)
)

// serverCountry looks up the country and network of the server's IP address
// (RDAP). Behind a CDN only the edge is visible, which the finding says.
func serverCountry(ctx context.Context, t *scanner.Target, main *scanner.Response) (scanner.Finding, bool) {
	host := strings.ToLower(t.URL.Hostname())
	if isLocalHost(host) {
		return scanner.Finding{}, false
	}
	ip := ""
	if isIPAddress(host) {
		ip = host
	} else if pinned, ok := t.ResolveMap()[hostPort(t)]; ok {
		ip = pinned
	} else if addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host); err == nil {
		for _, a := range addrs {
			if a.IP.To4() != nil || ip == "" {
				ip = a.IP.String()
			}
		}
	}
	if ip == "" {
		return scanner.Finding{}, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rdapIPURL+ip, nil)
	if err != nil {
		return scanner.Finding{}, false
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "vulngo/"+version.String())
	resp, err := rdapClient.Do(req)
	if err != nil {
		return scanner.Finding{}, false
	}
	defer resp.Body.Close()
	var doc struct {
		Country string `json:"country"`
		Name    string `json:"name"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc) != nil || (doc.Country == "" && doc.Name == "") {
		return scanner.Finding{}, false
	}
	cdn := cdnNetwork.MatchString(doc.Name) || strings.EqualFold(main.Header.Get("Server"), "cloudflare") || main.Header.Get("Cf-Ray") != "" ||
		main.Header.Get("X-Amz-Cf-Id") != "" || strings.Contains(strings.ToLower(main.Header.Get("Via")), "varnish")
	ev := fmt.Sprintf("%s is in %s (network %s)", ip, orUnknown(doc.Country), orUnknown(doc.Name))
	if cdn {
		ev += "; the site is behind a CDN, so this is the CDN's edge and the origin server's location is not visible"
	}
	return scanner.NewFinding(ruleServerCountry, main.URL, ev, ""), true
}

func orUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "unknown"
	}
	return s
}

// hostPort is the target's host:port with the scheme's default port filled in,
// the form --resolve pins use.
func hostPort(t *scanner.Target) string {
	if t.URL.Port() != "" {
		return t.URL.Host
	}
	if t.URL.Scheme == "https" {
		return t.URL.Hostname() + ":443"
	}
	return t.URL.Hostname() + ":80"
}
