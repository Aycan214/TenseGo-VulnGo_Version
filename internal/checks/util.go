package checks

import (
	"net"
	"strings"
)

const (
	owaspA01 = "A01:2021 Broken Access Control"
	owaspA02 = "A02:2021 Cryptographic Failures"
	owaspA04 = "A04:2021 Insecure Design"
	owaspA05 = "A05:2021 Security Misconfiguration"
	owaspA06 = "A06:2021 Vulnerable and Outdated Components"
	owaspA07 = "A07:2021 Identification and Authentication Failures"
	owaspA08 = "A08:2021 Software and Data Integrity Failures"
)

// isLocalHost reports whether host is a loopback, private-network or
// *.localhost name: places where plain HTTP or self-signed certificates are
// normal during development, so findings are downgraded there.
func isLocalHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".test") {
		return true
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
}

func isIPAddress(host string) bool {
	return net.ParseIP(strings.Trim(host, "[]")) != nil
}

// maskSecret keeps just enough of a secret to recognise it in a report without
// leaking it again through CI logs.
func maskSecret(s string) string {
	r := []rune(s)
	if len(r) <= 12 {
		return strings.Repeat("*", len(r))
	}
	return string(r[:6]) + strings.Repeat("*", 6) + string(r[len(r)-4:])
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
