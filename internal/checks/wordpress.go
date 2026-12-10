package checks

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleWPCoreOutdated = scanner.Rule{
		ID: "wordpress.core-outdated", Title: "WordPress is not up to date", Severity: scanner.SeverityMedium,
		CWE: "CWE-1104", OWASP: owaspA06,
		Description: "The site runs an older WordPress release than the current one. WordPress releases regularly fix security holes that are then exploited automatically across the web.",
		Remediation: "Update WordPress (Dashboard → Updates) after a backup, and turn on automatic minor (security) updates.",
		References:  []string{"https://wordpress.org/documentation/article/updating-wordpress/"},
	}
	ruleWPPluginsOutdated = scanner.Rule{
		ID: "wordpress.plugins-outdated", Title: "WordPress plugins are not up to date", Severity: scanner.SeverityMedium,
		CWE: "CWE-1104", OWASP: owaspA06,
		Description: "Plugins load files with an older version number than the latest release on wordpress.org. Outdated plugins are the most common way WordPress sites get hacked.",
		Remediation: "Update the listed plugins, remove the ones you don't use, and enable automatic updates for trusted plugins. Check each plugin's changelog for security fixes.",
		References:  []string{"https://wordpress.org/documentation/article/manage-plugins/"},
	}
	ruleWPXMLRPC = scanner.Rule{
		ID: "wordpress.xmlrpc-enabled", Title: "WordPress XML-RPC is enabled", Severity: scanner.SeverityMedium,
		CWE: "CWE-307", OWASP: owaspA07,
		Description: "xmlrpc.php is reachable. Attackers use it to try hundreds of passwords in a single request (bypassing login limits) and to abuse pingbacks for DDoS. Few sites still need it (Jetpack and old mobile apps do).",
		Remediation: "Block /xmlrpc.php in the web server or with a security plugin unless a service you use needs it.",
		References:  []string{"https://developer.wordpress.org/apis/xml-rpc/"},
	}
	ruleWPVersionExposed = scanner.Rule{
		ID: "wordpress.version-exposed", Title: "WordPress version is visible", Severity: scanner.SeverityLow,
		CWE: "CWE-200", OWASP: owaspA05,
		Description: "The exact WordPress version is published (generator tag, feed, readme.html), which lets bots pick matching exploits.",
		Remediation: "Remove the generator tag (`remove_action('wp_head', 'wp_generator')`) and delete readme.html, or use a security plugin that does it. Updating matters more than hiding.",
	}
	ruleWPInventory = scanner.Rule{
		ID: "wordpress.inventory", Title: "WordPress plugins and theme in use", Severity: scanner.SeverityInfo,
		CWE: "CWE-1104", OWASP: owaspA06,
		Description: "The plugins and theme the pages load files from, with the version numbers visible in their URLs. Each one is code you have to keep updated.",
		Remediation: "Remove what you don't need and keep the rest updated; premium plugins (not on wordpress.org) need checking at their vendor.",
	}
)

var (
	wpMarker        = regexp.MustCompile(`/wp-content/|/wp-includes/|<meta[^>]+generator[^>]+WordPress`)
	wpGenerator     = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']WordPress ([0-9][0-9.]*)`)
	wpFeedGenerator = regexp.MustCompile(`wordpress\.org/\?v=([0-9][0-9.]*)`)
	wpPluginAsset   = regexp.MustCompile(`/wp-content/plugins/([a-z0-9][a-z0-9_-]*)/[^"'\s?]*(?:\?ver=([0-9][0-9.]*))?`)
	wpThemeAsset    = regexp.MustCompile(`/wp-content/themes/([a-z0-9][a-z0-9_-]*)/`)
	wpAPIBase       = "https://api.wordpress.org"
	maxWPPlugins    = 15
)

type wordpressCheck struct{}

// WordPress checks core and plugin versions against wordpress.org, XML-RPC
// and version disclosure. It is skipped for sites not built on WordPress.
func WordPress() scanner.Check { return wordpressCheck{} }

func (wordpressCheck) ID() string   { return "wordpress" }
func (wordpressCheck) Name() string { return "WordPress" }
func (wordpressCheck) Description() string {
	return "WordPress core and plugin versions compared with wordpress.org, XML-RPC, version disclosure, plugin and theme inventory (only for WordPress sites)"
}
func (wordpressCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleWPCoreOutdated, ruleWPPluginsOutdated, ruleWPXMLRPC, ruleWPVersionExposed, ruleWPInventory}
}

func (wordpressCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	_, p, err := mainPage(ctx, t)
	if err != nil {
		return nil, err
	}
	if p == nil || !wpMarker.MatchString(p.raw) {
		return nil, scanner.NotApplicable("not a WordPress site")
	}
	s, err := siteCrawl(ctx, t)
	if err != nil {
		return nil, err
	}
	var findings []scanner.Finding

	// Core version: generator tag, then the feed.
	core, where := "", ""
	if m := wpGenerator.FindStringSubmatch(p.raw); m != nil {
		core, where = m[1], "generator meta tag"
	} else if r, err := t.Do(ctx, scanner.Request{URL: "/feed/", MaxBody: 16 << 10}); err == nil && r.StatusCode == 200 {
		if m := wpFeedGenerator.FindSubmatch(r.Body); m != nil {
			core, where = string(m[1]), "/feed/"
		}
	}
	var exposed []string
	if core != "" {
		exposed = append(exposed, "WordPress "+core+" in the "+where)
	}
	if r, err := t.Do(ctx, scanner.Request{URL: "/readme.html", MaxBody: 8 << 10}); err == nil && r.StatusCode == 200 && strings.Contains(string(r.Body), "WordPress") {
		exposed = append(exposed, "/readme.html is public")
	}
	if len(exposed) > 0 {
		findings = append(findings, scanner.NewFinding(ruleWPVersionExposed, t.URL.String(), strings.Join(exposed, "; "), ""))
	}
	if core != "" {
		var vc struct {
			Offers []struct {
				Current string `json:"current"`
			} `json:"offers"`
		}
		if err := latestFromAPI(ctx, wpAPIBase+"/core/version-check/1.7/", &vc); err == nil && len(vc.Offers) > 0 {
			latest := vc.Offers[0].Current
			if compareVersions(core, latest) < 0 {
				f := scanner.NewFinding(ruleWPCoreOutdated, t.URL.String(), fmt.Sprintf("WordPress %s, latest is %s", core, latest), "")
				if branchesBehind(core, latest) < 2 {
					f.Severity = scanner.SeverityLow
					f.Evidence += " (WordPress backports security fixes to recent branches, so check that the newest " + branch(core) + ".x is installed)"
				}
				findings = append(findings, f)
			}
		}
	}

	// XML-RPC answers GET with a fixed message when it is enabled.
	if r, err := t.Do(ctx, scanner.Request{URL: "/xmlrpc.php", MaxBody: 1 << 10}); err == nil && strings.Contains(string(r.Body), "XML-RPC server accepts POST requests only") {
		findings = append(findings, scanner.NewFinding(ruleWPXMLRPC, t.Resolve("/xmlrpc.php"), fmt.Sprintf("GET /xmlrpc.php answers %d with the XML-RPC server message", r.StatusCode), ""))
	}

	// Plugins and theme from asset URLs across the crawl.
	plugins := map[string]string{}
	var themes []string
	for _, sp := range s.pages {
		for _, m := range wpPluginAsset.FindAllStringSubmatch(sp.page.raw, -1) {
			slug, ver := m[1], m[2]
			if ver == core {
				ver = "" // the core version, not the plugin's
			}
			if old, ok := plugins[slug]; !ok || (ver != "" && (old == "" || compareVersions(ver, old) > 0)) {
				plugins[slug] = ver
			}
		}
		for _, m := range wpThemeAsset.FindAllStringSubmatch(sp.page.raw, -1) {
			themes = appendOnce(themes, m[1])
		}
	}
	slugs := make([]string, 0, len(plugins))
	for s := range plugins {
		slugs = append(slugs, s)
	}
	slices.Sort(slugs)
	if len(slugs) > maxWPPlugins {
		slugs = slugs[:maxWPPlugins]
	}
	latest := make([]string, len(slugs))
	var wg sync.WaitGroup
	for i, slug := range slugs {
		if plugins[slug] == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			var info struct {
				Version string `json:"version"`
			}
			q := url.Values{"action": {"plugin_information"}, "request[slug]": {slug}, "request[fields][sections]": {"0"}}
			if latestFromAPI(ctx, wpAPIBase+"/plugins/info/1.2/?"+q.Encode(), &info) == nil {
				latest[i] = info.Version
			}
		}()
	}
	wg.Wait()
	var outdated, inventory []string
	for i, slug := range slugs {
		v := plugins[slug]
		label := slug
		if v != "" {
			label += " " + v
		}
		inventory = append(inventory, label)
		if v != "" && latest[i] != "" && compareVersions(v, latest[i]) < 0 {
			outdated = append(outdated, fmt.Sprintf("%s %s (latest %s)", slug, v, latest[i]))
		}
	}
	if len(outdated) > 0 {
		findings = append(findings, scanner.NewFinding(ruleWPPluginsOutdated, t.URL.String(), fmt.Sprintf("%d of %d plugin(s) with a version: %s", len(outdated), len(slugs), joinLimited(outdated, 5)), ""))
	}
	if len(inventory) > 0 || len(themes) > 0 {
		ev := fmt.Sprintf("%d plugin(s): %s", len(inventory), joinLimited(inventory, 8))
		if len(themes) > 0 {
			ev += "; theme: " + strings.Join(themes, ", ")
		}
		findings = append(findings, scanner.NewFinding(ruleWPInventory, t.URL.String(), ev, ""))
	}
	return findings, ctx.Err()
}

// branch is "6.4" for "6.4.2".
func branch(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return v
	}
	return parts[0] + "." + parts[1]
}

// branchesBehind counts release branches between two versions (6.4 → 6.7 is 3).
func branchesBehind(have, latest string) int {
	h, l := strings.Split(branch(have), "."), strings.Split(branch(latest), ".")
	if len(h) < 2 || len(l) < 2 {
		return 0
	}
	hm, _ := strconv.Atoi(h[0])
	hn, _ := strconv.Atoi(h[1])
	lm, _ := strconv.Atoi(l[0])
	ln, _ := strconv.Atoi(l[1])
	// WordPress uses x.0-x.9 per major version.
	return (lm*10 + ln) - (hm*10 + hn)
}
