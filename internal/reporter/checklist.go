package reporter

import "github.com/Errtu0/vulngo/internal/scanner"

// LaunchChecklist returns the steps to take on launch day, adapted to what
// the scan found. vulngo can't do these itself (submit forms, switch DNS,
// watch real visitors), so the report reminds of them.
func LaunchChecklist(rep *scanner.Report) []string {
	has := map[string]bool{}
	for _, f := range rep.Findings {
		has[f.RuleID] = true
	}
	ran := map[string]bool{}
	for _, c := range rep.Checks {
		ran[c.ID] = c.Status == scanner.StatusOK
	}
	var steps []string
	add := func(s string) { steps = append(steps, s) }

	if has["seo.noindex"] || has["seo.robots-disallow-all"] {
		add("Remove the staging noindex / robots.txt block before going live (see the SEO findings).")
	}
	if has["migration.dns-ttl"] {
		add("Lower the DNS TTL to 300 seconds at least one TTL period before switching servers.")
	}
	if has["migration.missing-redirects"] {
		add("Add the missing redirects for old URLs before launch (see Site migration).")
	}
	if has["secrets.hardcoded"] || has["history.secret"] || has["secrets.env-committed"] || has["history.env-file"] || has["docker.secret-in-image"] {
		add("Revoke and replace every key vulngo found in the code, the git history or the image: deleting it from the code doesn't make it stop working.")
	}
	if has["deps.vulnerable"] {
		add("Upgrade the vulnerable dependencies, run the tests and commit the new lockfile.")
	}
	if has["docker.db-port-exposed"] {
		add("On the server, check from outside that database ports are closed (Docker opens published ports past ufw/firewalld).")
	}
	if rep.Repo != "" && len(rep.Pages) == 0 {
		add("Scan the deployed site together with the code: vulngo https://your-site --repo . (one report, live and code findings cross-checked).")
	}
	add("Go live (switch DNS), then run vulngo again against the live address, without --resolve.")
	if ran["migration"] && !has["migration.missing-redirects"] {
		add("Keep the old URL list and re-run with --old-urls after every redirect change.")
	}
	if has["seo.sitemap-missing"] {
		add("Create a sitemap, then submit it in Google Search Console and Bing Webmaster Tools.")
	} else {
		add("Submit the sitemap in Google Search Console and Bing Webmaster Tools.")
	}
	if has["indexing.search-console"] {
		add("Verify the domain in Google Search Console (DNS TXT record) to see indexing errors after launch.")
	}
	if has["indexing.analytics-missing"] {
		add("Install analytics, or you won't know whether launch brought visitors.")
	} else {
		add("Open the analytics real-time view and check that visits arrive.")
	}
	if has["endpoints.error-monitoring-missing"] {
		add("Set up error monitoring before launch, then watch it for the first hours.")
	} else {
		add("Watch error monitoring and server logs for the first hours.")
	}
	add("Submit every form once (contact, sign-up, password reset): vulngo never submits forms, so it can't tell whether they deliver.")
	if has["legal.shop-info-missing"] || has["legal.distance-sales-missing"] || has["markup.product-schema-missing"] {
		add("Place one real order end to end (payment, confirmation e-mail, invoice), then refund it.")
	}
	add("Check that backups run and that you can restore them; set up uptime monitoring and certificate and domain expiry alerts.")
	return steps
}
