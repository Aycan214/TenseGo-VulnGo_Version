package reporter

import (
	"fmt"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

var severityEmoji = map[scanner.Severity]string{
	scanner.SeverityCritical: "🟥",
	scanner.SeverityHigh:     "🟧",
	scanner.SeverityMedium:   "🟨",
	scanner.SeverityLow:      "🟦",
	scanner.SeverityInfo:     "⬜",
}

var verdictEmoji = map[scanner.Verdict]string{
	scanner.VerdictReady:      "🟢",
	scanner.VerdictNeedsWork:  "🟠",
	scanner.VerdictNotReady:   "🔴",
	scanner.VerdictIncomplete: "⚪",
}

// RenderMarkdown produces a summary suited to PR comments and GitHub step summaries.
func RenderMarkdown(rep *scanner.Report, gate scanner.GateResult) string {
	var b strings.Builder

	status := "✅ PASS"
	switch {
	case !gate.Passed:
		status = "❌ FAIL"
	case !gate.Enabled:
		status = "ℹ️ REPORT"
	}
	fmt.Fprintf(&b, "## %s — vulngo Launch Preflight\n\n", status)
	fmt.Fprintf(&b, "**Target:** `%s` | **Duration:** `%s` | **Checks:** `%d`", mdCode(rep.Target), FormatDuration(rep.Duration()), len(rep.Checks))
	if len(rep.Pages) > 0 || rep.Files == 0 {
		fmt.Fprintf(&b, " | **Pages:** `%d`", len(rep.Pages))
	}
	if rep.Files > 0 {
		fmt.Fprintf(&b, " | **Files:** `%d`", rep.Files)
	}
	if gate.Enabled {
		fmt.Fprintf(&b, " | **Gate:** `--fail-on %s`", gate.Threshold)
	}
	b.WriteString("\n\n")
	if gate.Reason != "" {
		fmt.Fprintf(&b, "> %s\n\n", mdText(gate.Reason))
	}

	rd := scanner.ComputeReadiness(rep)
	fmt.Fprintf(&b, "### Launch readiness: **%d/100** · %s %s\n\n> %s\n\n", rd.Score, verdictEmoji[rd.Verdict], rd.Verdict.Label(), mdText(rd.Reason))
	b.WriteString("| Category | Score | Findings |\n| :--- | ---: | ---: |\n")
	for _, c := range rd.Categories {
		fmt.Fprintf(&b, "| %s | %d | %d |\n", c.Label, c.Score, c.Findings)
	}
	b.WriteString("\n")

	counts := rep.Counts()
	b.WriteString("| Critical | High | Medium | Low | Info |\n| ---: | ---: | ---: | ---: | ---: |\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d |\n\n",
		counts[scanner.SeverityCritical], counts[scanner.SeverityHigh], counts[scanner.SeverityMedium],
		counts[scanner.SeverityLow], counts[scanner.SeverityInfo])

	if len(rep.Findings) == 0 {
		b.WriteString("No issues found by the selected checks.\n\n")
	} else {
		b.WriteString("### Findings\n\n| Severity | Finding | Category | Location | Rule |\n| :--- | :--- | :--- | :--- | :--- |\n")
		for _, f := range rep.Findings {
			title := mdText(f.Title)
			if rep.BaselineApplied && f.New {
				title += " **(new)**"
			}
			fmt.Fprintf(&b, "| %s %s | %s | %s | `%s` | `%s` |\n", severityEmoji[f.Severity], f.Severity.Label(), title, f.Category.Label(), mdCode(f.Location()), f.RuleID)
		}
		b.WriteString("\n<details><summary>How to fix</summary>\n\n")
		seen := make(map[string]bool)
		for _, f := range rep.Findings {
			if seen[f.RuleID] {
				continue
			}
			seen[f.RuleID] = true
			fmt.Fprintf(&b, "- **%s** (`%s`): %s\n", mdText(f.Title), f.RuleID, mdText(f.Remediation))
		}
		b.WriteString("\n</details>\n\n")
	}

	if groups := UnavailableGroups(rep); len(groups) > 0 {
		b.WriteString("### Checks that could not run\n\n")
		for _, g := range groups {
			fmt.Fprintf(&b, "- `%s`: %s\n", strings.Join(g.IDs, "`, `"), mdText(g.Reason))
		}
		b.WriteString("\n")
	}
	if failed := rep.FailedChecks(); len(failed) > 0 {
		b.WriteString("### Checks that failed to run\n\n")
		for _, c := range failed {
			fmt.Fprintf(&b, "- `%s`: %s\n", c.ID, mdText(scanner.SanitizeEvidence(c.Error)))
		}
		b.WriteString("\n")
	}
	if steps := LaunchChecklist(rep); len(steps) > 0 {
		b.WriteString("<details><summary>Launch day checklist</summary>\n\n")
		for _, s := range steps {
			b.WriteString("- [ ] " + mdText(s) + "\n")
		}
		b.WriteString("\n</details>\n\n")
	}
	b.WriteString("<sub>" + Disclaimer + "</sub>\n")
	return b.String()
}

// mdText escapes characters that would break a Markdown table or inject HTML.
func mdText(s string) string {
	r := strings.NewReplacer("|", `\|`, "<", "&lt;", ">", "&gt;", "\n", " ")
	return r.Replace(s)
}

// mdCode makes s safe inside a single-backtick code span within a table.
func mdCode(s string) string {
	return strings.NewReplacer("`", "'", "|", `\|`, "\n", " ").Replace(s)
}
