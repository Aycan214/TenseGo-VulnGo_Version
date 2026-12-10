package reporter

import (
	"fmt"
	"io"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/theme"
)

// TerminalOptions controls the human-readable report.
type TerminalOptions struct {
	Width int
	// MinSeverity hides less severe findings from the terminal (reports keep all).
	MinSeverity scanner.Severity
}

// Disclaimer is printed under every report.
const Disclaimer = "vulngo runs safe, non-destructive checks; a clean result is not a full penetration test. Only scan systems you own or are authorized to test."

// RenderTerminal writes the styled report to w.
func RenderTerminal(w io.Writer, st theme.Styles, rep *scanner.Report, gate scanner.GateResult, opts TerminalOptions) {
	width := opts.Width
	if width <= 0 {
		width = defaultTermWidth
	}
	boxW := ClampWidth(width, 96, 40)

	// Header
	counts := rep.Counts()
	findingsText := fmt.Sprintf("%d findings", counts.Total())
	if rep.Suppressed > 0 {
		findingsText += fmt.Sprintf(" (+%d ignored)", rep.Suppressed)
	}
	meta := []string{fmt.Sprintf("%d checks", len(rep.Checks)), ScopeText(rep), findingsText,
		FormatDuration(rep.Duration()), rep.StartedAt.UTC().Format("2006-01-02 15:04 UTC")}
	// Keep the line inside the box (border and padding take 8 columns).
	metaLine := strings.Join(meta, "  •  ")
	if len([]rune(metaLine)) > boxW-8 {
		metaLine = strings.Join(meta, " • ")
	}
	if len([]rune(metaLine)) > boxW-8 {
		meta[len(meta)-1] = rep.StartedAt.UTC().Format("2006-01-02")
		metaLine = strings.Join(meta, " • ")
	}
	header := fmt.Sprintf("%s  %s\n%s",
		st.Brand.Render("VULNGO"),
		st.Title.Render(Truncate(rep.Target, boxW-16)),
		st.Muted.Render(metaLine),
	)
	fmt.Fprintln(w)
	fmt.Fprintln(w, st.Box.Width(boxW).Render(header))

	// Severity summary
	var parts []string
	for _, sev := range scanner.AllSeverities {
		label := fmt.Sprintf("%s %d", sev.Label(), counts[sev])
		if counts[sev] == 0 {
			parts = append(parts, st.Muted.Render(label))
		} else {
			parts = append(parts, st.SeverityText(sev, label))
		}
	}
	fmt.Fprintln(w, " "+strings.Join(parts, st.Muted.Render("  •  ")))
	fmt.Fprintln(w)
	renderReadiness(w, st, scanner.ComputeReadiness(rep), boxW)
	fmt.Fprintln(w)

	// Findings
	shown, hidden := 0, 0
	indent := 4
	bodyStyle := st.NewStyle().PaddingLeft(indent).Width(boxW)
	for _, f := range rep.Findings {
		if f.Severity < opts.MinSeverity {
			hidden++
			continue
		}
		shown++
		title := st.Title.Render(f.Title)
		meta := st.Muted.Render(f.RuleID + " · " + f.Category.Label())
		if rep.BaselineApplied && f.New {
			meta += " " + st.Selected.Render("NEW")
		}
		fmt.Fprintf(w, " %s %s  %s\n", st.SeverityBadge(f.Severity), title, meta)

		lines := []string{st.Muted.Render(f.Location())}
		if f.Evidence != "" {
			lines = append(lines, st.Text.Render("Evidence: ")+st.Muted.Render(f.Evidence))
		}
		lines = append(lines, st.Success.Render("Fix: ")+st.Text.Render(f.Remediation))
		fmt.Fprintln(w, bodyStyle.Render(strings.Join(lines, "\n")))
		fmt.Fprintln(w)
	}
	if shown == 0 {
		msg := "No issues found."
		if hidden > 0 {
			msg = "No issues at or above the selected severity."
		}
		fmt.Fprintln(w, " "+st.Success.Render("✓ "+msg))
		fmt.Fprintln(w)
	}
	if hidden > 0 {
		fmt.Fprintln(w, " "+st.Muted.Render(fmt.Sprintf("%d lower-severity finding(s) hidden (--min-severity %s); they are still in exported reports.", hidden, opts.MinSeverity)))
		fmt.Fprintln(w)
	}

	// Checks
	var checkParts []string
	for _, c := range rep.Checks {
		switch c.Status {
		case scanner.StatusOK:
			checkParts = append(checkParts, st.Success.Render("✓")+" "+st.Text.Render(c.ID))
		case scanner.StatusError:
			checkParts = append(checkParts, st.Error.Render("✗")+" "+st.Text.Render(c.ID))
		case scanner.StatusNotApplicable:
			// It ran and found nothing to check here: complete, not missing.
			checkParts = append(checkParts, st.Success.Render("✓")+" "+st.Text.Render(c.ID)+st.Muted.Render(" (not applicable)"))
		case scanner.StatusSkipped:
			checkParts = append(checkParts, st.Warning.Render("–")+" "+st.Text.Render(c.ID)+st.Warning.Render(" (could not run)"))
		default:
			checkParts = append(checkParts, st.Muted.Render("○ "+c.ID))
		}
	}
	fmt.Fprintln(w, st.NewStyle().PaddingLeft(1).Width(boxW).Render(st.Muted.Render("Checks: ")+strings.Join(checkParts, "  ")))
	for _, c := range rep.FailedChecks() {
		fmt.Fprintln(w, st.NewStyle().PaddingLeft(3).Width(boxW).Render(st.Error.Render(c.ID+": ")+st.Muted.Render(scanner.SanitizeEvidence(c.Error))))
	}
	for _, g := range UnavailableGroups(rep) {
		fmt.Fprintln(w, st.NewStyle().PaddingLeft(3).Width(boxW).Render(st.Warning.Render(strings.Join(g.IDs, ", ")+" could not run: ")+st.Text.Render(g.Reason)))
	}

	// Gate
	if gate.Enabled || rep.Interrupted {
		badge := st.NewStyle().Bold(true).Foreground(theme.ColorBg).Background(theme.ColorSuccess).Padding(0, 1).Render("PASS")
		border := theme.ColorSuccess
		if !gate.Passed {
			badge = st.NewStyle().Bold(true).Foreground(theme.ColorWhite).Background(theme.ColorDanger).Padding(0, 1).Render("FAIL")
			border = theme.ColorDanger
		}
		label := "Quality gate"
		if gate.Enabled {
			label = fmt.Sprintf("Quality gate (--fail-on %s)", gate.Threshold)
		}
		box := st.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(border).Padding(0, 2).Width(boxW).
			Render(fmt.Sprintf("%s  %s: %s", badge, st.Title.Render(label), st.Text.Render(gate.Reason)))
		fmt.Fprintln(w)
		fmt.Fprintln(w, box)
	}

	fmt.Fprintln(w, st.NewStyle().PaddingLeft(1).Width(boxW).Render(st.Hint.Render(Disclaimer)))
	fmt.Fprintln(w)
}

// ProgressLine formats a check-finished event for plain (non-TUI) output.
func ProgressLine(st theme.Styles, e scanner.Event) string {
	dur := FormatDuration(e.Duration)
	switch e.Status {
	case scanner.StatusError:
		return fmt.Sprintf("  %s %-13s %s", st.Error.Render("✗"), e.CheckID, st.Muted.Render(fmt.Sprintf("error after %s: %s", dur, scanner.SanitizeEvidence(errString(e.Err)))))
	case scanner.StatusCancelled:
		return fmt.Sprintf("  %s %-13s %s", st.Muted.Render("○"), e.CheckID, st.Muted.Render("cancelled"))
	case scanner.StatusNotApplicable:
		return fmt.Sprintf("  %s %-13s %s", st.Success.Render("✓"), e.CheckID, st.Muted.Render("not applicable: "+e.Note))
	case scanner.StatusSkipped:
		return fmt.Sprintf("  %s %-13s %s", st.Warning.Render("–"), e.CheckID, st.Warning.Render("could not run: "+e.Note))
	}
	summary := st.Muted.Render(fmt.Sprintf("%s, no findings", dur))
	if e.Findings > 0 {
		summary = st.SeverityText(e.Worst, fmt.Sprintf("%d finding(s)", e.Findings)) + st.Muted.Render(fmt.Sprintf(" (worst: %s, %s)", e.Worst, dur))
	}
	return fmt.Sprintf("  %s %-13s %s", st.Success.Render("✓"), e.CheckID, summary)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
