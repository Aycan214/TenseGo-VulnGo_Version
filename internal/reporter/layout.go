package reporter

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/Errtu0/vulngo/internal/scanner"
)

const defaultTermWidth = 80

// TerminalWidth returns the column width of f, falling back to $COLUMNS or 80.
func TerminalWidth(f *os.File) int {
	if f != nil {
		if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 0 {
			return w
		}
	}
	if cols, err := strconv.Atoi(strings.TrimSpace(os.Getenv("COLUMNS"))); err == nil && cols > 0 {
		return cols
	}
	return defaultTermWidth
}

// ClampWidth keeps a box between minW and maxW and never wider than the terminal.
func ClampWidth(termW, maxW, minW int) int {
	w := min(maxW, termW-2)
	return max(w, minW)
}

// FormatDuration prints short durations in ms so fast checks don't show "0s".
func FormatDuration(d time.Duration) string {
	switch {
	case d < time.Millisecond:
		return "<1ms"
	case d < time.Second:
		return fmt.Sprintf("%dms", d.Milliseconds())
	default:
		return d.Round(10 * time.Millisecond).String()
	}
}

// Truncate shortens s to at most n runes, adding "..." when cut.
func Truncate(s string, n int) string {
	r := []rune(s)
	if n <= 0 {
		return ""
	}
	if len(r) <= n {
		return s
	}
	if n <= 3 {
		return string(r[:n])
	}
	return string(r[:n-3]) + "..."
}

// ScopeText says what was scanned: pages of a site, files of a repository,
// or both.
func ScopeText(rep *scanner.Report) string {
	switch {
	case rep.Files > 0 && len(rep.Pages) > 0:
		return fmt.Sprintf("%d page(s) • %d file(s)", len(rep.Pages), rep.Files)
	case rep.Files > 0:
		return fmt.Sprintf("%d file(s)", rep.Files)
	}
	return fmt.Sprintf("%d page(s)", len(rep.Pages))
}

// UnavailableGroup is a set of checks that could not run for the same reason.
type UnavailableGroup struct {
	IDs    []string
	Reason string
}

// UnavailableGroups groups the checks that could not run by reason, so six
// browser checks show one explanation and one fix.
func UnavailableGroups(rep *scanner.Report) []UnavailableGroup {
	var out []UnavailableGroup
	index := map[string]int{}
	for _, c := range rep.Unavailable() {
		i, ok := index[c.Note]
		if !ok {
			i = len(out)
			index[c.Note] = i
			out = append(out, UnavailableGroup{Reason: c.Note})
		}
		out[i].IDs = append(out[i].IDs, c.ID)
	}
	return out
}
