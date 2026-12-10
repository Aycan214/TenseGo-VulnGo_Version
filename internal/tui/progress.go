package tui

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/Errtu0/vulngo/internal/reporter"
	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/theme"
)

type checkState struct {
	id       string
	name     string
	running  bool
	finished bool
	event    scanner.Event
}

type eventMsg scanner.Event
type doneMsg struct{ rep *scanner.Report }
type tickMsg time.Time

type scanModel struct {
	st       theme.Styles
	target   string
	checks   []checkState
	index    map[string]int
	spinner  spinner.Model
	start    time.Time
	cancel   context.CancelFunc
	stopping bool
	done     bool
	width    int
}

func newScanModel(target string, checks []scanner.Check, cancel context.CancelFunc) scanModel {
	st := theme.New(nil)
	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = st.Selected
	m := scanModel{
		st:      st,
		target:  target,
		index:   make(map[string]int, len(checks)),
		spinner: sp,
		start:   time.Now(),
		cancel:  cancel,
		width:   reporter.TerminalWidth(os.Stdout),
	}
	for i, c := range checks {
		m.checks = append(m.checks, checkState{id: c.ID(), name: c.Name()})
		m.index[c.ID()] = i
	}
	return m
}

func tick() tea.Cmd {
	return tea.Tick(200*time.Millisecond, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (m scanModel) Init() tea.Cmd { return tea.Batch(m.spinner.Tick, tick()) }

func (m scanModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
	case tea.KeyMsg:
		// Stop gracefully: cancel the scan and wait for the partial report
		// instead of quitting with no results.
		if msg.String() == "ctrl+c" || msg.String() == "esc" || msg.String() == "q" {
			if !m.stopping {
				m.stopping = true
				m.cancel()
			}
		}
	case eventMsg:
		if i, ok := m.index[msg.CheckID]; ok {
			switch msg.Kind {
			case scanner.EventCheckStarted:
				m.checks[i].running = true
			case scanner.EventCheckFinished:
				m.checks[i].running = false
				m.checks[i].finished = true
				m.checks[i].event = scanner.Event(msg)
			}
		}
	case doneMsg:
		m.done = true
		return m, tea.Quit
	case tickMsg:
		if !m.done {
			return m, tick()
		}
	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m scanModel) View() string {
	if m.done {
		return ""
	}
	st := m.st
	boxW := reporter.ClampWidth(m.width, 84, 40)
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s  %s\n\n", m.spinner.View(), st.Brand.Render("VULNGO SCAN"), st.Title.Render(reporter.Truncate(m.target, boxW-24)))

	finished := 0
	for _, c := range m.checks {
		var line string
		switch {
		case c.finished:
			finished++
			line = reporter.ProgressLine(st, c.event)
		case c.running:
			line = fmt.Sprintf("  %s %-11s %s", m.spinner.View(), c.id, st.Muted.Render(c.name+"…"))
		default:
			line = fmt.Sprintf("  %s %-11s %s", st.Muted.Render("○"), c.id, st.Muted.Render("waiting"))
		}
		b.WriteString(line + "\n")
	}

	elapsed := time.Since(m.start).Round(100 * time.Millisecond)
	b.WriteString("\n" + st.Muted.Render(fmt.Sprintf("Elapsed %s  •  %d/%d checks done", elapsed, finished, len(m.checks))) + "\n")
	if m.stopping {
		b.WriteString(st.Selected.Render("Stopping… collecting partial results") + "\n")
	} else {
		b.WriteString(st.Hint.Render("Ctrl+C / Esc: stop scan (partial results are kept)") + "\n")
	}
	return "\n" + st.Box.Width(boxW).Render(b.String()) + "\n"
}

// RunScan runs the scan behind a live progress view and always returns the
// report (marked Interrupted if the user stopped it).
func RunScan(ctx context.Context, t *scanner.Target, checks []scanner.Check) *scanner.Report {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	p := tea.NewProgram(newScanModel(t.Label(), checks, cancel))
	repCh := make(chan *scanner.Report, 1)
	go func() {
		rep := scanner.Run(ctx, t, checks, scanner.RunOptions{
			OnEvent: func(e scanner.Event) { p.Send(eventMsg(e)) },
		})
		repCh <- rep
		p.Send(doneMsg{rep: rep})
	}()

	if _, err := p.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: live view unavailable (%v); the scan continues without it.\n", err)
	}
	return <-repCh
}
