// Package tui contains vulngo's interactive terminal interface.
package tui

import (
	"context"
	"fmt"
	"os"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Errtu0/vulngo/internal/checks"
	"github.com/Errtu0/vulngo/internal/codebase"
	"github.com/Errtu0/vulngo/internal/reporter"
	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/theme"
)

// RunInteractive shows the form, runs scans and lets the user save reports,
// until they quit.
func RunInteractive(ctx context.Context) error {
	st := theme.New(nil)
	for {
		form, cancelled, err := runForm()
		if err != nil {
			return err
		}
		if cancelled {
			return nil
		}

		cleanup := func() {}
		if codebase.IsRemote(form.Repo) {
			dir, done, err := codebase.Fetch(ctx, form.Repo, os.Stdout)
			if err != nil {
				fmt.Println(st.Error.Render("✗ " + err.Error()))
				if !waitForReturn(nil, nil) {
					return nil
				}
				continue
			}
			cleanup = done
			form.RepoLabel, form.Repo = form.Repo, dir
		}
		t, err := targetFor(form)
		if err != nil {
			cleanup()
			fmt.Println(st.Error.Render("✗ " + err.Error()))
			if !waitForReturn(nil, nil) {
				return nil
			}
			continue
		}
		if form.URL != "" {
			fmt.Println(st.Muted.Render("Connecting to " + t.URL.String() + " …"))
		} else {
			fmt.Println(st.Muted.Render("Reading " + t.Label() + " …"))
		}
		if err := scanner.Preflight(ctx, t); err != nil {
			cleanup()
			fmt.Println(st.Error.Render("✗ " + err.Error()))
			if !waitForReturn(nil, nil) {
				return nil
			}
			continue
		}

		rep := RunScan(ctx, t, checksFor(form))
		cleanup() // the downloaded copy is no longer needed
		gate := scanner.EvaluateGate(rep, false, scanner.SeverityHigh)
		reporter.RenderTerminal(os.Stdout, st, rep, gate, reporter.TerminalOptions{Width: reporter.TerminalWidth(os.Stdout)})

		if !waitForReturn(rep, &gate) {
			return nil
		}
		if ctx.Err() != nil {
			return nil
		}
	}
}

// targetFor builds the scan target: a site, a repository, or both.
func targetFor(form FormResult) (*scanner.Target, error) {
	opts := scanner.Options{Timeout: form.Timeout, Headers: form.Headers, Insecure: form.Insecure, Browser: "auto", Repo: form.Repo, RepoLabel: form.RepoLabel}
	if form.URL == "" {
		return scanner.NewCodeTarget(opts)
	}
	return scanner.NewTarget(form.URL, opts)
}

// checksFor picks the checks that apply, exactly like the command line: site
// checks need a URL, code checks a folder.
func checksFor(form FormResult) []scanner.Check {
	return checks.ForMode(checks.All(), form.URL != "", form.Repo != "")
}

type returnModel struct {
	st       theme.Styles
	rep      *scanner.Report
	gate     *scanner.GateResult
	savedMsg string
	errMsg   string
	quit     bool
	width    int
}

func (m returnModel) Init() tea.Cmd { return nil }

func (m returnModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			m.quit = true
			return m, tea.Quit
		case "enter", "esc", " ":
			return m, tea.Quit
		case "h", "j", "s":
			if m.rep == nil {
				return m, nil
			}
			format := map[string]string{"h": "html", "j": "json", "s": "sarif"}[msg.String()]
			ext := map[string]string{"html": "html", "json": "json", "sarif": "sarif"}[format]
			name := fmt.Sprintf("vulngo-report-%s.%s", time.Now().Format("20060102-150405"), ext)
			data, err := reporter.Render(format, m.rep, *m.gate)
			if err == nil {
				err = reporter.WriteFile(name, data)
			}
			if err != nil {
				m.errMsg, m.savedMsg = err.Error(), ""
			} else {
				m.savedMsg, m.errMsg = "Saved "+name, ""
			}
		}
	}
	return m, nil
}

func (m returnModel) View() string {
	st := m.st
	line := st.Selected.Render("[Enter] New scan")
	if m.rep != nil {
		line += st.Muted.Render("  •  ") + st.Success.Render("[h] HTML  [j] JSON  [s] SARIF")
	}
	line += st.Muted.Render("  •  ") + st.Text.Render("[q] Quit")
	if m.savedMsg != "" {
		line += "\n" + st.Success.Render("✓ "+m.savedMsg)
	}
	if m.errMsg != "" {
		line += "\n" + st.Error.Render("✗ "+m.errMsg)
	}
	box := st.Box.Padding(0, 2).Width(reporter.ClampWidth(m.width, 84, 40))
	return box.Render(line) + "\n"
}

func waitForReturn(rep *scanner.Report, gate *scanner.GateResult) bool {
	m := returnModel{st: theme.New(nil), rep: rep, gate: gate, width: reporter.TerminalWidth(os.Stdout)}
	final, err := tea.NewProgram(m).Run()
	if err != nil {
		return false
	}
	return !final.(returnModel).quit
}
