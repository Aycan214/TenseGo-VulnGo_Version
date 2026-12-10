package tui

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/Errtu0/vulngo/internal/codebase"
	"github.com/Errtu0/vulngo/internal/reporter"
	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/theme"
	"github.com/Errtu0/vulngo/internal/version"
)

// FormResult is what the user entered in the interactive form.
type FormResult struct {
	URL  string // "" scans only the code
	Repo string // "" scans only the site; a folder or a Git link
	// RepoLabel is the link a downloaded repository came from.
	RepoLabel string
	Headers   map[string]string
	Timeout   time.Duration
	Insecure  bool
}

// Form field order.
const (
	fieldURL = iota
	fieldRepo
	fieldHeader
	fieldTimeout
)

type formModel struct {
	st        theme.Styles
	inputs    []textinput.Model
	focus     int
	insecure  bool
	width     int
	errMsg    string
	result    FormResult
	submitted bool
	cancelled bool
}

func newFormModel() formModel {
	st := theme.New(nil)
	mk := func(prompt, placeholder, value string, limit int) textinput.Model {
		ti := textinput.New()
		ti.Prompt = prompt
		ti.Placeholder = placeholder
		ti.SetValue(value)
		ti.CharLimit = limit
		ti.Width = 48
		ti.PromptStyle = st.Muted
		ti.TextStyle = st.Text
		ti.PlaceholderStyle = st.Muted
		return ti
	}
	inputs := []textinput.Model{
		mk("Target URL   : ", "https://staging.example.com", "", 512),
		mk("Code         : ", "folder or GitHub link (optional: scan the source code too)", "", 1024),
		mk("Extra header : ", "Authorization: Bearer … or Cookie: session=… (optional)", "", 2048),
		mk("Timeout      : ", "10s", "10s", 16),
	}
	inputs[0].Focus()
	inputs[0].PromptStyle = st.Selected
	return formModel{st: st, inputs: inputs, width: reporter.TerminalWidth(os.Stdout)}
}

func (m formModel) Init() tea.Cmd { return textinput.Blink }

func (m formModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
			inW := max(16, reporter.ClampWidth(m.width, 84, 44)-24)
			for i := range m.inputs[:fieldTimeout] {
				m.inputs[i].Width = inW
			}
		}
		return m, nil
	case tea.KeyMsg:
		if msg.Paste {
			// Strip newlines so a multi-line paste never submits the form.
			msg.Runes = []rune(strings.NewReplacer("\r", "", "\n", "").Replace(string(msg.Runes)))
			var cmd tea.Cmd
			m.inputs[m.focus], cmd = m.inputs[m.focus].Update(msg)
			return m, cmd
		}
		switch msg.String() {
		case "ctrl+c", "esc":
			m.cancelled = true
			return m, tea.Quit
		case "tab", "down":
			return m, m.setFocus((m.focus + 1) % len(m.inputs))
		case "shift+tab", "up":
			return m, m.setFocus((m.focus - 1 + len(m.inputs)) % len(m.inputs))
		case "ctrl+t":
			m.insecure = !m.insecure
			return m, nil
		case "enter":
			res, err := m.build()
			if err != nil {
				m.errMsg = err.Error()
				return m, nil
			}
			m.result, m.submitted = res, true
			return m, tea.Quit
		}
	}
	var cmd tea.Cmd
	m.inputs[m.focus], cmd = m.inputs[m.focus].Update(msg)
	return m, cmd
}

func (m *formModel) setFocus(i int) tea.Cmd {
	m.inputs[m.focus].Blur()
	m.inputs[m.focus].PromptStyle = m.st.Muted
	m.focus = i
	m.inputs[i].PromptStyle = m.st.Selected
	return m.inputs[i].Focus()
}

func (m formModel) build() (FormResult, error) {
	var res FormResult
	rawURL := strings.TrimSpace(m.inputs[fieldURL].Value())
	res.Repo = strings.Trim(strings.TrimSpace(m.inputs[fieldRepo].Value()), `"'`)
	if rawURL == "" && res.Repo == "" {
		return FormResult{}, fmt.Errorf("enter a target URL, a code folder, or both")
	}
	if rawURL != "" {
		u, err := scanner.ParseTargetURL(rawURL)
		if err != nil {
			return FormResult{}, err
		}
		res.URL = u.String()
	}
	switch {
	case res.Repo == "":
	case codebase.IsRemote(res.Repo):
		if _, err := codebase.ParseRemote(res.Repo); err != nil {
			return FormResult{}, err
		}
	default:
		if st, err := os.Stat(res.Repo); err != nil || !st.IsDir() {
			return FormResult{}, fmt.Errorf("%q is not a folder on this computer (give a folder or a GitHub/GitLab link)", res.Repo)
		}
	}
	headers := map[string]string{}
	if raw := strings.TrimSpace(m.inputs[fieldHeader].Value()); raw != "" {
		k, v, ok := strings.Cut(raw, ":")
		if !ok || strings.TrimSpace(k) == "" {
			return FormResult{}, fmt.Errorf("extra header must look like 'Name: value'")
		}
		headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	timeout, err := time.ParseDuration(strings.TrimSpace(m.inputs[fieldTimeout].Value()))
	if err != nil || timeout <= 0 {
		return FormResult{}, fmt.Errorf("timeout must be a positive duration such as 10s")
	}
	res.Headers, res.Timeout, res.Insecure = headers, timeout, m.insecure
	return res, nil
}

func (m formModel) View() string {
	st := m.st
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s\n\n", st.Brand.Render("⬡ VULNGO "+version.String()), st.Muted.Render("Launch preflight for your site and code • by Larch Studios"))
	for _, in := range m.inputs {
		b.WriteString(in.View() + "\n")
	}
	tlsState := st.Success.Render("on")
	if m.insecure {
		tlsState = st.Error.Render("off (--insecure)")
	}
	b.WriteString(st.Muted.Render("Certificate verification: ") + tlsState + "\n")
	if m.errMsg != "" {
		b.WriteString("\n" + st.Error.Render("✗ "+m.errMsg) + "\n")
	}
	b.WriteString("\n" + st.Hint.Render("Enter: Scan  •  Tab/↑/↓: Navigate  •  Ctrl+T: Toggle TLS verification  •  Esc: Quit"))
	b.WriteString("\n" + st.Hint.Render("Only scan systems you own or are authorized to test."))
	return "\n" + st.Box.Width(reporter.ClampWidth(m.width, 84, 44)).Render(b.String()) + "\n"
}

func runForm() (FormResult, bool, error) {
	final, err := tea.NewProgram(newFormModel()).Run()
	if err != nil {
		return FormResult{}, false, err
	}
	fm := final.(formModel)
	if fm.cancelled || !fm.submitted {
		return FormResult{}, true, nil
	}
	return fm.result, false, nil
}
