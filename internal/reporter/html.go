package reporter

import (
	"bytes"
	"encoding/base64"
	"html/template"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
	"github.com/Errtu0/vulngo/internal/version"
)

// html/template escapes everything taken from the scanned site, so a hostile
// target cannot inject script into the report.
var htmlTmpl = template.Must(template.New("report").Parse(htmlTemplate))

type htmlSeverity struct {
	Label string
	Class string
	Count int
}

type htmlFinding struct {
	scanner.Finding
	Label   string
	Class   string
	ShowNew bool
}

type htmlData struct {
	Target      string
	Version     string
	GeneratedAt string
	Duration    string
	Checks      []scanner.CheckResult
	Severities  []htmlSeverity
	Findings    []htmlFinding
	Total       int
	Gate        scanner.GateResult
	ShowGate    bool
	Interrupted bool
	Disclaimer  string
	Readiness   htmlReadiness
	PageCount   int
	Scope       string
	Pages       []string
	Screenshots []htmlShot
	Checklist   []string
}

type htmlCategory struct {
	Label    string
	Score    int
	Findings int
	Tone     string
}

type htmlReadiness struct {
	Score       int
	ScoreTone   string
	Verdict     string
	VerdictTone string
	Reason      string
	Categories  []htmlCategory
}

func newHTMLReadiness(r scanner.Readiness) htmlReadiness {
	out := htmlReadiness{Score: r.Score, ScoreTone: scoreTone(r.Score), Verdict: r.Verdict.Label(), VerdictTone: verdictTone(r.Verdict), Reason: r.Reason}
	for _, c := range r.Categories {
		out.Categories = append(out.Categories, htmlCategory{Label: c.Label, Score: c.Score, Findings: c.Findings, Tone: scoreTone(c.Score)})
	}
	return out
}

func severityClass(s scanner.Severity) string { return "sev-" + s.String() }

// RenderHTML builds a standalone dark-mode HTML report.
func RenderHTML(rep *scanner.Report, gate scanner.GateResult) ([]byte, error) {
	counts := rep.Counts()
	data := htmlData{
		Target:      rep.Target,
		Version:     version.String(),
		GeneratedAt: rep.FinishedAt.UTC().Format("2006-01-02 15:04:05 UTC"),
		Duration:    FormatDuration(rep.Duration()),
		Checks:      rep.Checks,
		Total:       counts.Total(),
		Gate:        gate,
		ShowGate:    gate.Enabled || rep.Interrupted,
		Interrupted: rep.Interrupted,
		Disclaimer:  Disclaimer,
		Readiness:   newHTMLReadiness(scanner.ComputeReadiness(rep)),
		PageCount:   len(rep.Pages),
		Scope:       ScopeText(rep),
		Pages:       rep.Pages,
		Screenshots: htmlShots(rep.Screenshots),
		Checklist:   LaunchChecklist(rep),
	}
	for _, s := range scanner.AllSeverities {
		data.Severities = append(data.Severities, htmlSeverity{Label: s.Label(), Class: severityClass(s), Count: counts[s]})
	}
	for _, f := range rep.Findings {
		data.Findings = append(data.Findings, htmlFinding{Finding: f, Label: f.Severity.Label(), Class: severityClass(f.Severity), ShowNew: rep.BaselineApplied && f.New})
	}
	var buf bytes.Buffer
	if err := htmlTmpl.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>vulngo Launch Readiness Report</title>
<style>
  :root { --bg:#0B0D0C; --surface:#131614; --surface2:#1A1E1B; --border:#2A2E2B; --text:#ECEAE6; --muted:#6C7075;
          --brand:#DE8B4B; --green:#6B8E7A; --amber:#C89B54; --red:#C85A48; }
  * { box-sizing:border-box; margin:0; padding:0; }
  body { background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,sans-serif; line-height:1.5; padding:32px 20px; }
  .container { max-width:1000px; margin:0 auto; }
  .card { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:22px; margin-bottom:18px; }
  .brand { display:inline-block; background:var(--brand); color:var(--bg); font-weight:700; font-size:12px; letter-spacing:.08em; padding:3px 10px; border-radius:6px; margin-right:10px; }
  .target { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:15px; word-break:break-all; }
  .meta { color:var(--muted); font-size:13px; margin-top:8px; }
  .gate { border-radius:12px; padding:14px 20px; margin-bottom:18px; font-weight:600; }
  .gate.pass { background:rgba(107,142,122,.12); border:1px solid var(--green); }
  .gate.fail { background:rgba(200,90,72,.12); border:1px solid var(--red); }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:18px; }
  .sev-card { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:16px; }
  .sev-card .n { font-size:28px; font-weight:700; font-variant-numeric:tabular-nums; }
  .sev-card .l { font-size:12px; color:var(--muted); letter-spacing:.06em; }
  .pill { display:inline-block; font-size:11px; font-weight:700; letter-spacing:.05em; padding:2px 8px; border-radius:6px; }
  .sev-critical { color:#fff; background:var(--red); }
  .sev-high { color:var(--red); border:1px solid var(--red); }
  .sev-medium { color:var(--bg); background:var(--brand); }
  .sev-low { color:var(--bg); background:var(--amber); }
  .sev-info { color:var(--text); background:var(--surface2); border:1px solid var(--border); }
  .sev-card .n.sev-critical, .sev-card .n.sev-high { background:none; border:none; color:var(--red); }
  .sev-card .n.sev-medium { background:none; color:var(--brand); }
  .sev-card .n.sev-low { background:none; color:var(--amber); }
  .sev-card .n.sev-info { background:none; border:none; color:var(--muted); }
  h2 { font-size:14px; color:var(--brand); text-transform:uppercase; letter-spacing:.06em; margin-bottom:14px; }
  details { border-top:1px solid var(--border); padding:12px 0; }
  details:first-of-type { border-top:none; }
  summary { cursor:pointer; list-style:none; display:flex; gap:10px; align-items:center; flex-wrap:wrap; }
  summary::-webkit-details-marker { display:none; }
  .title { font-weight:600; }
  .rule { color:var(--muted); font-family:ui-monospace,Menlo,Consolas,monospace; font-size:12px; }
  .new { color:var(--brand); font-size:11px; font-weight:700; }
  .body { padding:10px 0 4px 0; font-size:14px; }
  .body p { margin:6px 0; }
  .label { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.05em; display:block; }
  code, .mono { font-family:ui-monospace,Menlo,Consolas,monospace; font-size:13px; background:var(--surface2); padding:2px 6px; border-radius:4px; word-break:break-all; }
  table { width:100%; border-collapse:collapse; font-size:14px; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-size:12px; text-transform:uppercase; }
  .ok { color:var(--green); } .err { color:var(--red); } .muted { color:var(--muted); }
  footer { color:var(--muted); font-size:12px; margin-top:24px; }
  .ready { display:grid; grid-template-columns:minmax(170px,220px) 1fr; gap:26px; align-items:center; }
  @media (max-width:640px) { .ready { grid-template-columns:1fr; } }
  .score { font-size:64px; font-weight:800; line-height:1; font-variant-numeric:tabular-nums; }
  .score small { font-size:18px; color:var(--muted); font-weight:600; }
  .verdict { display:inline-block; margin-top:10px; font-weight:800; font-size:12px; letter-spacing:.08em; padding:4px 10px; border-radius:6px; color:var(--bg); }
  .reason { color:var(--text); font-size:13px; margin-top:10px; }
  .cat { display:grid; grid-template-columns:130px 1fr 40px; gap:12px; align-items:center; font-size:14px; margin:7px 0; }
  .cat .n { text-align:right; font-weight:700; font-variant-numeric:tabular-nums; }
  .cat .sub { grid-column:2 / 4; color:var(--muted); font-size:12px; margin-top:-6px; }
  .track { height:8px; background:var(--surface2); border-radius:4px; overflow:hidden; }
  .fill { height:100%; border-radius:4px; }
  .t-good { color:var(--green); } .t-warn { color:var(--amber); } .t-bad { color:var(--red); } .t-muted { color:var(--muted); }
  .b-good { background:var(--green); } .b-warn { background:var(--amber); } .b-bad { background:var(--red); } .b-muted { background:var(--muted); }
</style>
</head>
<body>
<div class="container">
  <div class="card">
    <span class="brand">VULNGO</span><span class="target">{{.Target}}</span>
    <div class="meta">Generated {{.GeneratedAt}} • Duration {{.Duration}} • {{len .Checks}} checks • {{.Scope}} • vulngo {{.Version}}</div>
  </div>

  <div class="card ready">
    <div>
      <div class="label">Launch readiness</div>
      <div class="score t-{{.Readiness.ScoreTone}}">{{.Readiness.Score}}<small>/100</small></div>
      <span class="verdict b-{{.Readiness.VerdictTone}}">{{.Readiness.Verdict}}</span>
      <div class="reason">{{.Readiness.Reason}}</div>
    </div>
    <div>
      {{range .Readiness.Categories}}
      <div class="cat">
        <span>{{.Label}}</span>
        <div class="track"><div class="fill b-{{.Tone}}" style="width: {{.Score}}%"></div></div>
        <span class="n t-{{.Tone}}">{{.Score}}</span>
        <span class="sub">{{if .Findings}}{{.Findings}} finding(s){{else}}no issues{{end}}</span>
      </div>
      {{end}}
    </div>
  </div>

  {{if .ShowGate}}
  <div class="gate {{if .Gate.Passed}}pass{{else}}fail{{end}}">
    {{if .Gate.Passed}}PASS{{else}}FAIL{{end}}{{if .Gate.Enabled}} (--fail-on {{.Gate.Threshold}}){{end}}: {{.Gate.Reason}}
  </div>
  {{end}}

  <div class="grid">
    {{range .Severities}}<div class="sev-card"><div class="n {{.Class}}">{{.Count}}</div><div class="l">{{.Label}}</div></div>{{end}}
  </div>

  {{if .Screenshots}}
  <div class="card">
    <h2>How the start page looks</h2>
    <div style="display:flex; gap:24px; flex-wrap:wrap; align-items:flex-start; margin-top:12px">
      {{range .Screenshots}}<figure style="margin:0"><img src="{{.Src}}" alt="{{.Label}} screenshot of {{.URL}}" style="{{if .Phone}}width:270px{{else}}width:560px; max-width:100%{{end}}; border:1px solid rgba(127,127,127,.35); border-radius:8px; display:block"><figcaption class="muted" style="margin-top:6px; font-size:13px">{{.Label}}</figcaption></figure>{{end}}
    </div>
  </div>
  {{end}}

  <div class="card">
    <h2>Findings ({{.Total}})</h2>
    {{if not .Findings}}<p class="ok">No issues found by the selected checks.</p>{{end}}
    {{range .Findings}}
    <details>
      <summary>
        <span class="pill {{.Class}}">{{.Label}}</span>
        <span class="title">{{.Title}}</span>
        <span class="rule">{{.RuleID}} · {{.Category.Label}}</span>
        {{if .ShowNew}}<span class="new">NEW</span>{{end}}
      </summary>
      <div class="body">
        <p><span class="label">Location</span><span class="mono">{{.Location}}</span></p>
        {{if .Evidence}}<p><span class="label">Evidence</span><span class="mono">{{.Evidence}}</span></p>{{end}}
        <p><span class="label">Why it matters</span>{{.Description}}</p>
        <p><span class="label">How to fix</span>{{.Remediation}}</p>
        <p class="muted">{{if .CWE}}{{.CWE}}{{end}}{{if .OWASP}} • OWASP {{.OWASP}}{{end}}</p>
      </div>
    </details>
    {{end}}
  </div>

  {{if .Checklist}}
  <div class="card">
    <h2>Launch day checklist</h2>
    <p class="muted">What vulngo can't do for you, adapted to this scan.</p>
    <ul style="list-style:none; margin-top:10px">{{range .Checklist}}<li style="margin:8px 0">☐ {{.}}</li>{{end}}</ul>
  </div>
  {{end}}

  <div class="card">
    <h2>Checks</h2>
    <table>
      <thead><tr><th>Check</th><th>Status</th><th>Findings</th><th>Time</th></tr></thead>
      <tbody>
      {{range .Checks}}
        <tr>
          <td>{{.Name}} <span class="rule">{{.ID}}</span></td>
          <td>{{if eq .Status "ok"}}<span class="ok">ok</span>{{else if eq .Status "error"}}<span class="err">error</span> <span class="muted">{{.Error}}</span>{{else if eq .Status "n/a"}}<span class="ok">✓ not applicable</span> <span class="muted">{{.Note}}</span>{{else if eq .Status "skipped"}}<span class="err">could not run</span> <span class="muted">{{.Note}}</span>{{else}}<span class="muted">{{.Status}}{{if .Note}}: {{.Note}}{{end}}</span>{{end}}</td>
          <td>{{.Findings}}</td>
          <td>{{.DurationMs}} ms</td>
        </tr>
      {{end}}
      </tbody>
    </table>
  </div>

  {{if .Pages}}
  <div class="card">
    <h2>Pages analysed ({{.PageCount}})</h2>
    <details><summary class="muted">Show the crawled pages</summary>
      <ul style="list-style:none; margin-top:10px">{{range .Pages}}<li style="margin:4px 0"><span class="mono">{{.}}</span></li>{{end}}</ul>
    </details>
  </div>
  {{end}}

  <footer>{{.Disclaimer}}</footer>
</div>
</body>
</html>
`

type htmlShot struct {
	Label string
	URL   string
	Src   template.URL // data: URL of the JPEG
	Phone bool
}

func htmlShots(shots []scanner.Screenshot) []htmlShot {
	out := make([]htmlShot, 0, len(shots))
	for _, s := range shots {
		out = append(out, htmlShot{
			Label: s.Label, URL: s.URL, Phone: strings.HasPrefix(s.Label, "Phone"),
			Src: template.URL("data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(s.JPEG)), //nolint:gosec // our own JPEG bytes
		})
	}
	return out
}
