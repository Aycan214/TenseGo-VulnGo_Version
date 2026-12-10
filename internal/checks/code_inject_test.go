package checks

import (
	"strings"
	"testing"

	"github.com/Errtu0/vulngo/internal/scanner"
)

func TestInjectionAndXSS(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"package.json": `{"dependencies":{"express":"^4"}}`,
		"server/routes.js": strings.Join([]string{
			"const { exec, execFile } = require('child_process')",
			"const fs = require('fs')",
			"app.get('/convert', (req, res) => {",
			"  const name = req.query.file",                       // 4 source
			"  const cmd = 'convert ' + name + ' out.png'",        // 5 propagates
			"  exec(cmd, done)",                                   // 6 command (via flow)
			"  execFile('convert', [name, 'out.png'])",            // safe: no shell
			"  fs.readFile('uploads/' + req.params.doc, cb)",      // 8 path (direct)
			"  fs.readFile('uploads/' + path.basename(name), cb)", // safe: basename
			"  const target = req.query.next",                     // 10
			"  res.redirect(target)",                              // 11 redirect
			"  res.redirect('/dashboard')",                        // safe literal
			"  const r = await fetch(req.body.webhook)",           // 13 ssrf
			"  const m = /x/.exec(name)",                          // safe: RegExp.exec
			"  res.send('<h1>' + req.query.q + '</h1>')",          // 15 reflected xss
			"  eval(req.body.expr)",                               // 16 eval
			"})",
			"function other() {",
			"  exec('ls -la', done)", // safe: literal, other function
			"}",
		}, "\n"),
		"web/search.js": strings.Join([]string{
			"const q = new URLSearchParams(location.search).get('q')",       // 1 browser source
			"document.getElementById('out').innerHTML = 'Results for ' + q", // 2 dom xss
			"document.getElementById('x').innerHTML = '<b>static</b>'",      // safe literal
			"fetch('/api/search?q=' + encodeURIComponent(q))",               // not ssrf: browser code
			"const token = Math.random().toString(36).slice(2)",             // 5 weak random
			"const hue = Math.random() * 360",                               // not a token
		}, "\n"),
		"web/Comment.jsx": "export const C = ({ c }) => <div dangerouslySetInnerHTML={{ __html: c.body }} />\nexport const D = ({ c }) => <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(c.body) }} />\n",
		"web/Post.vue":    "<template><div v-html=\"post.html\"></div></template>\n",
		"app/views.py": strings.Join([]string{
			"import os, subprocess, pickle, yaml",
			"def run(request):",
			"    host = request.GET.get('host')",                           // 3
			"    os.system('ping -c 1 ' + host)",                           // 4 command
			"    subprocess.run(['ping', '-c', '1', host])",                // safe: list, no shell
			"    subprocess.run(f'nslookup {host}', shell=True)",           // 6 command
			"    data = pickle.loads(request.body)",                        // 7 deserialization (tainted: high)
			"    cfg = yaml.load(open('c.yml'))",                           // 8 yaml unsafe (medium)
			"    cfg2 = yaml.safe_load(open('c.yml'))",                     // safe
			"    return render_template_string('Hi ' + request.args['n'])", // 10 template injection
			"    return redirect(request.GET.get('next'))",                 // 11 redirect
			"    r = requests.get(request.args.get('url'))",                // 12 ssrf
		}, "\n"),
		"app/templates/post.html": "<article>{{ post.body|safe }}</article>\n",
		"public/index.php": strings.Join([]string{
			"<?php",
			"$page = $_GET['page'];",         // 2
			"include($page . '.php');",       // 3 LFI (critical)
			"echo 'Hello ' . $_GET['name'];", // 4 reflected xss
			"echo 'Hello ' . htmlspecialchars($_GET['name']);", // safe
			"$token = md5(uniqid(rand(), true));",              // 6 weak random
			"shell_exec('whois ' . $_POST['domain']);",         // 7 command
			"$obj = unserialize($_COOKIE['cart']);",            // 8 deserialization
		}, "\n"),
		"resources/views/show.blade.php": "<div>{!! $post->body !!}</div>\n{!! csrf_field() !!}\n",
		"cmd/api/main.go": strings.Join([]string{
			"package main",
			"import (\"math/rand\"; \"os/exec\"; \"net/http\")",
			"func handler(w http.ResponseWriter, r *http.Request) {",
			"\tdomain := r.URL.Query().Get(\"d\")",                               // 4
			"\tout, _ := exec.Command(\"sh\", \"-c\", \"dig \"+domain).Output()", // 5 command
			"\t_ = exec.Command(\"dig\", domain)",                                // safe: no shell
			"\thttp.Redirect(w, r, r.FormValue(\"next\"), 302)",                  // 7 redirect
			"\tresetToken := rand.Int63()",                                       // 8 weak random
			"}",
		}, "\n"),
		"tests/test_views.py": "os.system('rm ' + request.GET['x'])\n",
	})
	var cs []scanner.Check
	for _, c := range Code() {
		switch c.ID() {
		case "injection", "xss", "sessions":
			cs = append(cs, c)
		}
	}
	got := byRule(runCode(t, dir, cs...))
	expect := func(rule string, want ...string) {
		t.Helper()
		loc := locations(got[rule])
		for _, w := range want {
			if !strings.Contains(" "+loc+" ", " "+w+" ") {
				t.Errorf("%s: missing %s (got %s)", rule, w, loc)
			}
		}
		if n := len(got[rule]); n != len(want) {
			t.Errorf("%s: %d finding(s), want %d: %s", rule, n, len(want), loc)
		}
	}
	expect("injection.command", "server/routes.js:6", "app/views.py:4", "app/views.py:6", "public/index.php:7", "cmd/api/main.go:5")
	expect("injection.path-traversal", "server/routes.js:8", "public/index.php:3")
	expect("injection.open-redirect", "server/routes.js:11", "app/views.py:11", "cmd/api/main.go:7")
	expect("injection.ssrf", "server/routes.js:13", "app/views.py:12")
	expect("injection.code-eval", "server/routes.js:16", "app/views.py:10")
	expect("injection.unsafe-deserialization", "app/views.py:7", "app/views.py:8", "public/index.php:8")
	expect("xss.dom", "server/routes.js:15", "web/search.js:2", "public/index.php:4")
	expect("xss.raw-html", "web/Comment.jsx:1", "web/Post.vue:1", "app/templates/post.html:1", "resources/views/show.blade.php:1")
	expect("sessions.weak-random", "web/search.js:5", "public/index.php:6", "cmd/api/main.go:8")

	for _, f := range got["injection.command"] {
		if f.URL == "server/routes.js" && (f.Severity != scanner.SeverityHigh || !strings.Contains(f.Evidence, "request data from line 4")) {
			t.Errorf("the flow must name the source line: %s %q", f.Severity, f.Evidence)
		}
	}
	for _, f := range got["injection.path-traversal"] {
		if f.URL == "public/index.php" && f.Severity != scanner.SeverityCritical {
			t.Errorf("a PHP include of request data is critical: %s", f.Severity)
		}
	}
	for _, f := range got["injection.unsafe-deserialization"] {
		want := scanner.SeverityMedium
		if f.Line == 7 && f.URL == "app/views.py" || f.URL == "public/index.php" {
			want = scanner.SeverityHigh // fed with request data
		}
		if f.Severity != want {
			t.Errorf("%s: %s, want %s", f.Location(), f.Severity, want)
		}
	}
}

func TestSQLFlowSeverity(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"api/users.js": strings.Join([]string{
			"router.get('/users', async (req, res) => {",
			"  const { sort } = req.query",                                          // 2
			"  const rows = await db.query(`SELECT * FROM users ORDER BY ${sort}`)", // 3 tainted
			"  const table = 'users'",
			"  const all = await db.query(`SELECT * FROM ${table}`)", // 5 constant
			"})",
		}, "\n"),
	})
	got := byRule(runCode(t, dir, SQL()))
	for _, f := range got["sql.string-built"] {
		switch f.Line {
		case 3:
			if f.Severity != scanner.SeverityHigh || !strings.Contains(f.Evidence, "request data from line 2") {
				t.Errorf("tainted query: %s %q", f.Severity, f.Evidence)
			}
		case 5:
			if f.Severity != scanner.SeverityMedium || !strings.Contains(f.Evidence, "make sure none") {
				t.Errorf("query from a constant: %s %q", f.Severity, f.Evidence)
			}
		default:
			t.Errorf("unexpected %s", f.Location())
		}
	}
	if len(got["sql.string-built"]) != 2 {
		t.Errorf("want 2 findings, got %v", locations(got["sql.string-built"]))
	}
}
