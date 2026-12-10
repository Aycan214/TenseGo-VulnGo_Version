package codebase

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for p, body := range files {
		abs := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestStripComments(t *testing.T) {
	cases := []struct{ lang, in, want string }{
		{"js", "a = 1 // md5(password)\nb = 'x // not a comment'", "a = 1                 \nb = 'x // not a comment'"},
		{"js", "/* sql: SELECT */ q(`SELECT ${x} // keep`)", "                  q(`SELECT ${x} // keep`)"},
		{"py", "x = 1  # md5(password)\ns = \"\"\"# inside\"\"\"", "x = 1                 \ns = \"\"\"# inside\"\"\""},
		{"php", "$a = 1; # hash\n$u = \"http://x\";", "$a = 1;       \n$u = \"http://x\";"},
		{"go", "s := `raw \\` // c", "s := `raw \\`     "},
		{"json", "{\"a\": \"//\"}", "{\"a\": \"//\"}"},
	}
	for _, c := range cases {
		if got := StripComments(c.lang, c.in); got != c.want {
			t.Errorf("%s %q:\n got %q\nwant %q", c.lang, c.in, got, c.want)
		}
		if len(StripComments(c.lang, c.in)) != len(c.in) {
			t.Errorf("length changed for %q", c.in)
		}
	}
}

func TestOpenWithoutGit(t *testing.T) {
	root := writeTree(t, map[string]string{
		".gitignore":                "/secret.txt\nlogs/\n*.log\n",
		"src/app.js":                "const x = 1\n// comment\nconst y = 2\n",
		"src/app.test.js":           "test()",
		"dist/bundle.js":            "x",
		"node_modules/lib/index.js": "x",
		"secret.txt":                "x",
		"logs/a.txt":                "x",
		"debug.log":                 "x",
		"package.json":              `{"dependencies":{"express":"^4.18.0"},"devDependencies":{"jest":"29"}}`,
		"api/requirements.txt":      "Django==4.2.1\n# comment\nflask_cors>=3\n",
		"Dockerfile":                "FROM node:20",
		".env.production":           "A=1",
		"tests/fixtures/data.json":  "{}",
		"backend/go.mod":            "module x\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n",
		"web/composer.json":         `{"require":{"Laravel/Framework":"^10"}}`,
	})
	r, err := Open(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range r.Files {
		paths = append(paths, f.Path)
	}
	got := strings.Join(paths, " ")
	for _, skipped := range []string{"node_modules", "secret.txt", "logs/a.txt", "debug.log"} {
		if strings.Contains(got, skipped) {
			t.Errorf("%s should be skipped: %s", skipped, got)
		}
	}
	if r.UsesGit || r.GitNote == "" {
		t.Errorf("a plain directory must not use git (note %q)", r.GitNote)
	}
	app := r.File("src/app.js")
	if app == nil || app.Lang != "js" || app.Test || app.Generated || app.Line(strings.Index(app.Text(), "const y")) != 3 || app.LineText(3) != "const y = 2" {
		t.Fatalf("src/app.js: %+v", app)
	}
	if f := r.File("src/app.test.js"); f == nil || !f.Test {
		t.Error("app.test.js is a test")
	}
	if f := r.File("dist/bundle.js"); f == nil || !f.Generated {
		t.Error("dist is build output")
	}
	if f := r.File("tests/fixtures/data.json"); f == nil || !f.Test {
		t.Error("fixtures are test data")
	}
	if r.File(".env.production").Lang != "env" || r.File("Dockerfile").Lang != "docker" {
		t.Error("env and Dockerfile languages")
	}
	for _, d := range [][2]string{{"npm", "express"}, {"npm", "jest"}, {"pypi", "django"}, {"pypi", "Flask-CORS"}, {"go", "github.com/gin-gonic/gin"}, {"composer", "laravel/framework"}} {
		if !r.HasDep(d[0], d[1]) {
			t.Errorf("dependency %s %s not found", d[0], d[1])
		}
	}
	fw := strings.Join(r.Frameworks(), ",")
	for _, want := range []string{"express", "django", "laravel", "gin"} {
		if !strings.Contains(fw, want) {
			t.Errorf("frameworks %q lack %s", fw, want)
		}
	}
	if got := len(r.Source("js")); got != 1 {
		t.Errorf("Source(js) = %d files, want only src/app.js", got)
	}
}

func TestOpenWithGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root := writeTree(t, map[string]string{
		".gitignore": ".env\n",
		".env":       "SECRET=1",
		"app.py":     "print(1)",
		"new.py":     "print(2)",
	})
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	git("add", ".gitignore", "app.py")
	git("commit", "-q", "-m", "init")
	r, err := Open(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if !r.UsesGit {
		t.Fatalf("git not used: %s", r.GitNote)
	}
	if r.File(".env") != nil {
		t.Error(".env is ignored by git and must not be indexed")
	}
	if f := r.File("app.py"); f == nil || !f.Tracked {
		t.Error("app.py is committed")
	}
	if f := r.File("new.py"); f == nil || f.Tracked {
		t.Error("new.py is untracked but not ignored: indexed, not tracked")
	}
}
