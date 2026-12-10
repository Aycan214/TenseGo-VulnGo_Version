package codebase

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseRemote(t *testing.T) {
	cases := []struct {
		in, clone, ref, sub string
	}{
		{"https://github.com/acme/shop", "https://github.com/acme/shop.git", "", ""},
		{"github.com/acme/shop.git", "https://github.com/acme/shop.git", "", ""},
		{" https://github.com/acme/shop/tree/main/backend/api ", "https://github.com/acme/shop.git", "main", "backend/api"},
		{"https://github.com/acme/shop/blob/dev/src/app.js", "https://github.com/acme/shop.git", "dev", "src"},
		{"https://github.com/acme/shop/commit/1a2b3c4", "https://github.com/acme/shop.git", "1a2b3c4", ""},
		{"https://gitlab.com/group/sub/project/-/tree/release/web", "https://gitlab.com/group/sub/project.git", "release", "web"},
		{"https://bitbucket.org/team/app/src/master/server/", "https://bitbucket.org/team/app.git", "master", "server"},
		{"git@github.com:acme/shop.git", "git@github.com:acme/shop.git", "", ""},
		{"https://git.acme.com/team/app.git", "https://git.acme.com/team/app.git", "", ""},
	}
	for _, c := range cases {
		r, err := ParseRemote(c.in)
		if err != nil || r.CloneURL != c.clone || r.Ref != c.ref || r.Subdir != c.sub {
			t.Errorf("ParseRemote(%q) = %+v, %v; want %s %s %s", c.in, r, err, c.clone, c.ref, c.sub)
		}
	}
	for _, bad := range []string{"--upload-pack=touch /tmp/x", "http://github.com/acme/shop", "file:///etc", "https://github.com/acme", "https://github.com/a/b/tree/main/../../x", "ext::sh -c id"} {
		if _, err := ParseRemote(bad); err == nil {
			t.Errorf("ParseRemote(%q) must fail", bad)
		}
	}
	for s, want := range map[string]bool{
		"https://github.com/acme/shop": true, "github.com/acme/shop": true, "git@gitlab.com:g/p.git": true,
		`C:\Users\ali\shop`: false, "./shop": false, ".": false, "/home/ali/shop": false, "shop": false,
	} {
		if IsRemote(s) != want {
			t.Errorf("IsRemote(%q) = %v", s, !want)
		}
	}
}

func TestFetchLocalRepository(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	src := writeTree(t, map[string]string{"README.md": "main\n", "backend/app.py": "print(1)\n"})
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", src, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q", "-b", "main")
	git("add", "-A")
	git("commit", "-q", "-m", "one")
	git("checkout", "-q", "-b", "feature")
	if err := os.WriteFile(filepath.Join(src, "backend", "feature.py"), []byte("print(2)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "-A")
	git("commit", "-q", "-m", "two")
	git("checkout", "-q", "main")

	allowLocalClone = true
	defer func() { allowLocalClone = false }()
	oldParse := parseForTest
	defer func() { parseForTest = oldParse }()
	parseForTest = func(string) (Remote, error) {
		return Remote{CloneURL: src, Ref: "feature", Subdir: "backend", Display: "local test repo"}, nil
	}
	dir, cleanup, err := Fetch(context.Background(), "https://example.invalid/acme/shop", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "feature.py")); err != nil {
		t.Errorf("the linked branch and folder must be checked out: %v", err)
	}
	r, err := Open(context.Background(), dir)
	if err != nil || !r.UsesGit || r.File("app.py") == nil {
		t.Fatalf("the download is scanned as a git repository: %v %+v", err, r)
	}
	root := filepath.Dir(filepath.Dir(dir))
	cleanup()
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Errorf("the download must be deleted (git objects are read-only on Windows): %v", err)
	}

	parseForTest = func(string) (Remote, error) {
		return Remote{CloneURL: src, Ref: "no-such-branch", Display: "local test repo"}, nil
	}
	if _, _, err := Fetch(context.Background(), "x", io.Discard); err == nil || !strings.Contains(err.Error(), "no-such-branch") {
		t.Errorf("a missing branch must be reported: %v", err)
	}
}

func TestChangedLines(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root := writeTree(t, map[string]string{"a.js": "one\ntwo\nthree\nfour\n", "b.js": "keep\n"})
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q", "-b", "main")
	git("add", "-A")
	git("commit", "-q", "-m", "base")
	git("checkout", "-q", "-b", "feature")
	if err := os.WriteFile(filepath.Join(root, "a.js"), []byte("one\nTWO\nthree\nfour\nfive\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("commit", "-q", "-am", "change")
	if err := os.WriteFile(filepath.Join(root, "new.js"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Open(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := r.ChangedLines(context.Background(), "main")
	if err != nil {
		t.Fatal(err)
	}
	a := changed["a.js"]
	if !InRanges(a, 2) || !InRanges(a, 5) || InRanges(a, 1) || InRanges(a, 3) {
		t.Errorf("a.js ranges: %v", a)
	}
	if _, ok := changed["b.js"]; ok {
		t.Error("b.js did not change")
	}
	if !InRanges(changed["new.js"], 1) {
		t.Errorf("an untracked new file counts as changed: %v", changed)
	}
	if _, err := r.ChangedLines(context.Background(), "--output=/tmp/x"); err == nil {
		t.Error("an option-like base must be refused")
	}
}
