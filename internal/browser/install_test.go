package browser

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, body)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestInstall(t *testing.T) {
	platform, err := cftPlatform()
	if err != nil {
		t.Skip(err)
	}
	exe := "chrome-headless-shell"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	archive := zipOf(t, map[string]string{"chrome-headless-shell-" + platform + "/" + exe: "binary", "chrome-headless-shell-" + platform + "/LICENSE": "x"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.json":
			fmt.Fprintf(w, `{"channels":{"Stable":{"version":"130.0.1","downloads":{"chrome-headless-shell":[{"platform":%q,"url":"http://%s/shell.zip"}]}}}}`, platform, r.Host)
		case "/shell.zip":
			_, _ = w.Write(archive)
		}
	}))
	defer srv.Close()
	root := t.TempDir()
	oldIndex, oldAllowed, oldRoot := cftIndex, downloadAllowed, installRoot
	defer func() { cftIndex, downloadAllowed, installRoot = oldIndex, oldAllowed, oldRoot }()
	cftIndex, installRoot = srv.URL+"/index.json", func() string { return root }

	// Only Google's storage over HTTPS is accepted.
	if _, err := Install(context.Background(), io.Discard); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("a download outside storage.googleapis.com must be refused: %v", err)
	}
	downloadAllowed = func(u *url.URL) bool { return u.Host == strings.TrimPrefix(srv.URL, "http://") }
	path, err := Install(context.Background(), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(root, "chrome-headless-shell-"+platform, exe); path != want {
		t.Errorf("path = %s, want %s", path, want)
	}
	if got := installedBrowser(); got != path {
		t.Errorf("installed browser = %q", got)
	}
	if list, err := FindAll(""); err != nil || list[len(list)-1] != path {
		t.Errorf("FindAll must include vulngo's own browser last: %v %v", list, err)
	}
}

func TestUnzipRejectsEscapes(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "evil.zip")
	if err := os.WriteFile(archive, zipOf(t, map[string]string{"../evil.txt": "x"}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unzip(archive, filepath.Join(dir, "out")); err == nil {
		t.Error("an entry outside the target directory must be rejected")
	}
	if _, err := os.Stat(filepath.Join(dir, "evil.txt")); err == nil {
		t.Error("the escaping file was written")
	}
}
