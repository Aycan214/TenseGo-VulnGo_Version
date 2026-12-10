package browser

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Chrome for Testing is Google's official, versioned Chrome build for
// automation. vulngo installs its headless shell when no browser is found.
var (
	cftIndex = "https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json"
	// downloadAllowed restricts downloads to Google's storage over HTTPS; a
	// test replaces it to serve a local archive.
	downloadAllowed = func(u *url.URL) bool {
		return u.Scheme == "https" && (u.Host == "storage.googleapis.com" || strings.HasSuffix(u.Host, ".storage.googleapis.com"))
	}
	downloadClient = &http.Client{Timeout: 20 * time.Minute}
)

const maxBrowserDownload = 500 << 20

// installRoot is where vulngo keeps its own browser (a variable for tests).
var installRoot = func() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "vulngo", "browser")
}

// installedBrowser returns the browser installed by Install, if any.
func installedBrowser() string {
	name := "chrome-headless-shell"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	matches, _ := filepath.Glob(filepath.Join(installRoot(), "chrome-headless-shell-*", name))
	if len(matches) > 0 {
		return matches[len(matches)-1]
	}
	return ""
}

// cftPlatform names this machine's platform in Chrome for Testing.
func cftPlatform() (string, error) {
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "windows/amd64", "windows/arm64":
		return "win64", nil
	case "windows/386":
		return "win32", nil
	case "darwin/arm64":
		return "mac-arm64", nil
	case "darwin/amd64":
		return "mac-x64", nil
	case "linux/amd64":
		return "linux64", nil
	}
	return "", fmt.Errorf("Chrome for Testing has no build for %s/%s: install Chromium with your package manager", runtime.GOOS, runtime.GOARCH)
}

// Install downloads Chrome for Testing's headless shell (about 100 MB) into
// vulngo's cache directory and returns its path. Progress goes to w.
func Install(ctx context.Context, w io.Writer) (string, error) {
	platform, err := cftPlatform()
	if err != nil {
		return "", err
	}
	var index struct {
		Channels map[string]struct {
			Version   string `json:"version"`
			Downloads map[string][]struct {
				Platform string `json:"platform"`
				URL      string `json:"url"`
			} `json:"downloads"`
		} `json:"channels"`
	}
	if err := getJSON(ctx, cftIndex, &index); err != nil {
		return "", fmt.Errorf("read the Chrome for Testing index: %w", err)
	}
	stable, ok := index.Channels["Stable"]
	if !ok {
		return "", errors.New("the Chrome for Testing index has no Stable channel")
	}
	var archive string
	for _, d := range stable.Downloads["chrome-headless-shell"] {
		if d.Platform == platform {
			archive = d.URL
		}
	}
	if archive == "" {
		return "", fmt.Errorf("no chrome-headless-shell download for %s in the Chrome for Testing index", platform)
	}
	u, err := url.Parse(archive)
	if err != nil || !downloadAllowed(u) {
		return "", fmt.Errorf("refusing to download the browser from %s", archive)
	}
	fmt.Fprintf(w, "Downloading Chrome for Testing %s (headless shell, %s) from %s ...\n", stable.Version, platform, u.Host)

	root := installRoot()
	if err := os.MkdirAll(root, 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(root, "download-*.zip")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if err := download(ctx, archive, tmp, w); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	staging, err := os.MkdirTemp(root, "unpack-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(staging)
	if err := unzip(tmp.Name(), staging); err != nil {
		return "", fmt.Errorf("unpack the browser: %w", err)
	}
	dirName := "chrome-headless-shell-" + platform
	final := filepath.Join(root, dirName)
	_ = os.RemoveAll(final)
	if err := os.Rename(filepath.Join(staging, dirName), final); err != nil {
		return "", fmt.Errorf("install the browser: %w", err)
	}
	path := installedBrowser()
	if path == "" {
		return "", errors.New("the downloaded archive has no chrome-headless-shell executable")
	}
	fmt.Fprintf(w, "Installed %s\n", path)
	return path, nil
}

func getJSON(ctx context.Context, rawURL string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := downloadClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d", req.URL.Host, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(into)
}

func download(ctx context.Context, rawURL string, dst io.Writer, w io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := downloadClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download answered %d", resp.StatusCode)
	}
	pw := &progressWriter{w: w, total: resp.ContentLength}
	n, err := io.Copy(io.MultiWriter(dst, pw), io.LimitReader(resp.Body, maxBrowserDownload+1))
	if err != nil {
		return err
	}
	if n > maxBrowserDownload {
		return fmt.Errorf("download is larger than %d MB", maxBrowserDownload>>20)
	}
	if resp.ContentLength > 0 && n != resp.ContentLength {
		return fmt.Errorf("download incomplete: %d of %d bytes", n, resp.ContentLength)
	}
	fmt.Fprintln(w)
	return nil
}

// progressWriter prints a percentage every 10%.
type progressWriter struct {
	w     io.Writer
	total int64
	done  int64
	last  int64
}

func (p *progressWriter) Write(b []byte) (int, error) {
	p.done += int64(len(b))
	if p.total > 0 {
		if pct := p.done * 100 / p.total; pct/10 > p.last/10 {
			p.last = pct
			fmt.Fprintf(p.w, "  %d%%", pct)
		}
	}
	return len(b), nil
}

// unzip extracts archive into dir, refusing entries that would land outside
// it (zip slip) and links.
func unzip(archive, dir string) error {
	r, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer r.Close()
	root, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	for _, f := range r.File {
		target := filepath.Join(root, filepath.FromSlash(f.Name))
		if target != root && !strings.HasPrefix(target, root+string(os.PathSeparator)) {
			return fmt.Errorf("archive entry %q escapes the install directory", f.Name)
		}
		mode := f.Mode()
		switch {
		case mode.IsDir():
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		case mode&os.ModeSymlink != 0:
			continue // links are not needed by the headless shell
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		perm := os.FileMode(0o644)
		if mode&0o111 != 0 || strings.HasSuffix(f.Name, ".exe") || strings.HasSuffix(f.Name, "chrome-headless-shell") {
			perm = 0o755
		}
		if err := extractFile(f, target, perm); err != nil {
			return err
		}
	}
	return nil
}

func extractFile(f *zip.File, target string, perm os.FileMode) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, io.LimitReader(rc, maxBrowserDownload)); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
