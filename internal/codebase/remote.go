package codebase

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Remote is a repository on a Git server, with an optional branch, tag or
// commit and a subfolder, as pasted from the browser (for example
// https://github.com/acme/shop/tree/main/backend).
type Remote struct {
	CloneURL string
	Ref      string
	Subdir   string
	Display  string
}

var (
	scpLike   = regexp.MustCompile(`^[\w.-]+@[\w.-]+:[\w./~-]+$`) // git@github.com:acme/shop.git
	safeRef   = regexp.MustCompile(`^[\w][\w./+@-]*$`)
	knownHost = regexp.MustCompile(`(?i)^(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/`)
)

// cloneTimeLimit bounds downloading a repository.
const cloneTimeLimit = 15 * time.Minute

// IsRemote reports whether s names a repository on a server (an https or
// ssh URL, git@host:path, or github.com/owner/repo) rather than a folder.
func IsRemote(s string) bool {
	s = strings.TrimSpace(strings.Trim(strings.TrimSpace(s), `"'`))
	low := strings.ToLower(s)
	return strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "ssh://") ||
		strings.HasPrefix(low, "git://") || scpLike.MatchString(s) || knownHost.MatchString(s)
}

// ParseRemote reads a repository link. Links to a branch, tag, commit or
// folder on GitHub, GitLab, Bitbucket and Codeberg are understood; any other
// host is cloned as given.
func ParseRemote(raw string) (Remote, error) {
	s := strings.TrimSpace(strings.Trim(strings.TrimSpace(raw), `"'`))
	r := Remote{Display: s}
	if strings.HasPrefix(s, "-") {
		return r, fmt.Errorf("%q is not a repository link", s)
	}
	if scpLike.MatchString(s) {
		r.CloneURL = s
		return r, nil
	}
	if knownHost.MatchString(s) {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return r, fmt.Errorf("%q is not a repository link", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "ssh":
	case "http", "git":
		return r, fmt.Errorf("%s:// sends the code unencrypted; use the https:// link of the repository", u.Scheme)
	default:
		return r, fmt.Errorf("unsupported link %q (use the https:// or git@ link of the repository)", raw)
	}
	if u.Scheme == "ssh" {
		r.CloneURL = s
		return r, nil
	}
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	base := u.Scheme + "://" + u.Host
	switch host {
	case "github.com", "codeberg.org":
		if len(parts) < 2 {
			return r, fmt.Errorf("%q is not a repository link (expected %s/owner/repository)", raw, host)
		}
		r.CloneURL = base + "/" + parts[0] + "/" + strings.TrimSuffix(parts[1], ".git") + ".git"
		r.Ref, r.Subdir = refAndPath(parts[2:], "tree", "blob", "commit", "src")
	case "gitlab.com":
		project, rest := parts, []string(nil)
		for i, p := range parts {
			if p == "-" {
				project, rest = parts[:i], parts[i+1:]
				break
			}
		}
		if len(project) < 2 {
			return r, fmt.Errorf("%q is not a repository link (expected gitlab.com/group/project)", raw)
		}
		project[len(project)-1] = strings.TrimSuffix(project[len(project)-1], ".git")
		r.CloneURL = base + "/" + strings.Join(project, "/") + ".git"
		r.Ref, r.Subdir = refAndPath(rest, "tree", "blob", "commit")
	case "bitbucket.org":
		if len(parts) < 2 {
			return r, fmt.Errorf("%q is not a repository link (expected bitbucket.org/workspace/repository)", raw)
		}
		r.CloneURL = base + "/" + parts[0] + "/" + strings.TrimSuffix(parts[1], ".git") + ".git"
		r.Ref, r.Subdir = refAndPath(parts[2:], "src", "commits")
	default:
		r.CloneURL = s // self-hosted Gitea, GitLab, ...: clone the link as given
	}
	if r.Ref != "" && !safeRef.MatchString(r.Ref) {
		return r, fmt.Errorf("unusual branch name %q in the link", r.Ref)
	}
	for _, seg := range strings.Split(r.Subdir, "/") {
		if seg == ".." {
			return r, fmt.Errorf("the folder in the link leaves the repository")
		}
	}
	return r, nil
}

// refAndPath reads ".../tree/<ref>/<path>" style suffixes.
func refAndPath(rest []string, markers ...string) (string, string) {
	if len(rest) < 2 {
		return "", ""
	}
	for _, m := range markers {
		if rest[0] == m {
			p := strings.Join(rest[2:], "/")
			if rest[0] == "blob" && p != "" {
				p = path.Dir(p) // a link to a file: scan its folder
				if p == "." {
					p = ""
				}
			}
			return rest[1], p
		}
	}
	return "", ""
}

// cloneSafety keeps git from running anything during the download: no hooks,
// no submodules, no external or local-file transports, no LFS downloads.
var cloneSafety = []string{
	"-c", "core.hooksPath=" + os.DevNull, "-c", "core.fsmonitor=false", "-c", "protocol.ext.allow=never",
	"-c", "protocol.file.allow=never", "-c", "submodule.recurse=false", "-c", "core.longpaths=true",
	"-c", "advice.detachedHead=false", "-c", "core.autocrlf=false",
}

// allowLocalClone and parseForTest let tests clone a local repository.
var (
	allowLocalClone = false
	parseForTest    = ParseRemote
)

// Fetch downloads the repository behind a link into a temporary folder and
// returns the folder to scan (the linked subfolder, if any) and a function
// that deletes the download. Progress goes to w. The full history is cloned,
// so the history check can search it for leaked keys.
func Fetch(ctx context.Context, raw string, w io.Writer) (string, func(), error) {
	rem, err := parseForTest(raw)
	if err != nil {
		return "", func() {}, err
	}
	if _, err := exec.LookPath("git"); err != nil {
		return "", func() {}, errors.New("git is needed to download a repository from a link: install git (https://git-scm.com/downloads), or download the code yourself and give its folder")
	}
	tmp, err := os.MkdirTemp("", "vulngo-repo-")
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() { removeTree(tmp) }
	dest := filepath.Join(tmp, "repo")
	fmt.Fprintf(w, "Downloading %s ...\n", rem.Display)

	ctx, cancel := context.WithTimeout(ctx, cloneTimeLimit)
	defer cancel()
	args := append([]string{}, cloneSafety...)
	if allowLocalClone {
		args = append(args, "-c", "protocol.file.allow=always") // tests only; later -c wins
	}
	args = append(args, "clone", "--quiet", "--no-recurse-submodules", "--", rem.CloneURL, dest)
	if err := runGit(ctx, args...); err != nil {
		cleanup()
		return "", func() {}, cloneError(rem, err)
	}
	if rem.Ref != "" {
		if err := runGit(ctx, append(append([]string{}, cloneSafety...), "-C", dest, "checkout", "--quiet", rem.Ref, "--")...); err != nil {
			cleanup()
			return "", func() {}, fmt.Errorf("the branch, tag or commit %q from the link was not found in the repository", rem.Ref)
		}
	}
	dir := dest
	if rem.Subdir != "" {
		dir = filepath.Join(dest, filepath.FromSlash(rem.Subdir))
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			cleanup()
			return "", func() {}, fmt.Errorf("the folder %q from the link is not in the repository", rem.Subdir)
		}
	}
	return dir, cleanup, nil
}

func runGit(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1", "LC_ALL=C")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return fmt.Errorf("the download took longer than %s", cloneTimeLimit)
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}

// cloneError turns git's message into advice.
func cloneError(rem Remote, err error) error {
	msg := err.Error()
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "repository not found") || strings.Contains(low, "authentication failed") ||
		strings.Contains(low, "could not read username") || strings.Contains(low, "terminal prompts disabled") ||
		strings.Contains(low, "permission denied") || strings.Contains(low, "403") || strings.Contains(low, "404"):
		return fmt.Errorf("could not download %s: the repository doesn't exist or is private. For a private repository, sign in to it with git on this computer first (Git Credential Manager, or gh auth login), or download the code and give its folder", rem.Display)
	case strings.Contains(low, "could not resolve host") || strings.Contains(low, "unable to access"):
		return fmt.Errorf("could not reach the server for %s: check the link and the internet connection", rem.Display)
	}
	return fmt.Errorf("could not download %s: %s", rem.Display, firstLine(msg))
}

// removeTree deletes a folder even when git made its files read-only
// (Windows refuses to delete read-only files).
func removeTree(dir string) {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil {
			_ = os.Chmod(p, 0o777)
		}
		return nil
	})
	_ = os.RemoveAll(dir)
}

// ChangedLines returns, per file (slash path relative to the root), the line
// ranges added or changed since base (a branch, tag or commit), including
// uncommitted changes; new untracked files count as entirely changed.
func (r *Repo) ChangedLines(ctx context.Context, base string) (map[string][][2]int, error) {
	if !r.UsesGit {
		return nil, fmt.Errorf("--diff-base needs a git repository (%s)", r.GitNote)
	}
	if strings.HasPrefix(base, "-") || !safeRef.MatchString(base) {
		return nil, fmt.Errorf("--diff-base: %q is not a branch, tag or commit", base)
	}
	args := []string{"diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--relative", "--merge-base", base}
	out, err := r.Git(ctx, args...)
	if err != nil {
		// git older than 2.30 has no --merge-base: diff against base itself
		out, err = r.Git(ctx, "diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--relative", base)
		if err != nil {
			return nil, fmt.Errorf("--diff-base %s: %v", base, err)
		}
	}
	changed := map[string][][2]int{}
	file := ""
	for _, line := range strings.Split(string(out), "\n") {
		switch {
		case strings.HasPrefix(line, "+++ "):
			file = strings.TrimPrefix(strings.TrimPrefix(line, "+++ "), "b/")
			if file == "/dev/null" {
				file = ""
			}
		case strings.HasPrefix(line, "@@ ") && file != "":
			if m := hunkHeader.FindStringSubmatch(line); m != nil {
				start, _ := strconv.Atoi(m[1])
				count := 1
				if m[2] != "" {
					count, _ = strconv.Atoi(m[2])
				}
				if count > 0 {
					changed[file] = append(changed[file], [2]int{start, start + count - 1})
				}
			}
		}
	}
	for _, f := range r.Files {
		if !f.Tracked {
			changed[f.Path] = [][2]int{{0, 1 << 30}}
		}
	}
	return changed, nil
}

var hunkHeader = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)

// InRanges reports whether line (0 = the whole file) is in one of ranges.
func InRanges(ranges [][2]int, line int) bool {
	for _, r := range ranges {
		if line == 0 || (line >= r[0] && line <= r[1]) {
			return true
		}
	}
	return false
}
