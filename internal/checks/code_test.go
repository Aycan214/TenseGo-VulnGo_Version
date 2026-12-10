package checks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Errtu0/vulngo/internal/scanner"
)

// Fake credentials are assembled at run time so the test source never
// contains a string with the shape of a real key.
var (
	fakeStripe = "sk_" + "live_" + strings.Repeat("a1B2c3", 5)
	fakeGitHub = "gh" + "p_" + strings.Repeat("Z9y8", 9)
	fakeAWS    = "AK" + "IA" + "QWERTYUIOPASDFGH"
)

// writeRepo creates files under a temporary directory.
func writeRepo(t *testing.T, files map[string]string) string {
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

// gitRun runs git in dir with a throwaway identity.
func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// runCode runs code checks against the repository at dir.
func runCode(t *testing.T, dir string, cs ...scanner.Check) []scanner.Finding {
	t.Helper()
	target, err := scanner.NewCodeTarget(scanner.Options{Repo: dir, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	var out []scanner.Finding
	for _, c := range cs {
		fs, err := c.Run(context.Background(), target)
		if err != nil {
			t.Fatalf("%s: %v", c.ID(), err)
		}
		for i := range fs {
			fs[i].Check = c.ID()
		}
		out = append(out, fs...)
	}
	return out
}

// byRule groups findings by rule ID.
func byRule(fs []scanner.Finding) map[string][]scanner.Finding {
	m := map[string][]scanner.Finding{}
	for _, f := range fs {
		m[f.RuleID] = append(m[f.RuleID], f)
	}
	return m
}

func locations(fs []scanner.Finding) string {
	var parts []string
	for _, f := range fs {
		parts = append(parts, f.Location())
	}
	return strings.Join(parts, " ")
}

func TestCodeSecrets(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := writeRepo(t, map[string]string{
		".gitignore":         "node_modules/\n",
		"src/payments.js":    "// billing\nconst stripe = require('stripe')('" + fakeStripe + "')\n",
		"src/db.py":          "import os\nDB_PASSWORD = \"Xk9#mQ2$vL7pR4\"\nAPI_KEY = os.environ['API_KEY']\n",
		"src/labels.js":      "export const passwordLabel = 'Password'\nconst f = { type: 'password', secretField: 'user_secret_answer' }\n",
		"locales/tr.json":    `{"password": "Parolaniz123!"}`,
		"docker-compose.yml": "services:\n  web:\n    environment:\n      DATABASE_URL: postgres://postgres:postgres@db:5432/app\n",
		"config/prod.js":     "module.exports = { db: 'postgres://admin:" + "S3cr3tPassw0rd" + "@prod-db.acme-corp.net:5432/app' }\n",
		"docs/aws.md":        "Example: AKIAIOSFODNN7EXAMPLE\n",
		"tests/fixtures.js":  "const key = '" + fakeAWS + "'\n",
		".env.production":    "NEXT_PUBLIC_API=https://api.acme-corp.net\nSTRIPE_SECRET_KEY=rk_" + "test_9Hq2Lm4Xw8Zp\nPORT=3000\n",
		".env.example":       "STRIPE_SECRET_KEY=sk_live_your_key_here\n",
		"certs/signing.p12":  "\x00\x01binary",
	})
	gitRun(t, dir, "init", "-q")
	// first commit: a GitHub token and a .env file that are later removed
	if err := os.WriteFile(filepath.Join(dir, "old.js"), []byte("const token = '"+fakeGitHub+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.staging"), []byte("DB_PASSWORD=hunter2hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "init")
	gitRun(t, dir, "rm", "-q", "old.js", ".env.staging")
	gitRun(t, dir, "commit", "-q", "-m", "remove secrets")
	// an untracked, not ignored .env
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("JWT_SECRET=9fK2mPq8sLx4vB7n\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got := byRule(runCode(t, dir, Secrets(), History()))

	hard := got["secrets.hardcoded"]
	if loc := locations(hard); !strings.Contains(loc, "src/payments.js:2") || !strings.Contains(loc, "config/prod.js:1") || !strings.Contains(loc, "tests/fixtures.js:1") {
		t.Errorf("hardcoded secrets at %s", loc)
	}
	for _, f := range hard {
		if strings.Contains(f.Evidence, "a1B2c3a1B2c3") || strings.Contains(f.Evidence, "S3cr3tPassw0rd") {
			t.Errorf("secret value printed: %s", f.Evidence)
		}
		switch f.URL {
		case "src/payments.js":
			if f.Severity != scanner.SeverityCritical {
				t.Errorf("live Stripe key: %s", f.Severity)
			}
		case "tests/fixtures.js":
			if f.Severity != scanner.SeverityLow || !strings.Contains(f.Evidence, "(test file)") {
				t.Errorf("a key in a test file is low: %s %s", f.Severity, f.Evidence)
			}
		case "docker-compose.yml", "docs/aws.md":
			t.Errorf("dev database and documentation example must not be reported: %s", f.Evidence)
		}
	}
	if gen := got["secrets.generic-credential"]; len(gen) != 1 || gen[0].Location() != "src/db.py:2" || !strings.Contains(gen[0].Evidence, "DB_PASSWORD = Xk9#mQ") {
		t.Errorf("generic credentials: %s %v", locations(gen), gen)
	}
	if env := got["secrets.env-committed"]; len(env) != 1 || env[0].URL != ".env.production" || !strings.Contains(env[0].Evidence, "STRIPE_SECRET_KEY") || strings.Contains(env[0].Evidence, "NEXT_PUBLIC_API") || strings.Contains(env[0].Evidence, "9Hq2Lm4Xw8Zp") {
		t.Errorf("committed env: %v", env)
	}
	if env := got["secrets.env-not-ignored"]; len(env) != 1 || env[0].URL != ".env" || !strings.Contains(env[0].Evidence, "JWT_SECRET") {
		t.Errorf("not ignored env: %v", env)
	}
	if kf := got["secrets.key-file"]; len(kf) != 1 || kf[0].URL != "certs/signing.p12" {
		t.Errorf("key store: %v", kf)
	}

	hs := got["history.secret"]
	if len(hs) != 1 || hs[0].URL != "old.js" || !strings.Contains(hs[0].Evidence, "GitHub token") || !strings.Contains(hs[0].Evidence, "added in commit") {
		t.Errorf("history secret (the Stripe key is still in the code and must not repeat): %v", hs)
	}
	if he := got["history.env-file"]; len(he) != 1 || he[0].URL != ".env.staging" {
		t.Errorf("history env file: %v", he)
	}
	if sum := got["history.summary"]; len(sum) != 1 || !strings.Contains(sum[0].Evidence, "2 commit(s)") {
		t.Errorf("history summary: %v", sum)
	}
}

func TestGenericSecretFilter(t *testing.T) {
	cases := map[[2]string]bool{
		{"password", "Password"}:                           false,
		{"passwordField", "user_password"}:                 false,
		{"api_key", "process.env.API_KEY"}:                 false,
		{"reset_password_url", "https://x/y"}:              false,
		{"password_hash", "$2b$12$abcdefghijklmnopqrstuv"}: false,
		{"secret", "your-secret-here"}:                     false,
		{"messageKey", "auth.password.reset"}:              false,
		{"DB_PASSWORD", "Xk9#mQ2$vL7pR4"}:                  true,
		{"apiKey", "a8F3kL9mQ2xZ7wP1"}:                     true,
		{"client_secret", "Ab12Cd34Ef56Gh78"}:              true,
	}
	for in, want := range cases {
		if got := genericSecret(in[0], in[1]); got != want {
			t.Errorf("genericSecret(%q, %q) = %v, want %v", in[0], in[1], got, want)
		}
	}
}
