package checks

import (
	"strings"
	"testing"
)

func TestCodeFrameworkConfig(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"package.json": `{"dependencies":{"express":"^4","cors":"^2","jsonwebtoken":"^9","next":"14"}}`,
		"server/app.js": strings.Join([]string{
			"const app = express()",
			"app.use(cors({ origin: true, credentials: true }))",                                   // 2 cors creds
			"app.get('/admin/users', listUsers)",                                                   // 3 unauth admin
			"app.get('/admin/stats', requireAdmin, stats)",                                         // protected
			"app.post('/api/login', login)",                                                        // login, no rate limit
			"const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET)",                      // 6 no expiry
			"const t2 = jwt.sign({ id }, key, { expiresIn: '15m' })",                               // fine
			"jwt.verify(token, key, { algorithms: ['none'] })",                                     // 8 unverified
			"app.use(session({ cookie: { httpOnly: false, maxAge: 365 * 24 * 60 * 60 * 1000 } }))", // 9 cookie flags + long
			"res.status(500).json({ error: err.stack })",                                           // 10 stack
			"const pool = new Pool({ host: 'prod-db.acme.net', ssl: false })",                      // 11 db tls
			"const agent = new https.Agent({ rejectUnauthorized: false })",                         // 12 tls verify
		}, "\n"),
		"app/api/admin/users/route.ts":  "export async function GET() { return Response.json(await db.user.findMany()) }\n",
		"app/api/admin/secure/route.ts": "export async function GET() { const s = await getServerSession(); if (!s) return new Response(null, {status: 401}) }\n",
		"Dockerfile":                    "FROM node:20\nCOPY . .\nCMD [\"npm\", \"start\"]\n",
		// Django
		"requirements.txt":       "Django==4.2\ndjangorestframework==3.14\nflask==3.0\n",
		"mysite/settings.py":     "DEBUG = True\nINSTALLED_APPS = ['rest_framework']\nMIDDLEWARE = ['django.middleware.common.CommonMiddleware']\nCORS_ALLOW_ALL_ORIGINS = True\n",
		"mysite/settings_dev.py": "DEBUG = True\n",
		"shop/views.py":          "from django.views.decorators.csrf import csrf_exempt\n\n@csrf_exempt\ndef pay(request):\n    pass\n\ndef admin_export(request):\n    pass\n\n@login_required\ndef admin_dashboard(request):\n    pass\n",
		"tools/flask_app.py":     "app = Flask(__name__)\napp.run(host='0.0.0.0', debug=True)\nr = requests.get(url, verify=False)\n",
		// Laravel
		"routes/web.php":  "<?php\nRoute::get('/admin/orders', [OrderController::class, 'index']);\nRoute::middleware(['auth', 'can:admin'])->group(function () {\n    Route::get('/admin/users', [UserController::class, 'index']);\n});\nRoute::get('/admin/reports', [R::class, 'x'])->middleware('auth');\n",
		".env.production": "APP_ENV=production\nAPP_DEBUG=true\n",
		// Go
		"go.mod":  "module x\n\nrequire github.com/gofiber/fiber/v2 v2.50.0\n",
		"main.go": "package main\nfunc main() {\n\tapp := fiber.New()\n\tapp.Get(\"/internal/metrics\", metrics)\n\ttok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{\"sub\": id})\n}\n",
	})
	got := byRule(runCode(t, dir, Errors(), Routes(), Sessions(), Config()))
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
	expect("routes.unauthenticated", "server/app.js:3", "app/api/admin/users/route.ts:1", "routes/web.php:2", "shop/views.py:7", "main.go:4")
	expect("routes.drf-allow-any", "mysite/settings.py")
	expect("sessions.no-rate-limit", "server/app.js:5")
	expect("sessions.csrf-disabled", "shop/views.py:3")
	expect("sessions.jwt-no-expiry", "server/app.js:6", "main.go:5")
	expect("sessions.jwt-unverified", "server/app.js:8")
	expect("sessions.long-lifetime", "server/app.js:9")
	expect("sessions.cookie-flags", "server/app.js:9")
	expect("errors.stack-exposed", "server/app.js:10")
	expect("config.db-tls-disabled", "server/app.js:11")
	expect("config.tls-verify-disabled", "server/app.js:12", "tools/flask_app.py:3")
	expect("config.cors-credentials", "server/app.js:2")
	expect("config.debug-enabled", "mysite/settings.py:1", "tools/flask_app.py:2", ".env.production:2")
	expect("config.node-env", "Dockerfile:3")

	handlers := map[string]bool{}
	for _, f := range got["errors.no-handler"] {
		handlers[strings.Fields(f.Evidence)[0]] = true
	}
	for _, fw := range []string{"Express", "Next.js", "Flask", "Django", "Fiber"} {
		if !handlers[fw] {
			t.Errorf("missing error handler finding for %s: %v", fw, got["errors.no-handler"])
		}
	}
	for _, f := range got["errors.no-handler"] {
		if strings.HasPrefix(f.Evidence, "Fiber") && f.Severity.String() != "high" {
			t.Errorf("Fiber without recover crashes the server: %s", f.Severity)
		}
	}
	if h := got["config.no-security-headers"]; len(h) != 1 || !strings.Contains(h[0].Evidence, "Express") {
		t.Errorf("security headers: %v", h)
	}
}

func TestCodeDocker(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"Dockerfile": strings.Join([]string{
			"FROM node:latest AS build", // 1 unpinned
			"WORKDIR /app",
			"COPY . .", // 3 no dockerignore
			"RUN npm ci && npm run build",
			"FROM node:20-alpine",
			"COPY --from=build /app/dist ./dist",
			"COPY .env ./",                          // 7 secret in image
			"ENV STRIPE_SECRET_KEY=Zq9Lm2Xw8Pk4Rt6", // 8 secret in image
			"ENV PORT=3000",
			"CMD [\"node\", \"dist/server.js\"]",
		}, "\n"),
		"worker/Dockerfile": "FROM python:3.12-slim\nRUN useradd app\nUSER app\nCMD [\"python\", \"w.py\"]\n",
		"base/Dockerfile":   "FROM gcr.io/distroless/nodejs20-debian12:nonroot\nCOPY app.js .\n",
		"docker-compose.yml": strings.Join([]string{
			"services:",
			"  db:",
			"    image: postgres:16",
			"    environment:",
			"      POSTGRES_PASSWORD: postgres", // 5 default password
			"    ports:",
			"      - \"5432:5432\"", // 7 exposed
			"  cache:",
			"    image: redis:7",
			"    ports:",
			"      - \"127.0.0.1:6379:6379\"", // fine: localhost
			"  web:",
			"    build: .",
			"    ports:",
			"      - \"80:3000\"", // fine: not a database
			"    volumes:",
			"      - /var/run/docker.sock:/var/run/docker.sock", // 17 privileged
		}, "\n"),
		"docker-compose.dev.yml": "services:\n  mysql:\n    image: mysql:8\n    ports:\n      - 3306:3306\n",
	})
	got := byRule(runCode(t, dir, Docker()))
	expect := func(rule string, want ...string) {
		t.Helper()
		loc := locations(got[rule])
		if loc != strings.Join(want, " ") {
			t.Errorf("%s: got %q, want %q", rule, loc, strings.Join(want, " "))
		}
	}
	expect("docker.unpinned-image", "Dockerfile:1")
	expect("docker.root-user", "Dockerfile:5")
	expect("docker.no-dockerignore", "Dockerfile:3")
	expect("docker.secret-in-image", "Dockerfile:7", "Dockerfile:8")
	expect("docker.db-port-exposed", "docker-compose.dev.yml:5", "docker-compose.yml:7")
	expect("docker.default-password", "docker-compose.yml:5")
	expect("docker.privileged", "docker-compose.yml:17")
	for _, f := range got["docker.db-port-exposed"] {
		if strings.HasPrefix(f.URL, "docker-compose.dev") && f.Severity.String() != "low" {
			t.Errorf("a development compose file is low: %s", f.Severity)
		}
	}
	for _, f := range got["docker.secret-in-image"] {
		if strings.Contains(f.Evidence, "Zq9Lm2Xw8Pk4Rt6") {
			t.Errorf("secret value printed: %s", f.Evidence)
		}
	}
}
