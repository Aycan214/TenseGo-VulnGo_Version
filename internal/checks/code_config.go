package checks

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/Errtu0/vulngo/internal/codebase"
	"github.com/Errtu0/vulngo/internal/scanner"
)

// ---- errors (2.2) ---------------------------------------------------------------

var (
	ruleErrorsNoHandler = scanner.Rule{
		ID: "errors.no-handler", Title: "No global error handler", Severity: scanner.SeverityMedium, CWE: "CWE-755", OWASP: "A05:2021",
		Description: "The framework's catch-all error handling is missing or replaced with nothing: an unexpected error can show a stack trace, a blank page or crash the process instead of a clean error page that is logged.",
		Remediation: "Add the framework's global error handler: an Express error middleware (err, req, res, next) registered last, app/error.tsx and global-error.tsx in Next.js, @app.errorhandler(Exception) in Flask, the recover middleware in Fiber/Echo/Gin, a 500 template in Django. Log the error and return a generic message.",
	}
	ruleErrorsStack = scanner.Rule{
		ID: "errors.stack-exposed", Title: "Stack traces sent to the client", Severity: scanner.SeverityMedium, CWE: "CWE-209", OWASP: "A05:2021",
		Description: "Error responses include the stack trace, which reveals file paths, library versions and code structure to attackers.",
		Remediation: "Log the stack trace on the server and return a generic error message with a request ID.",
	}
	ruleErrorsMessage = scanner.Rule{
		ID: "errors.message-exposed", Title: "Internal error messages sent to the client", Severity: scanner.SeverityLow, CWE: "CWE-209", OWASP: "A05:2021",
		Description: "Internal error messages (database errors, file paths) are returned in HTTP responses. They help attackers probe SQL injection and learn the system.",
		Remediation: "Return a generic message to the client and log the details.",
	}
)

var (
	expressErrorMW = regexp.MustCompile(`\(\s*(?:err|error|e)\s*(?::\s*\w+)?\s*,\s*req\w*\s*(?::\s*\w+)?\s*,\s*res\w*\s*(?::\s*\w+)?\s*,\s*next\b|function\s*\w*\s*\(\s*(?:err|error)\s*,\s*req\s*,\s*res\s*,\s*next\s*\)`)
	flaskHandler   = regexp.MustCompile(`errorhandler\(\s*(?:500|Exception|HTTPException|InternalServerError)`)
	stackPatterns  = []langPattern{
		{jsLangs, regexp.MustCompile(`res\w*\.(?:send|json|status\(\s*\d+\s*\)\.(?:send|json))\([^;\n]*\b(?:err|error|e|ex)\.stack\b`), nil},
		{jsLangs, regexp.MustCompile(`\bstack\s*:\s*(?:err|error|e|ex)\.stack\b`), nil},
		{[]string{"py"}, regexp.MustCompile(`(?:return|jsonify\(|JsonResponse\(|HttpResponse\(|Response\()[^\n]*traceback\.format_exc\(\)`), nil},
		{[]string{"php"}, regexp.MustCompile(`(?:echo|print|response\(\)->json\(|json_encode\()[^;\n]*->getTraceAsString\(\)`), nil},
		{[]string{"java", "kotlin"}, regexp.MustCompile(`\.printStackTrace\(\s*(?:response\.getWriter\(\)|out)\s*\)`), nil},
		{[]string{"cs"}, regexp.MustCompile(`(?:Content|Ok|BadRequest|StatusCode)\([^;\n]*\.StackTrace\b`), nil},
	}
	messagePatterns = []langPattern{
		{[]string{"go"}, regexp.MustCompile(`http\.Error\(\s*\w+\s*,\s*err\.Error\(\)\s*,\s*http\.StatusInternalServerError`), nil},
		{[]string{"go"}, regexp.MustCompile(`\.JSON\(\s*(?:http\.StatusInternalServerError|500)\s*,[^\n]*err\.Error\(\)`), nil},
		{jsLangs, regexp.MustCompile(`res\w*\.status\(\s*500\s*\)\.(?:send|json)\(\s*(?:\{[^}\n]*:\s*)?(?:err|error|e)(?:\.message)?\s*\}?\s*\)`), nil},
		{[]string{"py"}, regexp.MustCompile(`(?:return|JsonResponse\(|jsonify\()[^\n]*\bstr\(\s*(?:e|err|exc|ex|error)\s*\)[^\n]*500`), nil},
		{[]string{"php"}, regexp.MustCompile(`(?:echo|die\(|exit\()\s*[^;\n]*->getMessage\(\)`), nil},
	}
)

type errorsCheck struct{ codeMarker }

// Errors checks the framework's global error handling.
func Errors() scanner.Check { return errorsCheck{} }

func (errorsCheck) ID() string   { return "errors" }
func (errorsCheck) Name() string { return "Error handling" }
func (errorsCheck) Description() string {
	return "Missing global error handlers (Express, Next.js, Flask, Django 500 page, Gin/Echo/Fiber recover), stack traces and internal error messages returned to clients"
}
func (errorsCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleErrorsNoHandler, ruleErrorsStack, ruleErrorsMessage}
}

func (errorsCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	var findings []scanner.Finding
	missing := func(where, evidence string) {
		findings = append(findings, scanner.NewCodeFinding(ruleErrorsNoHandler, where, 0, evidence, evidence))
	}
	fw := strings.Join(r.Frameworks(), ",")
	if strings.Contains(fw, "express") && !repoContains(r, jsLangs, expressErrorMW) {
		missing(firstWith(r, jsLangs, regexp.MustCompile(`\bexpress\(\)`), "package.json"), "Express app without an error-handling middleware (err, req, res, next); with NODE_ENV unset, Express prints stack traces")
	}
	if strings.Contains(fw, "next") && !hasAnyFile(r, `(?:^|/)app/(?:global-)?error\.(?:tsx|jsx|js|ts)$|(?:^|/)pages/(?:_error|500)\.(?:tsx|jsx|js|ts)$`) {
		missing("package.json", "Next.js app without app/error.tsx, app/global-error.tsx or pages/_error / 500 page")
	}
	if strings.Contains(fw, "flask") && !repoContains(r, []string{"py"}, flaskHandler) {
		missing(firstWith(r, []string{"py"}, regexp.MustCompile(`Flask\(`), "."), "Flask app without @app.errorhandler(500) or errorhandler(Exception)")
	}
	if strings.Contains(fw, "django") && !hasAnyFile(r, `(?:^|/)templates/500\.html$`) && !repoContains(r, []string{"py"}, regexp.MustCompile(`handler500\s*=`)) {
		missing(firstWith(r, []string{"py"}, regexp.MustCompile(`INSTALLED_APPS`), "."), "Django project without a templates/500.html page or handler500")
	}
	if strings.Contains(fw, "fiber") && !repoContains(r, []string{"go"}, regexp.MustCompile(`recover\.New\(`)) {
		f := scanner.NewCodeFinding(ruleErrorsNoHandler, firstWith(r, []string{"go"}, regexp.MustCompile(`fiber\.New\(`), "go.mod"), 0, "Fiber app without the recover middleware: a panic in one handler stops the whole server", "fiber")
		f.Severity = scanner.SeverityHigh
		findings = append(findings, f)
	}
	if strings.Contains(fw, "echo") && !repoContains(r, []string{"go"}, regexp.MustCompile(`middleware\.Recover\(`)) {
		missing(firstWith(r, []string{"go"}, regexp.MustCompile(`echo\.New\(`), "go.mod"), "Echo app without middleware.Recover()")
	}
	if strings.Contains(fw, "gin") && repoContains(r, []string{"go"}, regexp.MustCompile(`gin\.New\(\)`)) && !repoContains(r, []string{"go"}, regexp.MustCompile(`gin\.Recovery\(|gin\.CustomRecovery`)) {
		missing(firstWith(r, []string{"go"}, regexp.MustCompile(`gin\.New\(\)`), "go.mod"), "gin.New() without gin.Recovery()")
	}
	findings = append(findings, hitFindings(ruleErrorsStack, findPatterns(r, stackPatterns), lineEvidence)...)
	findings = append(findings, hitFindings(ruleErrorsMessage, findPatterns(r, messagePatterns), lineEvidence)...)
	return findings, ctx.Err()
}

// firstWith returns the path of the first source file matching re, or def.
func firstWith(r *codebase.Repo, langs []string, re *regexp.Regexp, def string) string {
	for _, f := range r.Source(langs...) {
		if re.MatchString(f.Code()) {
			return f.Path
		}
	}
	return def
}

func hasAnyFile(r *codebase.Repo, pattern string) bool {
	re := regexp.MustCompile(pattern)
	for _, f := range r.Files {
		if re.MatchString(f.Path) {
			return true
		}
	}
	return false
}

// ---- routes (2.3) -----------------------------------------------------------------

var (
	ruleRoutesUnauth = scanner.Rule{
		ID: "routes.unauthenticated", Title: "Admin route without visible authentication", Severity: scanner.SeverityHigh, CWE: "CWE-306", OWASP: "A01:2021",
		Description: "A route for administration or internal data (admin, dashboard, internal, export, backup, ...) is defined without any authentication or authorization middleware, decorator or session check that vulngo could see. If nothing upstream protects it, anyone who guesses the URL can use it.",
		Remediation: "Protect the route (or its router group) with the framework's authentication and an admin role check: an auth middleware in Express/Go, middleware.ts or a session check in Next.js route handlers, Route::middleware(['auth', 'can:admin']) in Laravel, @login_required / permission_classes in Django, Depends(current_admin) in FastAPI, before_action in Rails, @PreAuthorize in Spring.",
	}
	ruleRoutesDRF = scanner.Rule{
		ID: "routes.drf-allow-any", Title: "Django REST Framework allows anyone by default", Severity: scanner.SeverityMedium, CWE: "CWE-306", OWASP: "A01:2021",
		Description: "Django REST Framework is installed, but DEFAULT_PERMISSION_CLASSES is not set, so every API view without its own permission_classes uses AllowAny.",
		Remediation: "Set REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']} and open public views explicitly with AllowAny.",
	}
)

var (
	adminPath = `(?i:/(?:api/)?(?:v\d+/)?(?:admin|dashboard|internal|manage(?:ment)?|panel|yonetim|backoffice|back-office|staff|superuser|moderation|export|backup|impersonate|debug)\b)`
	authWord  = regexp.MustCompile(`(?i)auth|protect|guard|verify|jwt|passport|session|isadmin|requireadmin|adminonly|checkrole|role|permission|can\(|policy|login|signedin|loggedin|clerk|currentuser|getuser|requireuser|token|acl|ensure|restrict|secure|basicauth`)
	// route definitions: framework, regexp with the path in group 1 and the
	// rest of the line in group 2.
	routeDefs = []struct {
		langs []string
		re    *regexp.Regexp
	}{
		{jsLangs, regexp.MustCompile(`\b(?:app|router|server|api|admin|r|route|fastify|hono)\.(?:get|post|put|patch|delete|all|use|route)\(\s*['"` + "`" + `](` + adminPath + `[^'"` + "`" + `]*)['"` + "`" + `]([^\n]*)`)},
		{[]string{"go"}, regexp.MustCompile(`\.(?:GET|POST|PUT|PATCH|DELETE|Any|Handle|HandleFunc|Get|Post|Put|Delete|Patch|Group|Route|Mount)\(\s*"(` + adminPath + `[^"]*)"([^\n]*)`)},
		{[]string{"py"}, regexp.MustCompile(`@\w+\.(?:get|post|put|patch|delete|route|api_route)\(\s*['"](` + adminPath + `[^'"]*)['"]([^\n]*)`)},
		{[]string{"java", "kotlin"}, regexp.MustCompile(`@(?:Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?"(` + adminPath + `[^"]*)"([^\n]*)`)},
	}
	laravelRoute  = regexp.MustCompile(`Route::(?:get|post|put|patch|delete|any|match|resource|apiResource|prefix)\(\s*['"]/?((?i:api/)?(?i:admin|dashboard|internal|manage|panel|yonetim|backoffice|export|backup)\b[^'"]*)['"]([^\n]*)`)
	laravelAuthMW = regexp.MustCompile(`middleware\(\s*\[?[^)]*['"](?:auth|auth:\w+|admin|can:[^'"]*|role:[^'"]*|permission:[^'"]*|verified|password\.confirm)['"]`)
	djangoGuard   = regexp.MustCompile(`login_required|staff_member_required|permission_required|user_passes_test|superuser_required|LoginRequiredMixin|PermissionRequiredMixin|UserPassesTestMixin|permission_classes|IsAdminUser|IsAuthenticated|admin\.site`)
	nextAuthCall  = regexp.MustCompile(`getServerSession|\bauth\(\)|currentUser\(|getAuth\(|clerk|requireAuth|getToken\(|withAuth|verify\w*\(|supabase\.auth\.getUser|getSession\(|cookies\(\)\.get|headers\(\)\.get\(\s*['"]authorization|iron-session|getIronSession|lucia|validateRequest`)
	nextAdminFile = regexp.MustCompile(`(?i)(?:^|/)(?:src/)?(?:app|pages)/(?:\(\w+\)/)*(?:api/)?(?:admin|dashboard|internal|yonetim|panel|backoffice)(?:/[^/]+)*/(?:route|page)\.(?:ts|tsx|js|jsx)$|(?:^|/)(?:src/)?pages/api/(?:admin|internal|yonetim)/[^/]+\.(?:ts|js)$`)
)

type routesCheck struct{ codeMarker }

// Routes looks for admin and internal routes without authentication.
func Routes() scanner.Check { return routesCheck{} }

func (routesCheck) ID() string   { return "routes" }
func (routesCheck) Name() string { return "Route protection" }
func (routesCheck) Description() string {
	return "Admin, dashboard, internal and export routes without authentication middleware (Express/Koa/Fastify/Hono, Next.js route handlers and pages, Laravel, Django views, FastAPI, Flask, Gin/Echo/Chi, Spring, Rails), Django REST Framework without a default permission"
}
func (routesCheck) Rules() []scanner.Rule { return []scanner.Rule{ruleRoutesUnauth, ruleRoutesDRF} }

func (routesCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	var hits []codeHit
	reasons := map[string]string{}
	add := func(f *codebase.File, line int, why string) {
		hits = append(hits, codeHit{file: f, line: line})
		reasons[fmt.Sprintf("%s:%d", f.Path, line)] = why
	}

	// A global auth middleware (app.use(auth) without a path, r.Use(Auth...))
	// protects everything registered after it; vulngo can't order them, so
	// it trusts it.
	// Session and passport.initialize() middleware is not authentication.
	globalAuth := regexp.MustCompile(`\b(?:app|router|r|e|server|api)\.(?:use|Use)\(\s*(?:\w+\.)?\w*(?i:auth|jwt|protect|guard|requirelogin|ensureloggedin|verifytoken|requireuser)\w*`)
	for _, def := range routeDefs {
		for _, f := range r.Source(def.langs...) {
			code := f.Code()
			fileAuth := globalAuth.MatchString(code)
			for _, m := range def.re.FindAllStringSubmatchIndex(code, 50) {
				line := f.Line(m[0])
				rest := code[m[4]:m[5]]
				ctxLines := window(f, line, 0)
				if f.Lang == "py" || f.Lang == "java" || f.Lang == "kotlin" {
					ctxLines = decoratedSignature(f, line)
				}
				if fileAuth || authWord.MatchString(rest) || authWord.MatchString(ctxLines) {
					continue
				}
				add(f, line, code[m[2]:m[3]])
			}
		}
	}
	// Laravel: routes outside an auth middleware group.
	for _, f := range r.Source("php") {
		if !strings.Contains(f.Path, "routes/") {
			continue
		}
		code := f.Code()
		for _, m := range laravelRoute.FindAllStringSubmatchIndex(code, 50) {
			if laravelAuthMW.MatchString(code[m[4]:m[5]]) || insideAuthGroup(code, m[0]) {
				continue
			}
			add(f, f.Line(m[0]), "/"+code[m[2]:m[3]])
		}
	}
	// Next.js: admin route handlers and pages without a session check,
	// unless middleware.ts guards them.
	if !nextMiddlewareGuards(r) {
		for _, f := range r.Source(jsLangs...) {
			if !nextAdminFile.MatchString(f.Path) || nextAuthCall.MatchString(f.Code()) || layoutGuards(r, f.Path) {
				continue
			}
			add(f, 1, "/"+f.Path)
		}
	}
	// Django: admin-like views without a guard.
	djangoView := regexp.MustCompile(`(?m)^(?:def|class)\s+(\w*(?i:admin|dashboard|staff|manage|export|backup|internal)\w*)\s*\(`)
	for _, f := range r.Source("py") {
		if !strings.HasSuffix(f.Path, "views.py") && !strings.Contains(f.Path, "/views/") {
			continue
		}
		code := f.Code()
		for _, m := range djangoView.FindAllStringSubmatchIndex(code, 20) {
			line := f.Line(m[0])
			if djangoGuard.MatchString(above(f, line, 3)) {
				continue
			}
			add(f, line, code[m[2]:m[3]])
		}
	}
	// Spring without spring-security: nothing protects any mapping.
	findings := hitFindings(ruleRoutesUnauth, hits, func(h codeHit) string {
		return "route " + reasons[fmt.Sprintf("%s:%d", h.file.Path, h.line)] + ": " + h.file.LineText(h.line)
	})
	if r.HasDep("pypi", "djangorestframework") && !repoContains(r, []string{"py"}, regexp.MustCompile(`DEFAULT_PERMISSION_CLASSES`)) {
		findings = append(findings, scanner.NewCodeFinding(ruleRoutesDRF, firstWith(r, []string{"py"}, regexp.MustCompile(`REST_FRAMEWORK|INSTALLED_APPS`), "."), 0,
			"djangorestframework is installed and REST_FRAMEWORK sets no DEFAULT_PERMISSION_CLASSES (default: AllowAny)", ""))
	}
	return findings, ctx.Err()
}

// insideAuthGroup reports whether offset lies inside a Route::middleware
// (['auth', ...])->group(function () { ... }) block.
func insideAuthGroup(code string, offset int) bool {
	type frame struct{ auth bool }
	var stack []frame
	pendingAuth := false
	lineStart := 0
	for i := 0; i < offset && i < len(code); i++ {
		switch code[i] {
		case '\n':
			lineStart = i + 1
		case '{':
			line := code[lineStart:i]
			auth := pendingAuth || (strings.Contains(line, "group") && laravelAuthMW.MatchString(line))
			stack = append(stack, frame{auth})
			pendingAuth = false
		case '}':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case ';':
			pendingAuth = false
		}
		if code[i] == '(' && strings.HasSuffix(code[max(0, i-5):i+1], "group(") && laravelAuthMW.MatchString(code[lineStart:i]) {
			pendingAuth = true
		}
	}
	for _, f := range stack {
		if f.auth {
			return true
		}
	}
	return false
}

// nextMiddlewareGuards reports whether a Next.js middleware file covers admin
// paths (or everything) with an auth check.
func nextMiddlewareGuards(r *codebase.Repo) bool {
	for _, p := range []string{"middleware.ts", "middleware.js", "src/middleware.ts", "src/middleware.js"} {
		f := r.File(p)
		if f == nil {
			continue
		}
		code := f.Code()
		if (strings.Contains(strings.ToLower(code), "admin") || strings.Contains(code, "matcher")) && (nextAuthCall.MatchString(code) || authWord.MatchString(code)) {
			return true
		}
	}
	return false
}

// layoutGuards reports whether a layout above a Next.js page checks the
// session (an app router layout runs before its pages).
func layoutGuards(r *codebase.Repo, p string) bool {
	for dir := path.Dir(p); dir != "." && dir != "/"; dir = path.Dir(dir) {
		for _, ext := range []string{"tsx", "jsx", "ts", "js"} {
			if f := r.File(dir + "/layout." + ext); f != nil && nextAuthCall.MatchString(f.Code()) {
				return true
			}
		}
	}
	return false
}

// ---- sessions (2.9) -------------------------------------------------------------

var (
	ruleSessionsRateLimit = scanner.Rule{
		ID: "sessions.no-rate-limit", Title: "Login without rate limiting", Severity: scanner.SeverityMedium, CWE: "CWE-307", OWASP: "A07:2021",
		Description: "The project has login, registration or password reset endpoints but no rate limiting library or middleware. Attackers can try thousands of passwords per minute (credential stuffing) or flood sign-ups and reset e-mails.",
		Remediation: "Limit attempts per IP and per account on login, sign-up, password reset and OTP endpoints: express-rate-limit or rate-limiter-flexible, Laravel's throttle middleware, django-axes or django-ratelimit, slowapi / flask-limiter, rack-attack, golang.org/x/time/rate. A WAF or CDN rule also works.",
	}
	ruleSessionsCSRF = scanner.Rule{
		ID: "sessions.csrf-disabled", Title: "CSRF protection turned off", Severity: scanner.SeverityMedium, CWE: "CWE-352", OWASP: "A01:2021",
		Description: "Cross-site request forgery protection is disabled for some views or the whole app. If the app uses cookie sessions, another site can make a logged-in user's browser submit forms (change e-mail, transfer money) without their knowledge.",
		Remediation: "Keep CSRF protection on for everything that uses cookie sessions; exempt only webhook endpoints that verify a signature.",
	}
	ruleSessionsJWTExpiry = scanner.Rule{
		ID: "sessions.jwt-no-expiry", Title: "JWT issued without an expiry", Severity: scanner.SeverityMedium, CWE: "CWE-613", OWASP: "A07:2021",
		Description: "JSON Web Tokens are signed without an expiry (exp / expiresIn), so a stolen token works forever and logging out can't end it.",
		Remediation: "Give access tokens a short expiry (15 minutes to a few hours) and use refresh tokens that can be revoked.",
	}
	ruleSessionsJWTVerify = scanner.Rule{
		ID: "sessions.jwt-unverified", Title: "JWT signature not verified", Severity: scanner.SeverityHigh, CWE: "CWE-347", OWASP: "A02:2021",
		Description: "Tokens are accepted without checking their signature (algorithm none, verify_signature disabled), so anyone can forge a token for any user, including admins.",
		Remediation: "Always verify tokens with the expected algorithm and key (jwt.verify with algorithms: ['HS256'] or ['RS256']).",
	}
	ruleSessionsLong = scanner.Rule{
		ID: "sessions.long-lifetime", Title: "Very long session or token lifetime", Severity: scanner.SeverityLow, CWE: "CWE-613", OWASP: "A07:2021",
		Description: "Sessions or tokens stay valid for more than 30 days, which widens the window for a stolen cookie or token.",
		Remediation: "Use a few hours to a few days for sessions, with an explicit \"remember me\" option if needed.",
	}
	ruleSessionsCookie = scanner.Rule{
		ID: "sessions.cookie-flags", Title: "Session cookie flags turned off in code", Severity: scanner.SeverityMedium, CWE: "CWE-1004", OWASP: "A05:2021",
		Description: "The session cookie is configured with httpOnly false, secure false or SameSite None, so scripts can read it or it is sent over plain HTTP and to other sites.",
		Remediation: "Set httpOnly: true, secure: true (in production) and sameSite: 'lax' on session cookies.",
	}
)

var (
	loginRoute = regexp.MustCompile(`(?i)['"` + "`" + `/](?:api/)?(?:v\d+/)?(?:auth/)?(?:login|signin|sign-in|log-in|register|signup|sign-up|forgot-password|reset-password|password/reset|password/email|otp|verify-otp|token)\b`)
	nextLogin  = regexp.MustCompile(`(?i)(?:^|/)(?:src/)?(?:app|pages)/(?:api/)?(?:auth/)?(?:login|signin|register|signup|forgot-password|reset-password)(?:/route)?\.(?:ts|js)$`)
	rateUse    = regexp.MustCompile(`(?i)rateLimit|RateLimiter|throttle|limiter|slowDown|ratelimit|Throttler|ensureIsNotRateLimited|rack-attack|Rack::Attack|bucket4j|tollbooth|:lockable`)
	rateDeps   = map[string][]string{
		"npm":      {"express-rate-limit", "rate-limiter-flexible", "@upstash/ratelimit", "express-slow-down", "@nestjs/throttler", "@fastify/rate-limit", "hono-rate-limiter", "koa-ratelimit", "express-brute", "limiter"},
		"pypi":     {"django-ratelimit", "django-axes", "slowapi", "flask-limiter", "fastapi-limiter", "limits"},
		"go":       {"golang.org/x/time", "github.com/ulule/limiter/v3", "github.com/didip/tollbooth/v7", "github.com/didip/tollbooth"},
		"gem":      {"rack-attack"},
		"maven":    {"bucket4j-core", "resilience4j-ratelimiter"},
		"composer": {"laravel/fortify"},
	}
	providerAuth = map[string][]string{
		"npm":  {"@clerk/nextjs", "@clerk/clerk-sdk-node", "@auth0/nextjs-auth0", "@supabase/supabase-js", "firebase", "@kinde-oss/kinde-auth-nextjs", "@workos-inc/authkit-nextjs", "@stackframe/stack"},
		"pypi": {"firebase-admin", "supabase"},
	}
	csrfOff = []langPattern{
		{[]string{"py"}, regexp.MustCompile(`@csrf_exempt\b`), nil},
		{[]string{"php"}, regexp.MustCompile(`protected\s+\$except\s*=\s*\[\s*['"]\*['"]`), nil},
		{[]string{"php"}, regexp.MustCompile(`validateCsrfTokens\(\s*except\s*:\s*\[\s*['"]\*['"]`), nil},
		{[]string{"java", "kotlin"}, regexp.MustCompile(`csrf\(\)\s*\.disable\(\)|csrf\(\s*(?:\w+\s*->\s*\w+\.disable\(\)|AbstractHttpConfigurer::disable)\s*\)`), regexp.MustCompile(`formLogin|sessionManagement|JSESSIONID|session`)},
		{[]string{"rb"}, regexp.MustCompile(`skip_before_action\s+:verify_authenticity_token|protect_from_forgery\s+with:\s*:null_session`), nil},
	}
	jwtSign     = regexp.MustCompile(`\bjwt\.sign\(`)
	pyJWTEncode = regexp.MustCompile(`\bjwt\.encode\(\s*(\{[^}]*\}|\w+)`)
	goJWTClaims = regexp.MustCompile(`jwt\.NewWithClaims\(`)
	jwtUnverify = []langPattern{
		{jsLangs, regexp.MustCompile(`algorithms\s*:\s*\[\s*['"]none['"]`), nil},
		{[]string{"py"}, regexp.MustCompile(`["']verify_signature["']\s*:\s*False|verify\s*=\s*False\s*[,)][^\n]*jwt|jwt\.decode\([^)]*algorithms\s*=\s*\[\s*["']none`), nil},
		{[]string{"go"}, regexp.MustCompile(`jwt\.UnsafeAllowNoneSignatureType|ParseUnverified\(`), nil},
		{[]string{"java", "kotlin"}, regexp.MustCompile(`\.parseUnsecuredClaims\(|Jwts\.parser\(\)\.unsecured\(\)`), nil},
	}
	longLifetime = []langPattern{
		{jsLangs, regexp.MustCompile(`expiresIn\s*:\s*['"](?:[3-9]\d|\d{3,})\s*d(?:ays?)?['"]|expiresIn\s*:\s*['"]\d+\s*(?:y|years?)['"]`), nil},
		{jsLangs, regexp.MustCompile(`maxAge\s*:\s*(?:\d{11,}|(?:[3-9]\d|\d{3,})\s*\*\s*24\s*\*\s*60\s*\*\s*60\s*\*\s*1000)`), nil},
		{[]string{"py"}, regexp.MustCompile(`SESSION_COOKIE_AGE\s*=\s*(?:[3-9]\d{6,}|\d{8,})|timedelta\(\s*days\s*=\s*(?:[3-9]\d|\d{3,})\s*\)`), regexp.MustCompile(`(?i)session|token|jwt|expir`)},
		{[]string{"php"}, regexp.MustCompile(`['"]lifetime['"]\s*=>\s*(?:env\(\s*['"]SESSION_LIFETIME['"]\s*,\s*)?(?:4[3-9]\d{3}|[5-9]\d{4}|\d{6,})`), nil},
	}
	cookieOff = []langPattern{
		{jsLangs, regexp.MustCompile(`httpOnly\s*:\s*false|sameSite\s*:\s*['"]none['"]`), regexp.MustCompile(`(?i)session|cookie`)},
		{[]string{"py"}, regexp.MustCompile(`SESSION_COOKIE_HTTPONLY\s*=\s*False|SESSION_COOKIE_SECURE\s*=\s*False|SESSION_COOKIE_SAMESITE\s*=\s*['"]?None`), nil},
		{[]string{"php"}, regexp.MustCompile(`['"]http_only['"]\s*=>\s*false|['"]same_site['"]\s*=>\s*['"]none['"]`), nil},
	}
)

type sessionsCheck struct{ codeMarker }

// Sessions checks login protection and session/token handling.
func Sessions() scanner.Check { return sessionsCheck{} }

func (sessionsCheck) ID() string   { return "sessions" }
func (sessionsCheck) Name() string { return "Login & sessions" }
func (sessionsCheck) Description() string {
	return "Login, sign-up and password reset without rate limiting, CSRF protection turned off, JWTs without expiry or signature verification, very long session lifetimes, session cookie flags turned off"
}
func (sessionsCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleSessionsRateLimit, ruleSessionsCSRF, ruleSessionsJWTExpiry, ruleSessionsJWTVerify, ruleSessionsLong, ruleSessionsCookie, ruleWeakRandom}
}

func (sessionsCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	var findings []scanner.Finding

	// Rate limiting.
	var login *codeHit
	for _, f := range r.Source(codeLangs...) {
		if nextLogin.MatchString(f.Path) {
			login = &codeHit{file: f, line: 1}
			break
		}
		code := f.Code()
		if !strings.Contains(f.Path, "route") && !strings.Contains(f.Path, "url") && !strings.Contains(f.Path, "controller") &&
			!strings.Contains(f.Path, "auth") && !strings.Contains(f.Path, "api") && !strings.Contains(f.Path, "server") && !strings.Contains(f.Path, "app") && !strings.Contains(f.Path, "main") {
			continue
		}
		if loc := loginRoute.FindStringIndex(code); loc != nil && routeContext(code, loc[0]) {
			login = &codeHit{file: f, line: f.Line(loc[0])}
			break
		}
	}
	limited := repoContains(r, codeLangs, rateUse)
	for eco, names := range rateDeps {
		limited = limited || r.HasAnyDep(eco, names...)
	}
	provider := false
	for eco, names := range providerAuth {
		provider = provider || r.HasAnyDep(eco, names...)
	}
	if login != nil && !limited && !provider {
		findings = append(findings, scanner.NewCodeFinding(ruleSessionsRateLimit, login.file.Path, login.line,
			"login/registration endpoint: "+login.file.LineText(login.line)+"; no rate limiting library or middleware found", ""))
	}

	findings = append(findings, hitFindings(ruleSessionsCSRF, findPatterns(r, csrfOff), lineEvidence)...)

	// JWT expiry.
	var noExp []codeHit
	for _, f := range r.Source(jsLangs...) {
		code := f.Code()
		for _, loc := range jwtSign.FindAllStringIndex(code, 20) {
			if !jwtSignHasExpiry(f, code, loc) {
				noExp = append(noExp, codeHit{file: f, line: f.Line(loc[0])})
			}
		}
	}
	for _, f := range r.Source("py") {
		code := f.Code()
		for _, m := range pyJWTEncode.FindAllStringSubmatchIndex(code, 20) {
			line := f.Line(m[0])
			if !pyExpClaim.MatchString(window(f, line, 8)) {
				noExp = append(noExp, codeHit{file: f, line: line})
			}
		}
	}
	for _, f := range r.Source("go") {
		code := f.Code()
		for _, loc := range goJWTClaims.FindAllStringIndex(code, 20) {
			line := f.Line(loc[0])
			if !goExpClaim.MatchString(window(f, line, 10)) {
				noExp = append(noExp, codeHit{file: f, line: line})
			}
		}
	}
	findings = append(findings, hitFindings(ruleSessionsJWTExpiry, noExp, lineEvidence)...)
	findings = append(findings, hitFindings(ruleSessionsJWTVerify, findPatterns(r, jwtUnverify), lineEvidence)...)
	findings = append(findings, hitFindings(ruleSessionsLong, findPatterns(r, longLifetime), lineEvidence)...)
	findings = append(findings, hitFindings(ruleSessionsCookie, findPatterns(r, cookieOff), lineEvidence)...)
	findings = append(findings, hitFindings(ruleWeakRandom, weakRandomHits(r), lineEvidence)...)
	return findings, ctx.Err()
}

// above returns the comment-free code of lines line-n .. line (decorators
// sit above what they decorate).
func above(f *codebase.File, line, n int) string {
	lines := strings.Split(f.Code(), "\n")
	from, to := max(line-1-n, 0), min(line, len(lines))
	if from >= to {
		return ""
	}
	return strings.Join(lines[from:to], "\n")
}

// decoratedSignature returns the decorators above a route line and the lines
// below it up to the function signature (FastAPI's Depends(...) sits in the
// parameters, Spring's @PreAuthorize above or below the mapping).
func decoratedSignature(f *codebase.File, line int) string {
	lines := strings.Split(f.Code(), "\n")
	text := above(f, line, 3)
	for i := line; i < len(lines) && i < line+6; i++ {
		text += "\n" + lines[i]
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "def ") || strings.HasPrefix(trimmed, "async def ") || strings.Contains(trimmed, ") {") || strings.HasSuffix(trimmed, "{") {
			break
		}
	}
	return text
}

// jwtSignHasExpiry reports whether a jwt.sign(payload, key, options) call
// sets an expiry: expiresIn in the options or exp in the payload, inline or
// in a variable defined shortly above.
func jwtSignHasExpiry(f *codebase.File, code string, loc []int) bool {
	args := callArgs(code, loc[1]-1)
	if strings.Contains(args, "expiresIn") || jsExpClaim.MatchString(args) {
		return true
	}
	before := above(f, f.Line(loc[0]), 8)
	for _, part := range splitArgs(args) {
		part = strings.TrimSpace(part)
		if identifier.MatchString(part) && regexp.MustCompile(`\b`+regexp.QuoteMeta(part)+`\s*=\s*\{[^;]*(?:expiresIn|\bexp\s*:)`).MatchString(before) {
			return true
		}
	}
	return false
}

var identifier = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)

// splitArgs splits call arguments at top-level commas.
func splitArgs(args string) []string {
	var parts []string
	depth, start := 0, 0
	for i, c := range args {
		switch c {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, args[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, args[start:])
}

// routeContext reports whether a login path at offset is part of a route
// definition rather than a link or a redirect.
func routeContext(code string, offset int) bool {
	start := strings.LastIndexByte(code[:offset], '\n') + 1
	line := code[start:min(len(code), offset+120)]
	return routeCall.MatchString(line)
}

// ---- config: debug, database TLS, CORS, headers (2.8, 2.14, 2.16) ----------------

var (
	ruleConfigDebug = scanner.Rule{
		ID: "config.debug-enabled", Title: "Debug mode enabled in production configuration", Severity: scanner.SeverityHigh, CWE: "CWE-489", OWASP: "A05:2021",
		Description: "Debug mode is switched on in configuration that ships: Django DEBUG = True, Laravel APP_DEBUG=true, Flask debug=True (the Werkzeug debugger runs any code an attacker sends), Rails consider_all_requests_local, ASP.NET's developer exception page. Errors then show source code, settings and secrets.",
		Remediation: "Read the debug flag from an environment variable that is false in production (DEBUG = os.environ.get('DEBUG') == '1', APP_DEBUG=false, never app.run(debug=True) outside development).",
	}
	ruleConfigNodeEnv = scanner.Rule{
		ID: "config.node-env", Title: "Node app not run in production mode", Severity: scanner.SeverityLow, CWE: "CWE-489", OWASP: "A05:2021",
		Description: "The container or start script runs the app without NODE_ENV=production, or runs a development server (next dev, nodemon, vite, ts-node-dev). Express then prints stack traces, frameworks skip optimisations, and dev servers are slow and expose debugging endpoints.",
		Remediation: "Set ENV NODE_ENV=production in the Dockerfile (or the host) and start the production build (next start, node dist/server.js).",
	}
	ruleConfigDBTLS = scanner.Rule{
		ID: "config.db-tls-disabled", Title: "Database connection without TLS", Severity: scanner.SeverityMedium, CWE: "CWE-319", OWASP: "A02:2021",
		Description: "A connection to a remote database disables encryption (sslmode=disable, ssl: false, useSSL=false, tls=false). Passwords and every query travel in plain text across the network.",
		Remediation: "Require TLS for remote databases (sslmode=require or verify-full, ssl: true) — managed databases support it out of the box.",
	}
	ruleConfigTLSVerify = scanner.Rule{
		ID: "config.tls-verify-disabled", Title: "TLS certificate verification turned off", Severity: scanner.SeverityMedium, CWE: "CWE-295", OWASP: "A02:2021",
		Description: "The code turns off certificate verification (rejectUnauthorized: false, NODE_TLS_REJECT_UNAUTHORIZED=0, verify=False, InsecureSkipVerify: true). Anyone on the network path can impersonate the database, payment provider or API and read or change the traffic.",
		Remediation: "Remove the override; if a private CA is used, add its certificate to the trust store (ca option, REQUESTS_CA_BUNDLE, RootCAs).",
	}
	ruleConfigCORSCreds = scanner.Rule{
		ID: "config.cors-credentials", Title: "CORS allows any origin with credentials", Severity: scanner.SeverityHigh, CWE: "CWE-942", OWASP: "A05:2021",
		Description: "The CORS configuration accepts every origin (or reflects the request's Origin) and allows credentials. Any website can then read logged-in users' data from your API with their cookies.",
		Remediation: "List the exact origins allowed to call the API with credentials; never combine * or origin: true with credentials.",
	}
	ruleConfigCORSAny = scanner.Rule{
		ID: "config.cors-any-origin", Title: "CORS allows any origin", Severity: scanner.SeverityInfo,
		Description: "The API allows requests from any origin without credentials. That is fine for a public API, but not for endpoints that rely on network position or return private data with other authentication.",
		Remediation: "Confirm the API is meant to be public; otherwise list the allowed origins.",
	}
	ruleConfigHeaders = scanner.Rule{
		ID: "config.no-security-headers", Title: "No security headers configured in code", Severity: scanner.SeverityLow, CWE: "CWE-693", OWASP: "A05:2021",
		Description: "The app sets no security headers (no helmet in Express, no headers() in next.config, Django's SecurityMiddleware missing or HSTS not configured). Unless the web server or CDN adds them, the site has no CSP, clickjacking or HSTS protection.",
		Remediation: "Add helmet() in Express, a headers() block in next.config.js, SecurityMiddleware with SECURE_HSTS_SECONDS in Django, or set the headers in the web server.",
	}
)

var (
	djangoDebug   = regexp.MustCompile(`(?m)^DEBUG\s*=\s*True\b`)
	devSettings   = regexp.MustCompile(`(?i)(?:^|/|_)(?:dev|develop|development|local|test|testing|ci)(?:_settings)?\.py$|/settings/(?:dev|local|test)\w*\.py$`)
	debugPatterns = []langPattern{
		{[]string{"py"}, regexp.MustCompile(`\.run\([^)\n]*\bdebug\s*=\s*True`), nil},
		{[]string{"py"}, regexp.MustCompile(`\bapp\.debug\s*=\s*True|\bFastAPI\([^)\n]*\bdebug\s*=\s*True`), nil},
		{[]string{"php"}, regexp.MustCompile(`['"]debug['"]\s*=>\s*true\b|ini_set\(\s*['"]display_errors['"]\s*,\s*['"]?(?:1|On|true)`), nil},
		{[]string{"rb"}, regexp.MustCompile(`config\.consider_all_requests_local\s*=\s*true`), nil},
		{[]string{"cs"}, regexp.MustCompile(`app\.UseDeveloperExceptionPage\(\)`), nil},
		{[]string{"go"}, regexp.MustCompile(`gin\.SetMode\(\s*gin\.DebugMode\s*\)`), nil},
	}
	envDebug     = regexp.MustCompile(`(?m)^[ \t]*(?:APP_DEBUG|DEBUG|FLASK_DEBUG|DJANGO_DEBUG)\s*=\s*["']?(?:true|1|on|yes)["']?\s*$`)
	envProdLike  = regexp.MustCompile(`(?i)(?:^|/)\.env(?:\.prod(?:uction)?)?$`)
	springStack  = regexp.MustCompile(`server\.error\.include-stacktrace\s*[=:]\s*always`)
	dbNoTLS      = regexp.MustCompile(`(?i)sslmode=disable|[?&](?:ssl|tls|useSSL)=false|sslaccept=accept_invalid_certs|\bssl\s*:\s*false\b|['"]sslmode['"]\s*[:=>]+\s*['"]disable['"]`)
	tlsVerifyOff = []langPattern{
		{jsLangs, regexp.MustCompile(`rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0`), nil},
		{[]string{"py"}, regexp.MustCompile(`\b(?:requests|httpx|session|client)\.\w+\([^)\n]*\bverify\s*=\s*False|ssl\._create_unverified_context|CERT_NONE`), nil},
		{[]string{"go"}, regexp.MustCompile(`InsecureSkipVerify\s*:\s*true`), nil},
		{[]string{"php"}, regexp.MustCompile(`CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|['"]verify['"]\s*=>\s*false`), nil},
		{[]string{"java", "kotlin"}, regexp.MustCompile(`TrustAllCerts|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|X509TrustManager\s*\(\)\s*\{`), nil},
		{[]string{"cs"}, regexp.MustCompile(`ServerCertificateCustomValidationCallback\s*=\s*\([^)]*\)\s*=>\s*true|DangerousAcceptAnyServerCertificateValidator`), nil},
		{[]string{"rb"}, regexp.MustCompile(`OpenSSL::SSL::VERIFY_NONE`), nil},
	}
	corsCredsPatterns = []langPattern{
		{jsLangs, regexp.MustCompile(`\bcors\(\s*\{[^}]*origin\s*:\s*(?:true|['"]\*['"]|\(\s*\w*\s*,\s*(?:cb|callback)\s*\)\s*=>\s*(?:cb|callback)\(\s*null\s*,\s*true\s*\))[^}]*credentials\s*:\s*true`), nil},
		{jsLangs, regexp.MustCompile(`\bcors\(\s*\{[^}]*credentials\s*:\s*true[^}]*origin\s*:\s*(?:true|['"]\*['"])`), nil},
		{jsLangs, regexp.MustCompile(`Access-Control-Allow-Origin['"]\s*,\s*req\.headers\.origin`), regexp.MustCompile(`Allow-Credentials['"]\s*,\s*['"]?true`)},
		{[]string{"py"}, regexp.MustCompile(`allow_origins\s*=\s*\[\s*["']\*["']\s*\][^)]*allow_credentials\s*=\s*True|allow_credentials\s*=\s*True[^)]*allow_origins\s*=\s*\[\s*["']\*["']\s*\]`), nil},
		{[]string{"py"}, regexp.MustCompile(`CORS\(\s*\w+\s*,[^)\n]*supports_credentials\s*=\s*True`), nil},
		{[]string{"go"}, regexp.MustCompile(`AllowCredentials\s*:\s*true`), regexp.MustCompile(`AllowedOrigins\s*:\s*\[\]string\{\s*"\*"|AllowAllOrigins\s*:\s*true|AllowOriginFunc|AllowOrigins\s*:\s*\[\]string\{\s*"\*"`)},
		{[]string{"java", "kotlin"}, regexp.MustCompile(`allowCredentials\(\s*true\s*\)|setAllowCredentials\(\s*true\s*\)`), regexp.MustCompile(`allowedOriginPatterns\(\s*"\*"|allowedOrigins\(\s*"\*"|addAllowedOriginPattern\(\s*"\*"`)},
	}
	corsAnyPatterns = []langPattern{
		{jsLangs, regexp.MustCompile(`\bcors\(\s*\)|\bcors\(\s*\{\s*origin\s*:\s*['"]\*['"]\s*\}\s*\)`), nil},
		{[]string{"py"}, regexp.MustCompile(`CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|allow_origins\s*=\s*\[\s*["']\*["']\s*\]`), nil},
		{[]string{"php"}, regexp.MustCompile(`['"]allowed_origins['"]\s*=>\s*\[\s*['"]\*['"]\s*\]`), nil},
	}
)

type configCheck struct{ codeMarker }

// Config checks debug flags, database TLS, certificate verification, CORS
// and security header configuration in the code.
func Config() scanner.Check { return configCheck{} }

func (configCheck) ID() string   { return "config" }
func (configCheck) Name() string { return "App configuration" }
func (configCheck) Description() string {
	return "Debug mode in shipped configuration (Django, Laravel, Flask, FastAPI, Rails, ASP.NET, Spring), NODE_ENV and dev servers in containers, database connections without TLS, certificate verification turned off, CORS with credentials for any origin, missing security headers (cross-checked with the live site when scanned together)"
}
func (configCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleConfigDebug, ruleConfigNodeEnv, ruleConfigDBTLS, ruleConfigTLSVerify, ruleConfigCORSCreds, ruleConfigCORSAny, ruleConfigHeaders, ruleCodePaymentTest}
}

func (configCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	var findings []scanner.Finding

	// Debug flags.
	var debug []codeHit
	for _, f := range r.Source("py") {
		if strings.Contains(path.Base(f.Path), "settings") && !devSettings.MatchString(f.Path) {
			if loc := djangoDebug.FindStringIndex(f.Code()); loc != nil {
				debug = append(debug, codeHit{file: f, line: f.Line(loc[0])})
			}
		}
	}
	for _, h := range findPatterns(r, debugPatterns) {
		if devSettings.MatchString(h.file.Path) || strings.Contains(h.file.Path, "config/environments/development") {
			continue
		}
		if h.file.Lang == "cs" && strings.Contains(window(h.file, h.line, 3), "IsDevelopment") {
			continue
		}
		if h.file.Lang == "php" && !strings.Contains(h.file.Path, "config/") && !strings.Contains(h.match, "display_errors") {
			continue
		}
		debug = append(debug, h)
	}
	for _, f := range r.Files {
		if f.Lang == "env" && envProdLike.MatchString(f.Path) && (f.Tracked || !r.UsesGit) {
			if loc := envDebug.FindStringIndex(f.Text()); loc != nil {
				debug = append(debug, codeHit{file: f, line: f.Line(loc[0])})
			}
		}
		if (strings.HasSuffix(f.Path, "application.properties") || strings.HasSuffix(f.Path, "application.yml") || strings.HasSuffix(f.Path, "application-prod.properties")) && !f.Test {
			if loc := springStack.FindStringIndex(f.Text()); loc != nil {
				debug = append(debug, codeHit{file: f, line: f.Line(loc[0])})
			}
		}
	}
	findings = append(findings, hitFindings(ruleConfigDebug, debug, lineEvidence)...)

	// NODE_ENV and dev servers.
	if r.HasAnyDep("npm", "express", "next", "nuxt", "@nestjs/core", "fastify", "koa", "hono", "@remix-run/node", "@sveltejs/kit") {
		findings = append(findings, nodeEnvFindings(r)...)
	}

	// Database TLS and certificate verification.
	var noTLS []codeHit
	for _, f := range r.Files {
		if f.Test || f.Generated || f.Size > codebase.MaxFileSize || strings.Contains(strings.ToLower(f.Path), "example") {
			continue
		}
		switch f.Lang {
		case "js", "ts", "py", "php", "go", "rb", "java", "kotlin", "cs", "yaml", "json", "toml", "ini", "env", "xml", "docker":
		default:
			continue
		}
		code := f.Code()
		for _, loc := range dbNoTLS.FindAllStringIndex(code, 10) {
			line := f.Line(loc[0])
			text := window(f, line, 2)
			if localDatabase(text) || !databaseWord.MatchString(text) || inProse(f, line, code[loc[0]:loc[1]]) {
				continue
			}
			noTLS = append(noTLS, codeHit{file: f, line: line})
		}
	}
	findings = append(findings, hitFindings(ruleConfigDBTLS, noTLS, lineEvidence)...)
	var verify []codeHit
	for _, h := range findPatterns(r, tlsVerifyOff) {
		if !inProse(h.file, h.line, h.match) {
			verify = append(verify, h)
		}
	}
	for _, f := range r.Files {
		if (f.Lang == "docker" || f.Lang == "env" || f.Lang == "yaml") && !f.Test {
			if loc := nodeTLSOff.FindStringIndex(f.Text()); loc != nil {
				verify = append(verify, codeHit{file: f, line: f.Line(loc[0])})
			}
		}
	}
	findings = append(findings, hitFindings(ruleConfigTLSVerify, verify, lineEvidence)...)

	// CORS.
	creds := findPatterns(r, corsCredsPatterns)
	for _, f := range r.Source("py") {
		code := f.Code()
		if djangoCORSAll.MatchString(code) && djangoCORSCreds.MatchString(code) {
			loc := djangoCORSAll.FindStringIndex(code)
			creds = append(creds, codeHit{file: f, line: f.Line(loc[0])})
		}
	}
	for _, f := range r.Source("php") {
		code := f.Code()
		if strings.HasSuffix(f.Path, "config/cors.php") && laravelCORSAll.MatchString(code) && laravelCORSCreds.MatchString(code) {
			creds = append(creds, codeHit{file: f, line: f.Line(strings.Index(code, "allowed_origins"))})
		}
	}
	findings = append(findings, hitFindings(ruleConfigCORSCreds, creds, lineEvidence)...)
	if len(creds) == 0 {
		findings = append(findings, hitFindings(ruleConfigCORSAny, findPatterns(r, corsAnyPatterns), lineEvidence)...)
	}

	// Payments left in test mode: hard-coded sandboxes (unless chosen by an
	// environment switch) and test keys in production environment files.
	var payTest []codeHit
	for _, h := range findPatterns(r, codePaymentTest) {
		if !envChosen(h.file.LineText(h.line), h.file.LineText(h.line-1)) {
			payTest = append(payTest, h)
		}
	}
	for _, f := range r.Files {
		if f.Lang == "env" && prodEnvFile.MatchString(f.Path) {
			for _, loc := range testKeyInEnv.FindAllStringIndex(f.Text(), 5) {
				payTest = append(payTest, codeHit{file: f, line: f.Line(loc[0])})
			}
		}
	}
	findings = append(findings, hitFindings(ruleCodePaymentTest, payTest, func(h codeHit) string {
		if h.file.Lang == "env" {
			name, _, _ := strings.Cut(h.file.LineText(h.line), "=")
			return strings.TrimSpace(name) + " in " + h.file.Path + " is a test or sandbox value"
		}
		return h.file.LineText(h.line)
	})...)

	// Security headers, cross-checked with the live site when it is scanned too.
	if missing, where := missingHeaders(r); missing != "" {
		f := scanner.NewCodeFinding(ruleConfigHeaders, where, 0, missing, "")
		if !t.CodeOnly() {
			if resp, err := t.Main(ctx); err == nil && resp != nil {
				h := resp.Header
				if h.Get("Content-Security-Policy") != "" || h.Get("X-Frame-Options") != "" || h.Get("Strict-Transport-Security") != "" {
					f.Severity = scanner.SeverityInfo
					f.Evidence += "; the live site sends security headers, so the web server or CDN sets them"
				} else {
					f.Evidence += "; the live site doesn't send them either (see the headers check)"
				}
			}
		}
		findings = append(findings, f)
	}
	return findings, ctx.Err()
}

func localDatabase(text string) bool {
	return localDB.MatchString(text)
}

var (
	jsExpClaim       = regexp.MustCompile(`\bexp\s*:`)
	pyExpClaim       = regexp.MustCompile(`["']exp["']`)
	goExpClaim       = regexp.MustCompile(`"exp"|ExpiresAt|WithExpiresAt|NewNumericDate`)
	routeCall        = regexp.MustCompile(`(?i)\.(?:get|post|put|route|use|handle|handlefunc|group)\s*\(|Route::|path\(|re_path\(|url\(|@\w+\.(?:post|route|get)|Mapping\(|post\s+['"]|get\s+['"]`)
	databaseWord     = regexp.MustCompile(`(?i)postgres|mysql|maria|mongo|database|db_|\bdb\b|sequelize|knex|prisma|typeorm|pool|jdbc|redis|amqp`)
	nodeTLSOff       = regexp.MustCompile(`NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*["']?0`)
	djangoCORSAll    = regexp.MustCompile(`CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CORS_ORIGIN_ALLOW_ALL\s*=\s*True`)
	djangoCORSCreds  = regexp.MustCompile(`CORS_ALLOW_CREDENTIALS\s*=\s*True`)
	laravelCORSAll   = regexp.MustCompile(`['"]allowed_origins['"]\s*=>\s*\[\s*['"]\*['"]`)
	laravelCORSCreds = regexp.MustCompile(`['"]supports_credentials['"]\s*=>\s*true`)
	localDB          = regexp.MustCompile(`(?i)localhost|127\.0\.0\.1|@db[:/]|@postgres[:/]|@mysql[:/]|host\.docker\.internal|\bhost\s*[:=]\s*['"]?(?:db|postgres|mysql|localhost)['"]?`)
	devScript        = regexp.MustCompile(`npm\s+run\s+dev|yarn\s+dev|pnpm\s+dev`)
	dockerNodeRun    = regexp.MustCompile(`(?im)^[ \t]*(?:CMD|ENTRYPOINT)\b.*\b(?:node|npm|yarn|pnpm|bun|next|nuxt|nest)\b`)
	dockerNodeEnv    = regexp.MustCompile(`(?im)^[ \t]*(?:ENV|ARG)\s+NODE_ENV[= ]+["']?production`)
	devServer        = regexp.MustCompile(`\b(?:next dev|nuxt dev|nodemon|ts-node-dev|vite(?:\s|$|")|webpack-dev-server|react-scripts start|ng serve|nest start --watch|tsx watch)`)
)

func nodeEnvFindings(r *codebase.Repo) []scanner.Finding {
	var out []scanner.Finding
	for _, f := range r.Files {
		if f.Lang != "docker" || f.Test {
			continue
		}
		text := f.Text()
		loc := dockerNodeRun.FindStringIndex(text)
		if loc == nil {
			continue
		}
		cmd := f.LineText(f.Line(loc[0]))
		if devServer.MatchString(cmd) || devScript.MatchString(cmd) {
			fd := scanner.NewCodeFinding(ruleConfigNodeEnv, f.Path, f.Line(loc[0]), "the container starts a development server: "+cmd, "dev-server")
			fd.Severity = scanner.SeverityMedium
			out = append(out, fd)
			continue
		}
		if !dockerNodeEnv.MatchString(text) && !strings.Contains(cmd, "NODE_ENV=production") {
			out = append(out, scanner.NewCodeFinding(ruleConfigNodeEnv, f.Path, f.Line(loc[0]), "Dockerfile runs Node without ENV NODE_ENV=production: "+cmd, "node-env"))
		}
	}
	return out
}

// missingHeaders describes missing security header configuration for the
// frameworks it knows, and where.
func missingHeaders(r *codebase.Repo) (string, string) {
	fw := strings.Join(r.Frameworks(), ",")
	headerCode := regexp.MustCompile(`(?i)Content-Security-Policy|X-Frame-Options|Strict-Transport-Security|helmet`)
	// Headers set by the hosting platform count as configured.
	hostFile := ""
	for _, p := range []string{"vercel.json", "netlify.toml", "_headers", "public/_headers", "static/_headers", "firebase.json", "staticwebapp.config.json"} {
		if f := r.File(p); f != nil {
			if headerCode.MatchString(f.Text()) {
				return "", ""
			}
			if hostFile == "" {
				hostFile = p
			}
		}
	}
	switch {
	case fw == "" && hostFile != "":
		return "static site with " + hostFile + " but no security headers configured (add a headers block / _headers file)", hostFile
	case strings.Contains(fw, "express") && !r.HasDep("npm", "helmet") && !repoContains(r, jsLangs, headerCode):
		return "Express app without helmet or security headers set in code", "package.json"
	case strings.Contains(fw, "next") && !strings.Contains(fw, "express"):
		for _, p := range []string{"next.config.js", "next.config.mjs", "next.config.ts"} {
			if f := r.File(p); f != nil {
				if !regexp.MustCompile(`headers\s*\(|async\s+headers`).MatchString(f.Code()) && !repoContains(r, jsLangs, headerCode) {
					return "Next.js app without a headers() block in " + p, p
				}
				return "", ""
			}
		}
	case strings.Contains(fw, "django"):
		for _, f := range r.Source("py") {
			if !strings.Contains(path.Base(f.Path), "settings") || devSettings.MatchString(f.Path) {
				continue
			}
			code := f.Code()
			if strings.Contains(code, "MIDDLEWARE") {
				var missing []string
				if !strings.Contains(code, "SecurityMiddleware") {
					missing = append(missing, "SecurityMiddleware")
				}
				if !strings.Contains(code, "SECURE_HSTS_SECONDS") {
					missing = append(missing, "SECURE_HSTS_SECONDS")
				}
				if len(missing) > 0 {
					return "Django settings without " + strings.Join(missing, " and ") + " (run manage.py check --deploy)", f.Path
				}
				return "", ""
			}
		}
	}
	return "", ""
}
