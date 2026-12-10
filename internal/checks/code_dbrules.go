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

// Firebase and Supabase let the browser talk to the database directly with a
// public key; the access rules are the only thing between a visitor and the
// data. Apps generated quickly (and by AI assistants) often ship them open.

var (
	ruleFirebaseOpen = scanner.Rule{
		ID: "dbrules.firebase-open", Title: "Firebase rules let anyone access the data", Severity: scanner.SeverityCritical, CWE: "CWE-284", OWASP: "A01:2021",
		Description: "Firestore, Realtime Database or Storage rules allow reading or writing without any condition. Anyone with the project ID (it is in your web app's code) can download, change or delete the data, no login needed.",
		Remediation: "Require authentication and check ownership in every rule (allow read, write: if request.auth != null && request.auth.uid == userId), allow only the operations each collection needs, and test the rules with the Firebase emulator.",
		References:  []string{"https://firebase.google.com/docs/rules/insecure-rules"},
	}
	ruleFirebaseTest = scanner.Rule{
		ID: "dbrules.firebase-test-mode", Title: "Firebase rules are still in test mode", Severity: scanner.SeverityHigh, CWE: "CWE-284", OWASP: "A01:2021",
		Description: "The rules are the \"test mode\" template: everything is open until a date (request.time < timestamp.date(...)). Until then anyone can read and write all data; after it, the app stops working.",
		Remediation: "Replace the test-mode rules with real ones before launch: authentication plus per-user and per-collection conditions.",
	}
	ruleFirebaseAnyUser = scanner.Rule{
		ID: "dbrules.firebase-any-user", Title: "Any signed-in user can access all data", Severity: scanner.SeverityMedium, CWE: "CWE-863", OWASP: "A01:2021",
		Description: "A rule on every document only checks request.auth != null. Every account (and with anonymous sign-in, every visitor) can read and change every other user's data.",
		Remediation: "Check ownership in the rule (request.auth.uid == resource.data.ownerId or the document ID), per collection.",
	}
	ruleSupabaseNoRLS = scanner.Rule{
		ID: "dbrules.supabase-no-rls", Title: "Supabase table without row level security", Severity: scanner.SeverityHigh, CWE: "CWE-862", OWASP: "A01:2021",
		Description: "A table in the public schema is created without enabling row level security (or RLS is disabled). Supabase exposes public tables through its API with the anon key that ships in the web app, so anyone can read and change every row.",
		Remediation: "Run alter table <name> enable row level security; for every public table and add policies that allow only what each role needs (e.g. using (auth.uid() = user_id)).",
		References:  []string{"https://supabase.com/docs/guides/database/postgres/row-level-security"},
	}
	ruleSupabaseOpenPolicy = scanner.Rule{
		ID: "dbrules.supabase-open-policy", Title: "Supabase policy allows everyone", Severity: scanner.SeverityHigh, CWE: "CWE-862", OWASP: "A01:2021",
		Description: "A row level security policy uses true as its condition, so it applies to every visitor, including anonymous ones. For updates and deletes that means anyone can change or delete rows.",
		Remediation: "Use a real condition such as auth.uid() = user_id, and restrict the policy to the authenticated role (to authenticated) where possible.",
	}
)

var (
	matchBlock     = regexp.MustCompile(`\bmatch\s+(\S+)\s*\{`)
	allowStmt      = regexp.MustCompile(`\ballow\s+([a-z ,]+?)\s*(?::\s*if\s+([^;]+))?;`)
	testModeCond   = regexp.MustCompile(`request\.time\s*<\s*timestamp\.date\(`)
	anyUserCond    = regexp.MustCompile(`^\s*request\.auth\s*!=\s*null\s*$`)
	rtdbOpen       = regexp.MustCompile(`"\.(read|write)"\s*:\s*(?:true|"true")`)
	rtdbAnyUser    = regexp.MustCompile(`"\.(read|write)"\s*:\s*"auth\s*!=\s*null"`)
	createTable    = regexp.MustCompile(`(?is)create\s+table\s+(?:if\s+not\s+exists\s+)?((?:"?\w+"?\.)?"?\w+"?)`)
	enableRLS      = regexp.MustCompile(`(?is)alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?((?:"?\w+"?\.)?"?\w+"?)\s+enable\s+row\s+level\s+security`)
	disableRLS     = regexp.MustCompile(`(?is)alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?((?:"?\w+"?\.)?"?\w+"?)\s+disable\s+row\s+level\s+security`)
	createPolicy   = regexp.MustCompile(`(?is)create\s+policy\s+(?:"[^"]*"|\w+)\s+on\s+((?:"?\w+"?\.)?"?\w+"?)(.*?);`)
	policyFor      = regexp.MustCompile(`(?i)\bfor\s+(select|insert|update|delete|all)\b`)
	policyTrue     = regexp.MustCompile(`(?i)\b(?:using|with\s+check)\s*\(\s*true\s*\)`)
	supabaseMarker = regexp.MustCompile(`(?i)supabase`)
)

type dbRulesCheck struct{ codeMarker }

// DBRules checks Firebase security rules and Supabase row level security.
func DBRules() scanner.Check { return dbRulesCheck{} }

func (dbRulesCheck) ID() string   { return "dbrules" }
func (dbRulesCheck) Name() string { return "Firebase & Supabase rules" }
func (dbRulesCheck) Description() string {
	return "Firestore, Realtime Database and Storage rules open to everyone, still in test mode or open to any signed-in user; Supabase tables without row level security and policies with true as their condition"
}
func (dbRulesCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleFirebaseOpen, ruleFirebaseTest, ruleFirebaseAnyUser, ruleSupabaseNoRLS, ruleSupabaseOpenPolicy}
}

func (dbRulesCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	var findings []scanner.Finding
	firebase, supabase := false, usesSupabase(r)
	for _, f := range r.Files {
		if f.Test || f.Generated {
			continue
		}
		base := strings.ToLower(path.Base(f.Path))
		switch {
		case strings.HasSuffix(base, ".rules") && base != "database.rules":
			firebase = true
			findings = append(findings, firestoreFindings(f)...)
		case base == "database.rules.json" || strings.HasSuffix(base, ".rules.json") || base == "database.rules":
			firebase = true
			findings = append(findings, rtdbFindings(f)...)
		}
	}
	if supabase {
		findings = append(findings, supabaseFindings(r)...)
	}
	if !firebase && !supabase {
		return nil, scanner.NotApplicable("the project uses neither Firebase rules nor Supabase")
	}
	return findings, ctx.Err()
}

// firestoreFindings reads Firestore / Storage rules: nested match blocks and
// their allow statements.
func firestoreFindings(f *codebase.File) []scanner.Finding {
	code := f.Code()
	var out []scanner.Finding
	type frame struct {
		path  string
		depth int
	}
	var stack []frame
	depth := 0
	matches := matchBlock.FindAllStringSubmatchIndex(code, -1)
	allows := allowStmt.FindAllStringSubmatchIndex(code, -1)
	mi, ai := 0, 0
	for i := 0; i < len(code); i++ {
		if mi < len(matches) && matches[mi][0] == i {
			parent := ""
			if len(stack) > 0 {
				parent = stack[len(stack)-1].path
			}
			stack = append(stack, frame{path: parent + code[matches[mi][2]:matches[mi][3]], depth: depth + 1})
			i = matches[mi][1] - 1
			depth++
			mi++
			continue
		}
		if ai < len(allows) && allows[ai][0] == i {
			ops := strings.Join(strings.Fields(code[allows[ai][2]:allows[ai][3]]), " ")
			cond := ""
			if allows[ai][4] >= 0 {
				cond = strings.TrimSpace(code[allows[ai][4]:allows[ai][5]])
			}
			where := "/"
			if len(stack) > 0 {
				where = stack[len(stack)-1].path
			}
			if fd, ok := allowFinding(f, f.Line(i), where, ops, cond); ok {
				out = append(out, fd)
			}
			i = allows[ai][1] - 1
			ai++
			continue
		}
		switch code[i] {
		case '{':
			depth++
		case '}':
			if len(stack) > 0 && stack[len(stack)-1].depth == depth {
				stack = stack[:len(stack)-1]
			}
			depth--
		}
	}
	return out
}

func allowFinding(f *codebase.File, line int, where, ops, cond string) (scanner.Finding, bool) {
	everything := strings.Contains(where, "=**}")
	writes := strings.Contains(ops, "write") || strings.Contains(ops, "create") || strings.Contains(ops, "update") || strings.Contains(ops, "delete")
	ev := fmt.Sprintf("allow %s", ops)
	if cond != "" {
		ev += ": if " + cond
	}
	ev += " on " + where
	switch {
	case cond == "" || cond == "true":
		fd := scanner.NewCodeFinding(ruleFirebaseOpen, f.Path, line, ev, where+"|"+ops)
		if !writes {
			if everything {
				fd.Severity = scanner.SeverityHigh
			} else {
				fd.Severity = scanner.SeverityLow
				fd.Evidence += " (public read: fine for public content such as products, wrong for user data)"
			}
		}
		return fd, true
	case testModeCond.MatchString(cond):
		return scanner.NewCodeFinding(ruleFirebaseTest, f.Path, line, ev, where), true
	case anyUserCond.MatchString(cond) && everything:
		return scanner.NewCodeFinding(ruleFirebaseAnyUser, f.Path, line, ev, where), true
	}
	return scanner.Finding{}, false
}

func rtdbFindings(f *codebase.File) []scanner.Finding {
	var out []scanner.Finding
	text := f.Text()
	for _, m := range rtdbOpen.FindAllStringSubmatchIndex(text, -1) {
		op := text[m[2]:m[3]]
		fd := scanner.NewCodeFinding(ruleFirebaseOpen, f.Path, f.Line(m[0]), fmt.Sprintf("Realtime Database rule \".%s\": true", op), op+"|"+f.LineText(f.Line(m[0])))
		if op == "read" {
			fd.Severity = scanner.SeverityHigh
		}
		out = append(out, fd)
	}
	for _, m := range rtdbAnyUser.FindAllStringSubmatchIndex(text, -1) {
		out = append(out, scanner.NewCodeFinding(ruleFirebaseAnyUser, f.Path, f.Line(m[0]), "Realtime Database rule "+f.LineText(f.Line(m[0])), f.LineText(f.Line(m[0]))))
	}
	return out
}

// usesSupabase reports whether the project talks to Supabase.
func usesSupabase(r *codebase.Repo) bool {
	if r.HasAnyDep("npm", "@supabase/supabase-js", "@supabase/ssr", "@supabase/auth-helpers-nextjs") || r.HasAnyDep("pypi", "supabase") {
		return true
	}
	for _, f := range r.Files {
		if strings.HasPrefix(f.Path, "supabase/") || strings.Contains(f.Path, "/supabase/") {
			return true
		}
	}
	return false
}

// tableName normalises "public"."orders" / public.orders / orders; tables in
// other schemas return "".
func tableName(raw string) string {
	raw = strings.ReplaceAll(raw, `"`, "")
	if schema, name, ok := strings.Cut(raw, "."); ok {
		if !strings.EqualFold(schema, "public") {
			return ""
		}
		raw = name
	}
	return strings.ToLower(raw)
}

func supabaseFindings(r *codebase.Repo) []scanner.Finding {
	type at struct {
		file *codebase.File
		line int
	}
	created := map[string]at{}
	enabled := map[string]bool{}
	var disabled []at
	var disabledNames []string
	var policies []scanner.Finding
	for _, f := range r.Files {
		if f.Lang != "sql" || f.Test || (!strings.Contains(f.Path, "supabase") && !strings.Contains(f.Path, "migration") && !supabaseMarker.MatchString(f.Text())) {
			continue
		}
		code := f.Code()
		for _, m := range createTable.FindAllStringSubmatchIndex(code, -1) {
			if name := tableName(code[m[2]:m[3]]); name != "" {
				if _, ok := created[name]; !ok {
					created[name] = at{f, f.Line(m[0])}
				}
			}
		}
		for _, m := range enableRLS.FindAllStringSubmatch(code, -1) {
			enabled[tableName(m[1])] = true
		}
		for _, m := range disableRLS.FindAllStringSubmatchIndex(code, -1) {
			disabled = append(disabled, at{f, f.Line(m[0])})
			disabledNames = append(disabledNames, tableName(code[m[2]:m[3]]))
		}
		for _, m := range createPolicy.FindAllStringSubmatchIndex(code, -1) {
			body := code[m[4]:m[5]]
			if !policyTrue.MatchString(body) {
				continue
			}
			op := "all"
			if p := policyFor.FindStringSubmatch(body); p != nil {
				op = strings.ToLower(p[1])
			}
			table := tableName(code[m[2]:m[3]])
			fd := scanner.NewCodeFinding(ruleSupabaseOpenPolicy, f.Path, f.Line(m[0]), fmt.Sprintf("policy for %s on %s uses true", op, table), table+"|"+op)
			if op == "select" || op == "insert" {
				fd.Severity = scanner.SeverityLow
				fd.Evidence += " (anyone can " + map[string]string{"select": "read", "insert": "add"}[op] + " rows: fine for public content or a contact form, wrong for user data)"
			}
			policies = append(policies, fd)
		}
	}
	var out []scanner.Finding
	for name, a := range created {
		if !enabled[name] {
			out = append(out, scanner.NewCodeFinding(ruleSupabaseNoRLS, a.file.Path, a.line, "table public."+name+" is created without enable row level security", name))
		}
	}
	for i, a := range disabled {
		out = append(out, scanner.NewCodeFinding(ruleSupabaseNoRLS, a.file.Path, a.line, "row level security is disabled on public."+disabledNames[i], disabledNames[i]+"|disabled"))
	}
	return append(out, policies...)
}
