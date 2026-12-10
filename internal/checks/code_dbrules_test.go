package checks

import (
	"strings"
	"testing"

	"github.com/Errtu0/vulngo/internal/scanner"
)

func TestDBRules(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"firestore.rules": `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /products/{id} {
      allow read: if true;
      allow write: if request.auth.token.admin == true;
    }
    match /orders/{id} {
      allow read, write;
    }
    match /{document=**} {
      allow read, write: if request.time < timestamp.date(2027, 1, 1);
    }
  }
}
`,
		"storage.rules": `service firebase.storage {
  match /b/{bucket}/o {
    match /{allPaths=**} {
      allow read, write: if request.auth != null;
    }
  }
}
`,
		"database.rules.json": `{ "rules": { ".read": true, ".write": "auth != null" } }`,
		"package.json":        `{"dependencies":{"@supabase/supabase-js":"^2"}}`,
		"supabase/migrations/001_init.sql": `create table public.profiles (id uuid primary key, name text);
alter table public.profiles enable row level security;
create table orders (id bigint, user_id uuid, total numeric);
create table if not exists "public"."messages" (id bigint, body text);
create table auth.custom (id int);
create policy "read products" on products for select using (true);
create policy "anyone edits" on public.messages for update using (true) with check (true);
create policy "own profile" on profiles for select using (auth.uid() = id);
alter table public.audit disable row level security;
`,
	})
	got := byRule(runCode(t, dir, DBRules()))
	sev := func(rule string, line int) scanner.Severity {
		for _, f := range got[rule] {
			if f.Line == line {
				return f.Severity
			}
		}
		t.Errorf("%s: no finding at line %d (have %s)", rule, line, locations(got[rule]))
		return -1
	}
	if s := sev("dbrules.firebase-open", 5); s != scanner.SeverityLow {
		t.Errorf("public read of one collection is low: %s", s)
	}
	if s := sev("dbrules.firebase-open", 9); s != scanner.SeverityCritical {
		t.Errorf("unconditional read+write is critical: %s", s)
	}
	sev("dbrules.firebase-test-mode", 12)
	sev("dbrules.firebase-any-user", 4) // storage.rules: any user, all paths
	for _, f := range got["dbrules.firebase-open"] {
		if f.URL == "database.rules.json" && f.Severity != scanner.SeverityHigh {
			t.Errorf("RTDB .read true is high: %s", f.Severity)
		}
		if strings.Contains(f.Evidence, "admin == true") {
			t.Errorf("a real condition is not open: %s", f.Evidence)
		}
	}
	noRLS := map[string]bool{}
	for _, f := range got["dbrules.supabase-no-rls"] {
		noRLS[strings.Fields(f.Evidence)[1]] = true
	}
	if !noRLS["public.orders"] || !noRLS["public.messages"] || noRLS["public.profiles"] || noRLS["public.custom"] || len(got["dbrules.supabase-no-rls"]) != 3 {
		t.Errorf("RLS: %v", got["dbrules.supabase-no-rls"])
	}
	pol := got["dbrules.supabase-open-policy"]
	if len(pol) != 2 {
		t.Fatalf("policies: %v", pol)
	}
	for _, f := range pol {
		want := scanner.SeverityLow
		if strings.Contains(f.Evidence, "update") {
			want = scanner.SeverityHigh
		}
		if f.Severity != want {
			t.Errorf("%s: %s, want %s", f.Evidence, f.Severity, want)
		}
	}
}
