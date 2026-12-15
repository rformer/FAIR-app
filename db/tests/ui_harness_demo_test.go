package tests

import (
	"html/template"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// The demo (scripts/demo.sh) runs the UI harness for a person instead of
// Playwright: the same real gateway, services and seeded data, a page at
// /dev/ listing the seeded users with their roles (each a link to
// /dev/as/{user}, the harness's stand-in for a federated login), and a
// longer lifetime (FAIR_UI_HARNESS_MINUTES). Test-only: it is not the
// installer and nothing here ships.

// harnessLifetime is how long the harness serves before it gives up waiting
// for web/.harness-stop (20 minutes unless FAIR_UI_HARNESS_MINUTES says more).
func harnessLifetime() time.Duration {
	if n, err := strconv.Atoi(os.Getenv("FAIR_UI_HARNESS_MINUTES")); err == nil && n > 0 {
		return time.Duration(n) * time.Minute
	}
	return 20 * time.Minute
}

type demoUser struct{ Login, Name, Roles string }

var demoPage = template.Must(template.New("demo").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>FAIR demo: sign in as</title>
<style>body{font:16px system-ui,sans-serif;max-width:56rem;margin:2rem auto;padding:0 1rem}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #ccc}
.note{background:#fff4d6;border:1px solid #d9b44a;padding:.6rem 1rem}</style></head><body>
<h1>FAIR demo</h1>
<p class="note">This is the test harness with seeded sample data and a stand-in sign-in. It is not the installer, and nothing you do here is kept.</p>
<p>Choose who to sign in as. Each person sees only what their roles allow.</p>
<table><caption class="sr-only">Seeded users</caption>
<tr><th scope="col">User</th><th scope="col">Name</th><th scope="col">Roles</th></tr>
{{range .}}<tr><td><a href="/dev/as/{{.Login}}">{{.Login}}</a></td><td>{{.Name}}</td><td>{{.Roles}}</td></tr>
{{end}}</table></body></html>`))

// demoIndex lists the users seeded so far with their current roles. It reads
// once, here, so the handler never queries from a request goroutine.
func demoIndex(e *env) http.HandlerFunc {
	out := e.adminQuery(`SELECT split_part(u.email, '@', 1) || '|' || u.display_name || '|' ||
		coalesce(string_agg(DISTINCT r.name, ', ' ORDER BY r.name), '')
		FROM iam.app_user u
		LEFT JOIN iam.assignment a ON a.principal_kind = 'user' AND a.principal_id = u.id AND a.revoked_at IS NULL
		LEFT JOIN iam.role r ON r.id = a.role_id
		WHERE u.status = 'active' AND u.email LIKE '%@example.test'
		GROUP BY u.email, u.display_name ORDER BY u.email`)
	var users []demoUser
	for _, line := range strings.Split(out, "\n") {
		if p := strings.SplitN(line, "|", 3); len(p) == 3 {
			users = append(users, demoUser{Login: p[0], Name: p[1], Roles: p[2]})
		}
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = demoPage.Execute(w, users)
	}
}
