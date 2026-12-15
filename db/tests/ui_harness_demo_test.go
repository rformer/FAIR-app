package tests

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"html/template"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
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

// Sharing the demo on a local network (scripts/demo.sh lan): the gateway's
// session cookie is Secure and its origin check wants the address the browser
// used, so a second machine needs https; the harness then serves TLS 1.2+ with
// a certificate made for the run (self-signed: browsers warn once), and every
// /dev/ page but /dev/ready asks for the run's access code first, because
// /dev/as/{user} signs anyone in without a password.

// demoGuard asks for FAIR_UI_DEMO_CODE before any /dev/ page but /dev/ready.
// Without a code it passes everything through (the local, loopback-only demo).
func demoGuard(next http.Handler) http.Handler {
	code := os.Getenv("FAIR_UI_DEMO_CODE")
	if code == "" {
		return next
	}
	token := func() string {
		sum := sha256.Sum256([]byte("fair-demo-access:" + code))
		return hex.EncodeToString(sum[:])
	}()
	same := func(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
	var mu sync.Mutex // one guess at a time: a wrong code costs a second
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if !strings.HasPrefix(path, "/dev/") || path == "/dev/ready" {
			next.ServeHTTP(w, r)
			return
		}
		if path == "/dev/code" && r.Method == http.MethodPost {
			mu.Lock()
			defer mu.Unlock()
			if err := r.ParseForm(); err == nil && same(r.PostFormValue("code"), code) {
				http.SetCookie(w, &http.Cookie{Name: "fair_demo", Value: token, Path: "/dev/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
				http.Redirect(w, r, "/dev/", http.StatusSeeOther)
				return
			}
			time.Sleep(time.Second)
			http.Redirect(w, r, "/dev/?wrong=1", http.StatusSeeOther)
			return
		}
		if c, err := r.Cookie("fair_demo"); err == nil && same(c.Value, token) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_ = codePage.Execute(w, r.URL.Query().Get("wrong") != "")
	})
}

var codePage = template.Must(template.New("code").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>FAIR demo: access code</title>
<style>body{font:16px system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem}
input,button{font:inherit;padding:.4rem .6rem}.err{color:#a40000}</style></head><body>
<h1>FAIR demo</h1>
<p>Enter the access code you were given.</p>
{{if .}}<p class="err" role="alert">That code is not right.</p>{{end}}
<form method="post" action="/dev/code"><label for="code">Access code</label>
<input id="code" name="code" autocomplete="off" autofocus> <button>Continue</button></form></body></html>`))

// demoTLS is the harness's TLS configuration when FAIR_UI_DEMO_TLS=1: a
// self-signed ECDSA certificate for FAIR_UI_DEMO_HOSTS (IP addresses or
// names, comma separated) and localhost, good for two days.
func demoTLS() (*tls.Config, error) {
	if os.Getenv("FAIR_UI_DEMO_TLS") != "1" {
		return nil, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "FAIR demo"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	for _, h := range strings.Split(os.Getenv("FAIR_UI_DEMO_HOSTS"), ",") {
		h = strings.TrimSpace(h)
		switch ip := net.ParseIP(h); {
		case h == "":
		case ip != nil:
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		default:
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, nil
}
