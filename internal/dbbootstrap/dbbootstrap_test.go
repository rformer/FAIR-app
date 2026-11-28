package dbbootstrap

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rformer/fair-app/db/bootstrap"
)

// RFC 7677 §3's exchange: user "user", password "pencil".
func TestScramKeysRFC7677(t *testing.T) {
	salt, _ := base64.StdEncoding.DecodeString("W22ZaJ0SNY7soEsUEjb6gQ==")
	stored, server, err := scramKeys("pencil", salt, 4096)
	if err != nil {
		t.Fatal(err)
	}
	auth := "n=user,r=rOprNGfwEbeRWgbNEkqO," +
		"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096," +
		"c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
	if got := base64.StdEncoding.EncodeToString(mac(server, auth)); got != "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=" {
		t.Fatalf("ServerSignature %s", got)
	}
	// The server's check of the client's proof: ClientKey = proof XOR
	// HMAC(StoredKey, AuthMessage), and SHA-256(ClientKey) = StoredKey.
	proof, _ := base64.StdEncoding.DecodeString("dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=")
	sig := mac(stored, auth)
	key := make([]byte, len(proof))
	for i := range proof {
		key[i] = proof[i] ^ sig[i]
	}
	if h := sha256.Sum256(key); !hmac.Equal(h[:], stored) {
		t.Fatal("the RFC's client proof does not verify against StoredKey")
	}
}

func TestVerifierFormat(t *testing.T) {
	v, err := NewVerifier("Zx0-abcdefghijklmnopqrstuvwxyz_0123456789")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^SCRAM-SHA-256\$4096:[A-Za-z0-9+/]{22}==\$[A-Za-z0-9+/]{43}=:[A-Za-z0-9+/]{43}=$`).MatchString(v) {
		t.Fatalf("verifier %q", v)
	}
	w, _ := NewVerifier("Zx0-abcdefghijklmnopqrstuvwxyz_0123456789")
	if v == w {
		t.Fatal("two verifiers share a salt")
	}
	for _, bad := range []string{"short", "has a space in it ok", "tab\tseparated-password", "ünïcödé-password-1234"} {
		if _, err := NewVerifier(bad); err == nil {
			t.Errorf("password %q accepted", bad)
		}
	}
}

func passwords() map[string]string {
	pw := map[string]string{}
	for _, r := range LoginRoles {
		pw[r.Role] = "pw-" + r.Role + "-0123456789abcdefghij"
	}
	return pw
}

func TestScriptHasVerifiersNotPasswords(t *testing.T) {
	pw := passwords()
	sql, err := Script(`fair"db`, pw)
	if err != nil {
		t.Fatal(err)
	}
	for role, p := range pw {
		if strings.Contains(sql, p) {
			t.Errorf("the rendered script holds %s's password", role)
		}
		if !regexp.MustCompile(`ALTER ROLE ` + role + ` +PASSWORD 'SCRAM-SHA-256\$4096:`).MatchString(sql) {
			t.Errorf("%s: no verifier in the script", role)
		}
	}
	if !strings.Contains(sql, `REVOKE ALL ON DATABASE "fair""db" FROM PUBLIC;`) {
		t.Error("the database name is not quoted as an identifier")
	}
	if strings.Contains(sql, `\set`) || strings.Contains(sql, ":'") || strings.Contains(sql, `:"`) {
		t.Error("psql syntax left in the script")
	}
	if _, err := Script("fair", map[string]string{"app_rw": pw["app_rw"]}); err == nil {
		t.Error("missing passwords accepted")
	}
	extra := passwords()
	extra["postgres"] = "pw-postgres-0123456789abcdefghij"
	if _, err := Script("fair", extra); err == nil {
		t.Error("a password for a role outside the platform accepted")
	}
}

// The role lists here are 0001_roles.sql's.
func TestRolesMatchSQL(t *testing.T) {
	arrays := regexp.MustCompile(`FOREACH r IN ARRAY ARRAY\[([^\]]*)\]`).FindAllStringSubmatch(bootstrap.Roles, -1)
	if len(arrays) != 2 {
		t.Fatalf("found %d role arrays", len(arrays))
	}
	names := func(s string) []string {
		var out []string
		for _, m := range regexp.MustCompile(`'([a-z_]+)'`).FindAllStringSubmatch(s, -1) {
			out = append(out, m[1])
		}
		return out
	}
	if got := names(arrays[0][1]); !slices.Equal(got, NoLoginRoles) {
		t.Errorf("NOLOGIN roles %v, SQL %v", NoLoginRoles, got)
	}
	var login []string
	for _, r := range LoginRoles {
		login = append(login, r.Role)
		if !strings.Contains(bootstrap.Roles, "ALTER ROLE "+r.Role) || !strings.Contains(bootstrap.Roles, ":'"+r.Var+"'") {
			t.Errorf("%s's password variable %s is not in the SQL", r.Role, r.Var)
		}
	}
	if got := names(arrays[1][1]); !slices.Equal(got, login) {
		t.Errorf("login roles %v, SQL %v", login, got)
	}
}

func TestRender(t *testing.T) {
	vars := map[string]string{"x": "it's", "db": "a\"b"}
	for _, c := range []struct{ in, want string }{
		{"SELECT :'x';", "SELECT 'it''s';"},
		{`GRANT ON :"db";`, `GRANT ON "a""b";`},
		{"SELECT 1::int, ':''x''';", "SELECT 1::int, ':''x''';"},
		{"-- :'x' in a comment\nSELECT 1;", "-- :'x' in a comment\nSELECT 1;"},
		{"/* :'x' /* nested */ */ SELECT 2;", "/* :'x' /* nested */ */ SELECT 2;"},
		{"DO $$ BEGIN PERFORM ':''x'''; END $$;", "DO $$ BEGIN PERFORM ':''x'''; END $$;"},
		{"DO $f$ :'x' $f$;", "DO $f$ :'x' $f$;"},
		{"\\set ON_ERROR_STOP on\nSELECT 3;", "\nSELECT 3;"},
		{`SELECT ":'x'";`, `SELECT ":'x'";`},
	} {
		got, _, err := Render(c.in, vars)
		if err != nil || got != c.want {
			t.Errorf("Render(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	for _, bad := range []string{"SELECT :x;", "SELECT :'nope';", "\\i other.sql\n", "SELECT 'open", "DO $$ open"} {
		if _, _, err := Render(bad, vars); err == nil {
			t.Errorf("Render(%q) accepted", bad)
		}
	}
}

// recorder is a Conn that records the SQL it is given and fails Query.
type recorder struct{ sql []string }

func (r *recorder) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	r.sql = append(r.sql, sql)
	return pgconn.CommandTag{}, nil
}

func (r *recorder) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("no server")
}

func TestRunSendsOneScriptWithoutPasswords(t *testing.T) {
	r := &recorder{}
	pw := passwords()
	err := Run(context.Background(), r, "fair", pw)
	if err == nil || !strings.Contains(err.Error(), "check") {
		t.Fatalf("Run against no server: %v", err)
	}
	if len(r.sql) != 1 {
		t.Fatalf("%d statements sent, want the whole script once", len(r.sql))
	}
	for role, p := range pw {
		if strings.Contains(r.sql[0], p) {
			t.Errorf("%s's password was sent", role)
		}
	}
}

func TestRedactDropsStatement(t *testing.T) {
	err := redact(&pgconn.PgError{Code: "42601", Message: "syntax error", InternalQuery: "ALTER ROLE x PASSWORD 'SCRAM-SHA-256$4096:abc'"})
	if strings.Contains(err.Error(), "SCRAM") || !strings.Contains(err.Error(), "42601") {
		t.Fatalf("redact: %v", err)
	}
}
