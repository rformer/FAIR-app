package tests

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rformer/fair-app/internal/dbbootstrap"
)

// roleState is the cluster-wide state of the platform's roles and one
// database's privileges, as text: attributes, per-role settings,
// memberships with their options and grantor, password mechanism and
// iterations, the database's ACL and connection limit, and the public
// schema's ACL.
func (e *env) roleState(db string) string {
	e.t.Helper()
	roles := "ARRAY['" + strings.Join(dbbootstrap.Roles(), "','") + "']"
	q := func(database, sql string) string {
		cmd := exec.CommandContext(context.Background(), "psql", "--no-psqlrc", "-X", "-q", "-tA", "-v", "ON_ERROR_STOP=1", "-d", database, "-c", sql) // #nosec G204 G702 -- the test's own SQL
		cmd.Env = e.adminEnv
		out, err := cmd.CombinedOutput()
		if err != nil {
			e.t.Fatalf("%v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	var b strings.Builder
	for _, s := range []string{
		`SELECT string_agg(format('%s super=%s inherit=%s createrole=%s createdb=%s login=%s replication=%s bypassrls=%s connlimit=%s until=%s',
			rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, rolbypassrls, rolconnlimit, rolvaliduntil), E'\n' ORDER BY rolname)
			FROM pg_roles WHERE rolname = ANY(` + roles + `)`,
		`SELECT string_agg(r.rolname || ' ' || array_to_string(s.setconfig, ','), E'\n' ORDER BY r.rolname)
			FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole WHERE s.setdatabase = 0 AND r.rolname = ANY(` + roles + `)`,
		`SELECT string_agg(format('%s in %s admin=%s inherit=%s set=%s by %s', m.rolname, g.rolname, am.admin_option, am.inherit_option, am.set_option, gr.rolname), E'\n' ORDER BY m.rolname, g.rolname)
			FROM pg_auth_members am JOIN pg_roles g ON g.oid = am.roleid JOIN pg_roles m ON m.oid = am.member JOIN pg_roles gr ON gr.oid = am.grantor
			WHERE g.rolname = ANY(` + roles + `) OR m.rolname = ANY(` + roles + `)`,
		`SELECT string_agg(rolname || ' ' || coalesce(split_part(rolpassword, ':', 1), 'none'), E'\n' ORDER BY rolname) FROM pg_authid WHERE rolname = ANY(` + roles + `)`,
		`SELECT datconnlimit || ' ' || datacl::text FROM pg_database WHERE datname = '` + db + `'`,
	} {
		b.WriteString(q("postgres", s))
		b.WriteString("\n--\n")
	}
	b.WriteString(q(db, `SELECT nspacl::text FROM pg_namespace WHERE nspname = 'public'`))
	return b.String()
}

// drift breaks the roles the way an administrator might, so that each
// bootstrap has something to repair.
const drift = `ALTER ROLE app_rw BYPASSRLS CONNECTION LIMIT 7;
ALTER ROLE app_audit CREATEDB;
ALTER ROLE fair_owner LOGIN;
ALTER ROLE app_engine RESET row_security;
REVOKE fair_owner FROM app_migrator;
REVOKE audit_definer FROM fair_owner;`

// recordingConn records the SQL sent to the server.
type recordingConn struct {
	*pgx.Conn
	sent []string
}

func (r *recordingConn) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	r.sent = append(r.sent, sql)
	return r.Conn.Exec(ctx, sql, args...)
}

// TestBootstrapParity (F-014 T-17, design §3.6): internal/dbbootstrap and
// scripts/db-bootstrap.sh leave the same roles, attributes, settings,
// memberships, password mechanism and database privileges, from the same
// drift; dbbootstrap sends SCRAM-SHA-256 verifiers, never the passwords,
// and the server stores the verifier sent; its passwords log in; it is
// idempotent; and its check refuses a role that may bypass RLS.
func TestBootstrapParity(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	t.Cleanup(func() { // leave the roles as setup made them for the rest of the run
		e.script("db-bootstrap.sh", bootstrapVars(e.db, e.secrets))
	})
	dbA, dbB := e.db+"_a", e.db+"_b"
	for _, db := range []string{dbA, dbB} {
		e.admin("postgres", "CREATE DATABASE "+db)
		t.Cleanup(func() { _ = e.psqlAs(nil, "postgres", fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", db)) })
	}

	// The script, from drift, on database A.
	e.admin("postgres", drift)
	scriptPw := map[string]string{}
	dir := t.TempDir()
	for _, r := range dbbootstrap.LoginRoles {
		p := filepath.Join(dir, r.Role)
		if err := os.WriteFile(p, []byte(randHex(24)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		scriptPw[r.Role] = p
	}
	e.script("db-bootstrap.sh", bootstrapVars(dbA, scriptPw))
	stateA := e.roleState(dbA)

	// Go, from the same drift, on database B.
	e.admin("postgres", drift)
	goPw := map[string]string{}
	for _, r := range dbbootstrap.LoginRoles {
		goPw[r.Role] = "go-" + randHex(20)
	}
	conn := connectAdmin(t, dbB)
	rec := &recordingConn{Conn: conn}
	if err := dbbootstrap.Run(ctx, rec, dbB, goPw); err != nil {
		t.Fatal(err)
	}
	stateB := e.roleState(dbB)
	if stateA != stateB {
		t.Fatalf("the Go bootstrap differs from the script:\nscript:\n%s\n\ngo:\n%s", stateA, stateB)
	}
	if !strings.Contains(stateB, "app_rw SCRAM-SHA-256$4096") || !strings.Contains(stateB, "app_rw super=f inherit=f createrole=f createdb=f login=t replication=f bypassrls=f connlimit=200") {
		t.Fatalf("unexpected state:\n%s", stateB)
	}

	// Verifiers, never passwords; the server stores the verifier sent.
	sent := strings.Join(rec.sent, "\n")
	for role, pw := range goPw {
		if strings.Contains(sent, pw) {
			t.Errorf("%s's password was sent to the server", role)
		}
		stored := e.adminQuery("SELECT rolpassword FROM pg_authid WHERE rolname = '" + role + "'")
		if !strings.HasPrefix(stored, "SCRAM-SHA-256$4096:") || !strings.Contains(sent, "'"+stored+"'") {
			t.Errorf("%s: the stored verifier is not the one sent", role)
		}
	}
	// The passwords log in; the script's no longer do.
	for role, pw := range goPw {
		if role == "app_migrator" || role == "app_rw" || role == "app_posture" {
			if err := loginAs(dbB, role, pw); err != nil {
				t.Errorf("%s with its password: %v", role, err)
			}
		}
	}
	old, _ := os.ReadFile(scriptPw["app_rw"]) // #nosec G304 -- the test's file
	if loginAs(dbB, "app_rw", strings.TrimSpace(string(old))) == nil {
		t.Error("app_rw still logs in with the previous password")
	}

	// Idempotent.
	if err := dbbootstrap.Run(ctx, conn, dbB, goPw); err != nil {
		t.Fatal(err)
	}
	if again := e.roleState(dbB); again != stateB {
		t.Fatalf("a second run changed the roles:\n%s\n\n%s", stateB, again)
	}

	// The check refuses drift the bootstrap would repair.
	e.admin("postgres", "ALTER ROLE app_rw BYPASSRLS")
	if err := dbbootstrap.Check(ctx, conn); err == nil || !strings.Contains(err.Error(), "app_rw may bypass row-level security") {
		t.Fatalf("check: %v", err)
	}
	if err := dbbootstrap.Run(ctx, conn, dbB, goPw); err != nil {
		t.Fatal(err)
	}
	// And a login role owning a table.
	e.admin(dbB, "CREATE TABLE public.owned_by_app (x int); ALTER TABLE public.owned_by_app OWNER TO app_rw")
	if err := dbbootstrap.Check(ctx, conn); err == nil || !strings.Contains(err.Error(), "app_rw: relation owned_by_app") {
		t.Fatalf("check of an owned table: %v", err)
	}
}

// TestInstallMACKey: the first posture row-MAC key is generated in Go and
// installed once (design §10 item 13).
func TestInstallMACKey(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := os.ReadFile(e.secrets["app_migrator"]) // #nosec G304 -- the test's file
	cfg.Database, cfg.User, cfg.Password = e.db, "app_migrator", strings.TrimSpace(string(pw))
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	id, created, err := dbbootstrap.InstallMACKey(ctx, conn, time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC))
	if err != nil || !created || id != "mac-20261127T120000Z" {
		t.Fatalf("first: %q %v %v", id, created, err)
	}
	again, created, err := dbbootstrap.InstallMACKey(ctx, conn, time.Now())
	if err != nil || created || again != id {
		t.Fatalf("second: %q %v %v", again, created, err)
	}
	if n := e.adminQuery("SELECT count(*) || ' ' || min(octet_length(secret)) FROM posture.mac_key"); n != "1 32" {
		t.Fatalf("mac keys: %s", n)
	}
	if got, err := e.as("app_posture", "SELECT posture.mac_key_active()"); err != nil || got != id {
		t.Fatalf("active key %q %v", got, err)
	}
}

func bootstrapVars(db string, files map[string]string) map[string]string {
	return map[string]string{
		"PGDATABASE":                   db,
		"FAIR_MIGRATOR_PASSWORD_FILE":  files["app_migrator"],
		"FAIR_RW_PASSWORD_FILE":        files["app_rw"],
		"FAIR_ENGINE_PASSWORD_FILE":    files["app_engine"],
		"FAIR_POSTURE_PASSWORD_FILE":   files["app_posture"],
		"FAIR_GATEWAY_PASSWORD_FILE":   files["app_gateway"],
		"FAIR_AUDIT_PASSWORD_FILE":     files["app_audit"],
		"FAIR_NOTIFY_PASSWORD_FILE":    files["app_notify"],
		"FAIR_INTEGRATE_PASSWORD_FILE": files["app_integrate"],
	}
}

func connectAdmin(t *testing.T, db string) *pgx.Conn {
	t.Helper()
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Database = db
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

func loginAs(db, role, password string) error {
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return err
	}
	cfg.Database, cfg.User, cfg.Password = db, role, password
	c, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		return err
	}
	return c.Close(context.Background())
}
