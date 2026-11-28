// Package dbbootstrap creates and re-asserts the platform's database roles
// from Go (F-014 T-17, design §3.6): db/bootstrap/0001_roles.sql, the
// script scripts/db-bootstrap.sh runs through psql, run over the
// administrator's connection with each role's password replaced by a
// SCRAM-SHA-256 verifier computed here. The password never reaches the
// server, its statement log or pg_stat_statements; only the verifier does,
// and PostgreSQL stores a verifier as given. Then every platform role is
// checked: not a superuser, no BYPASSRLS, and no login role owning a
// table. TestBootstrapParity holds this and the script equal.
//
// The posture row-MAC key (InstallMACKey) is generated here too, in Go
// from the FIPS module's random source, replacing the README's
// database-side gen_random_bytes (design §10 item 13).
package dbbootstrap

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rformer/fair-app/db/bootstrap"
)

// LoginRoles are the platform's login roles, in 0001_roles.sql's order,
// each with the psql variable that carries its password.
var LoginRoles = []struct{ Role, Var string }{
	{"app_migrator", "migrator_password"},
	{"app_rw", "rw_password"},
	{"app_engine", "engine_password"},
	{"app_posture", "posture_password"},
	{"app_gateway", "gateway_password"},
	{"app_audit", "audit_password"},
	{"app_notify", "notify_password"},
	{"app_integrate", "integrate_password"},
}

// NoLoginRoles are the owner and definer roles 0001_roles.sql creates.
var NoLoginRoles = []string{"fair_owner", "authz_definer", "posture_definer", "rollup_definer", "bu_guard_definer", "audit_definer",
	"risk_definer", "estimate_definer", "analysis_definer", "register_definer", "acceptance_definer", "notify_definer", "report_definer",
	"integration_definer", "framework_definer", "install_definer"}

// Roles returns every platform role name.
func Roles() []string {
	out := slices.Clone(NoLoginRoles)
	for _, r := range LoginRoles {
		out = append(out, r.Role)
	}
	return out
}

// SCRAM parameters: PostgreSQL's defaults (scram_iterations 4096, a 16-byte
// salt), so the verifiers are those the server would compute.
const (
	ScramIterations = 4096
	scramSaltLen    = 16
)

// Conn is what the bootstrap needs of the administrator's connection
// (*pgx.Conn, a pgx.Tx or a pool). An Exec without arguments runs over the
// simple protocol, so the script runs as one implicit transaction.
type Conn interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// passwordRE is what a role password may hold: printable ASCII without
// spaces (SASLprep leaves it unchanged, so the verifier is the server's),
// 16 to 1024 characters. fairctl's passwords are base64url.
var passwordRE = regexp.MustCompile(`^[\x21-\x7e]{16,}$`)

// Verifier computes the SCRAM-SHA-256 verifier PostgreSQL stores for a
// password (RFC 5802, RFC 7677): SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>.
func Verifier(password string, salt []byte, iterations int) (string, error) {
	if !passwordRE.MatchString(password) || len(password) > 1024 {
		return "", errors.New("dbbootstrap: a role password is 16 to 1024 printable ASCII characters without spaces")
	}
	if len(salt) < scramSaltLen || iterations < ScramIterations {
		return "", errors.New("dbbootstrap: a SCRAM salt is at least 16 bytes and 4096 iterations")
	}
	stored, server, err := scramKeys(password, salt, iterations)
	if err != nil {
		return "", err
	}
	enc := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iterations, enc(salt), enc(stored), enc(server)), nil
}

// scramKeys derives StoredKey and ServerKey (RFC 5802 §3).
func scramKeys(password string, salt []byte, iterations int) (stored, server []byte, err error) {
	salted, err := pbkdf2.Key(sha256.New, password, salt, iterations, sha256.Size)
	if err != nil {
		return nil, nil, err
	}
	clientKey := mac(salted, "Client Key")
	st := sha256.Sum256(clientKey)
	return st[:], mac(salted, "Server Key"), nil
}

func mac(key []byte, msg string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(msg))
	return h.Sum(nil)
}

// NewVerifier is Verifier with a fresh salt from the FIPS module.
func NewVerifier(password string) (string, error) {
	salt := make([]byte, scramSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return Verifier(password, salt, ScramIterations)
}

// Script returns 0001_roles.sql rendered for database with each login
// role's verifier in place of its password (passwords by role name; every
// login role needs one).
func Script(database string, passwords map[string]string) (string, error) {
	if database == "" {
		return "", errors.New("dbbootstrap: the target database is required")
	}
	vars := map[string]string{"dbname": database}
	for _, r := range LoginRoles {
		pw, ok := passwords[r.Role]
		if !ok {
			return "", fmt.Errorf("dbbootstrap: no password for %s", r.Role)
		}
		v, err := NewVerifier(strings.TrimRight(pw, "\r\n")) // as the script's read_secret
		if err != nil {
			return "", fmt.Errorf("dbbootstrap: %s: %w", r.Role, err)
		}
		vars[r.Var] = v
	}
	for role := range passwords {
		if !slices.ContainsFunc(LoginRoles, func(r struct{ Role, Var string }) bool { return r.Role == role }) {
			return "", fmt.Errorf("dbbootstrap: %s is not a platform login role", role)
		}
	}
	sql, used, err := Render(bootstrap.Roles, vars)
	if err != nil {
		return "", err
	}
	for name := range vars {
		if !used[name] {
			return "", fmt.Errorf("dbbootstrap: 0001_roles.sql does not use %s", name)
		}
	}
	return sql, nil
}

// Run creates and re-asserts the platform's roles on the administrator's
// connection to database, as scripts/db-bootstrap.sh does, then checks them.
// Idempotent: run it again at every upgrade (design §3.10).
func Run(ctx context.Context, conn Conn, database string, passwords map[string]string) error {
	sql, err := Script(database, passwords)
	if err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, sql); err != nil {
		return fmt.Errorf("dbbootstrap: %w", redact(err))
	}
	return Check(ctx, conn)
}

// redact drops the statement text a server error may quote (it holds the
// verifiers): the code and message only.
func redact(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return fmt.Errorf("%s (SQLSTATE %s)", pe.Message, pe.Code)
	}
	return err
}

// Check verifies the platform's roles: each exists, none is a superuser or
// may bypass row-level security, create roles or databases or replicate;
// only the login roles log in; and no login role owns a relation, a schema
// or a function (the platform's objects belong to fair_owner and the
// definers).
func Check(ctx context.Context, conn Conn) error {
	rows, err := conn.Query(ctx, `SELECT rolname, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication, rolcanlogin
		FROM pg_catalog.pg_roles WHERE rolname = ANY($1)`, Roles())
	if err != nil {
		return fmt.Errorf("dbbootstrap: check: %w", err)
	}
	type attrs struct{ super, bypass, createRole, createDB, repl, login bool }
	got := map[string]attrs{}
	for rows.Next() {
		var name string
		var a attrs
		if err := rows.Scan(&name, &a.super, &a.bypass, &a.createRole, &a.createDB, &a.repl, &a.login); err != nil {
			rows.Close()
			return err
		}
		got[name] = a
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var errs []error
	login := map[string]bool{}
	for _, r := range LoginRoles {
		login[r.Role] = true
	}
	for _, name := range Roles() {
		a, ok := got[name]
		switch {
		case !ok:
			errs = append(errs, fmt.Errorf("role %s is missing", name))
			continue
		case a.super:
			errs = append(errs, fmt.Errorf("role %s is a superuser", name))
		case a.bypass:
			errs = append(errs, fmt.Errorf("role %s may bypass row-level security", name))
		case a.createRole || a.createDB || a.repl:
			errs = append(errs, fmt.Errorf("role %s may create roles or databases or replicate", name))
		}
		if a.login != login[name] {
			errs = append(errs, fmt.Errorf("role %s: login %t, want %t", name, a.login, login[name]))
		}
	}
	var owned []string
	rows, err = conn.Query(ctx, `SELECT r.rolname || ': ' || o.kind || ' ' || o.name FROM (
			SELECT relowner AS owner, 'relation' AS kind, oid::regclass::text AS name FROM pg_catalog.pg_class
			UNION ALL SELECT nspowner, 'schema', nspname::text FROM pg_catalog.pg_namespace
			UNION ALL SELECT proowner, 'function', oid::regprocedure::text FROM pg_catalog.pg_proc
		) o JOIN pg_catalog.pg_roles r ON r.oid = o.owner WHERE r.rolname = ANY($1) ORDER BY 1 LIMIT 20`, loginNames())
	if err != nil {
		return fmt.Errorf("dbbootstrap: check: %w", err)
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return err
		}
		owned = append(owned, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(owned) > 0 {
		errs = append(errs, fmt.Errorf("login roles own objects: %s", strings.Join(owned, ", ")))
	}
	if len(errs) > 0 {
		return fmt.Errorf("dbbootstrap: %w", errors.Join(errs...))
	}
	return nil
}

func loginNames() []string {
	out := make([]string, len(LoginRoles))
	for i, r := range LoginRoles {
		out[i] = r.Role
	}
	return out
}

// MACKeyLen is the posture row-MAC key's length in bytes (posture.mac_key
// requires at least 32).
const MACKeyLen = 32

// InstallMACKey installs the first posture row-MAC key (F-015 T-09) on a
// connection as app_migrator, after the migrations: a key from the FIPS
// module's random source, passed to posture.add_mac_key as fair_owner. It
// is idempotent: when a key is already active (posture.mac_key_active(),
// read as its owner posture_definer) nothing is generated and that key's
// id is returned with created false. The key goes to the server as a bound
// parameter over the verified TLS connection; it is never printed.
func InstallMACKey(ctx context.Context, conn *pgx.Conn, now time.Time) (id string, created bool, err error) {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE posture_definer"); err != nil {
		return "", false, fmt.Errorf("dbbootstrap: MAC key: %w", redact(err))
	}
	var active *string
	if err := tx.QueryRow(ctx, "SELECT posture.mac_key_active()").Scan(&active); err != nil {
		return "", false, fmt.Errorf("dbbootstrap: MAC key: %w", redact(err))
	}
	if active != nil {
		return *active, false, tx.Commit(ctx)
	}
	key := make([]byte, MACKeyLen)
	if _, err := rand.Read(key); err != nil {
		return "", false, err
	}
	defer clear(key)
	id = "mac-" + now.UTC().Format("20060102T150405Z")
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE fair_owner"); err != nil {
		return "", false, fmt.Errorf("dbbootstrap: MAC key: %w", redact(err))
	}
	if _, err := tx.Exec(ctx, "SELECT posture.add_mac_key($1, $2)", id, key); err != nil {
		return "", false, fmt.Errorf("dbbootstrap: MAC key: %w", redact(err))
	}
	if err := tx.Commit(ctx); err != nil {
		return "", false, err
	}
	return id, true, nil
}
