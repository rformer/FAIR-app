package preflight

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rformer/fair-app/internal/config"
	"github.com/rformer/fair-app/internal/dbbootstrap"
	"github.com/rformer/fair-app/internal/scanner"
	"github.com/rformer/fair-app/internal/scanner/checks"
)

// MinPostgresVersion is the oldest PostgreSQL the platform supports
// (server_version_num).
const MinPostgresVersion = 160000

func (p PostgresDependency) addr() string {
	port := p.Port
	if port == 0 {
		port = 5432
	}
	return net.JoinHostPort(p.Host, strconv.Itoa(port))
}

// pgGate: a bundled database before install, or one without a connection.
func pgGate(c Check, in Input) (scanner.Result, bool, error) {
	if in.Deps == nil {
		return scanner.Result{}, true, errNoDeps
	}
	p := in.Deps.Postgres
	return bundledGate(c, in, p.Bundled, p.Host != "", "postgres/bundled", "PostgreSQL")
}

// pgConnect opens the administrator's session over verified TLS 1.2+ (the
// decisions' CA, the host name checked: verify-full), read only
// (default_transaction_read_only), with nothing taken from the
// environment's libpq variables.
func pgConnect(ctx context.Context, d *Dependencies) (*pgx.Conn, error) {
	p := d.Postgres
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return nil, err
	}
	pw, err := config.ReadSecretFile(p.AdminPasswordFile)
	if err != nil {
		return nil, fmt.Errorf("the administrator's password file: %w", err)
	}
	pool, err := caPool(p.CAFile)
	if err != nil {
		return nil, fmt.Errorf("the PostgreSQL CA: %w", err)
	}
	port := p.Port
	if port == 0 {
		port = 5432
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User, cfg.Password = p.Host, uint16(port), p.Database, p.AdminUser, pw // #nosec G115 -- a port, checked by the decisions
	cfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: p.Host}
	cfg.Fallbacks = nil
	cfg.RuntimeParams = map[string]string{"application_name": "fairctl-preflight", "default_transaction_read_only": "on"}
	cfg.ConnectTimeout = 10 * time.Second
	cfg.KerberosSrvName, cfg.KerberosSpn = "", ""
	cfg.ValidateConnect, cfg.AfterConnect = nil, nil
	if d.Dial != nil {
		cfg.DialFunc = func(ctx context.Context, _, addr string) (net.Conn, error) { return d.Dial(ctx, addr) }
	}
	return pgx.ConnectConfig(ctx, cfg)
}

// pgError is a connection or query error without anything a server might
// quote: the SQLSTATE and message.
func pgError(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return fmt.Sprintf("%s (SQLSTATE %s)", pe.Message, pe.Code)
	}
	var cv *tls.CertificateVerificationError
	if errors.As(err, &cv) {
		return "the certificate does not verify: " + cv.Err.Error()
	}
	return err.Error()
}

// connectFailed is the finding of a check that could not open the verified
// session.
func connectFailed(c Check, d *Dependencies, err error) scanner.Finding {
	return finding(c, "high", "postgres/"+d.Postgres.addr(), map[string]any{"endpoint": d.Postgres.addr(),
		"problems": []string{"no verified TLS session: " + pgError(err)}})
}

// --- postgres_version --------------------------------------------------------

func runPostgresVersion(ctx context.Context, in Input) (scanner.Result, error) {
	c := postgresVersionCheck
	res, done, err := pgGate(c, in)
	if done || err != nil {
		return res, err
	}
	conn, err := pgConnect(ctx, in.Deps)
	if err != nil {
		res.Findings = append(res.Findings, connectFailed(c, in.Deps, err))
		return res, nil
	}
	defer func() { _ = conn.Close(context.Background()) }()
	var num int
	var version string
	if err := conn.QueryRow(ctx, "SELECT current_setting('server_version_num')::int, current_setting('server_version')").Scan(&num, &version); err != nil {
		return res, errors.New(pgError(err))
	}
	subject := "postgres/" + in.Deps.Postgres.addr()
	detail := map[string]any{"version": version, "server_version_num": num, "minimum": "16"}
	if num < MinPostgresVersion {
		detail["problem"] = "older than PostgreSQL 16"
		res.Findings = append(res.Findings, finding(c, "high", subject, detail))
	} else {
		res.Observations = append(res.Observations, observation(c, subject, "verified", detail))
	}
	return res, nil
}

// --- postgres_tls ------------------------------------------------------------

// pgStartTLS opens addr and sends PostgreSQL's SSLRequest; the answer 'S'
// leaves the connection where the TLS handshake begins.
func pgStartTLS(ctx context.Context, d *Dependencies, addr string) (net.Conn, byte, error) {
	conn, err := d.dial(ctx, addr)
	if err != nil {
		return nil, 0, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	req := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 8), 80877103)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	b := make([]byte, 1)
	if _, err := io.ReadFull(conn, b); err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, b[0], nil
}

// pgPlaintext asks, without TLS and without a password, to start a session
// for a role that does not exist: an authentication request ('R') means the
// server accepts unencrypted connections; SQLSTATE 28000 (pg_hba.conf: "no
// encryption") means it refuses them. known is false when the answer says
// neither.
func pgPlaintext(ctx context.Context, d *Dependencies, addr, database string) (accepted, known bool) {
	conn, err := d.dial(ctx, addr)
	if err != nil {
		return false, false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	body := binary.BigEndian.AppendUint32(nil, 196608) // protocol 3.0
	for _, kv := range []string{"user", "fair_preflight_probe", "database", database} {
		body = append(append(body, kv...), 0)
	}
	body = append(body, 0)
	msg := binary.BigEndian.AppendUint32(nil, uint32(len(body)+4)) // #nosec G115 -- a short message
	if _, err := conn.Write(append(msg, body...)); err != nil {
		return false, false
	}
	for range 4 { // notices may come first
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return false, false
		}
		n := int(binary.BigEndian.Uint32(hdr[1:5])) - 4
		if n < 0 || n > 1<<16 {
			return false, false
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return false, false
		}
		switch hdr[0] {
		case 'R':
			return true, true
		case 'E':
			for _, f := range strings.Split(string(payload), "\x00") {
				if strings.HasPrefix(f, "C") {
					return false, f[1:] == "28000"
				}
			}
			return false, false
		}
	}
	return false, false
}

// runPostgresTLS: the server answers SSLRequest with TLS (never plaintext
// only); tls_endpoints' probe through that preamble (TLS 1.2+, refused
// 1.0/1.1 and non-approved suites, the certificate's expiry); a session
// verified against the decisions' CA and host name; no session without
// TLS (pg_hba.conf refuses it).
func runPostgresTLS(ctx context.Context, in Input) (scanner.Result, error) {
	c := postgresTLSCheck
	res, done, err := pgGate(c, in)
	if done || err != nil {
		return res, err
	}
	d := in.Deps
	addr := d.Postgres.addr()
	var ps problems
	detail := map[string]any{"endpoint": addr}
	conn, answer, err := pgStartTLS(ctx, d, addr)
	switch {
	case err != nil:
		ps.add("high", "unreachable: "+err.Error())
	case answer != 'S':
		_ = conn.Close()
		ps.add("high", "plaintext (not TLS)")
	default:
		_ = conn.Close()
		probe := checks.ProbeTLS(ctx, checks.Config{Now: in.Now, Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			conn, answer, err := pgStartTLS(ctx, d, addr)
			if err == nil && answer != 'S' {
				_ = conn.Close()
				return nil, errors.New("the server refused TLS")
			}
			return conn, err
		}}, addr, d.Postgres.Host)
		for _, p := range probe.Problems {
			ps.add(probe.Severity, p)
		}
		if probe.Version != "" {
			detail["negotiated"] = probe.Version + " " + probe.Suite
		}
		if !probe.NotAfter.IsZero() {
			detail["certificate_not_after"] = probe.NotAfter.UTC().Format(time.RFC3339)
		}
		if s, err := pgConnect(ctx, d); err != nil {
			ps.add("high", "no verified TLS session: "+pgError(err))
		} else {
			var version, cipher string
			if s.QueryRow(ctx, "SELECT coalesce(version, ''), coalesce(cipher, '') FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()").Scan(&version, &cipher) == nil {
				detail["session"] = version + " " + cipher
			}
			_ = s.Close(context.Background())
		}
		if accepted, known := pgPlaintext(ctx, d, addr, d.Postgres.Database); accepted {
			ps.add("high", "accepts connections without TLS")
		} else if !known {
			detail["plaintext_refusal"] = "not confirmed"
		}
	}
	subject := "postgres/" + addr
	if len(ps.list) > 0 {
		sort.Strings(ps.list)
		detail["problems"] = ps.list
		res.Findings = append(res.Findings, finding(c, ps.severity, subject, detail))
	} else {
		res.Observations = append(res.Observations, observation(c, subject, "verified", detail))
	}
	return res, nil
}

// --- postgres_fips -----------------------------------------------------------

// runPostgresFIPS: OpenSSL refuses MD5 in FIPS mode, and PostgreSQL 14 and
// later compute md5() (and pgcrypto's digest) through OpenSSL, so md5()
// failing with "could not compute" shows the server's cryptography is in
// FIPS mode; it succeeding shows it is not. Read only: no extension is
// created. A profile that requires FIPS (FedRAMP- or CMMC-derived, or
// unknown) refuses a server not in FIPS mode unless the decisions attest
// it (attestations.postgres_fips, for managed services).
func runPostgresFIPS(ctx context.Context, in Input) (scanner.Result, error) {
	c := postgresFIPSCheck
	res, done, err := pgGate(c, in)
	if done || err != nil {
		return res, err
	}
	conn, err := pgConnect(ctx, in.Deps)
	if err != nil {
		res.Findings = append(res.Findings, connectFailed(c, in.Deps, err))
		return res, nil
	}
	defer func() { _ = conn.Close(context.Background()) }()
	detail := map[string]any{}
	var lib string
	if conn.QueryRow(ctx, "SELECT current_setting('ssl_library', true)").Scan(&lib) == nil {
		detail["ssl_library"] = lib
	}
	refused, why := md5Refused(ctx, conn, "SELECT pg_catalog.md5('fair-preflight')")
	if why != "" {
		return res, errors.New(why)
	}
	var nsp string
	if conn.QueryRow(ctx, "SELECT n.nspname FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'pgcrypto'").Scan(&nsp) == nil {
		r, why := md5Refused(ctx, conn, "SELECT "+pgx.Identifier{nsp, "digest"}.Sanitize()+"('fair-preflight', 'md5')")
		if why != "" {
			return res, errors.New(why)
		}
		refused = refused && r
		detail["pgcrypto"] = true
	}
	detail["fips_mode"] = refused
	required := Context{Profile: in.Profile}.fipsProfile()
	detail["required_by_profile"] = required
	subject := "postgres/" + in.Deps.Postgres.addr()
	switch {
	case refused:
		res.Observations = append(res.Observations, observation(c, subject, "verified", detail))
	case in.Deps.PostgresFIPS != "":
		detail["reason"] = in.Deps.PostgresFIPS
		res.Observations = append(res.Observations, observation(c, subject, "attested", detail))
	case required:
		detail["problem"] = "MD5 is computed: the server's cryptography is not in FIPS mode"
		res.Findings = append(res.Findings, finding(c, "high", subject, detail))
	default:
		res.Observations = append(res.Observations, observation(c, subject, "verified", detail))
	}
	return res, nil
}

// md5Refused runs an MD5 query: refused when the server could not compute
// it (OpenSSL in FIPS mode). why explains an answer that is neither.
func md5Refused(ctx context.Context, conn *pgx.Conn, query string) (refused bool, why string) {
	var out string
	err := conn.QueryRow(ctx, query).Scan(&out)
	if err == nil {
		return false, ""
	}
	if fipsRefusal(err) {
		return true, ""
	}
	return false, "MD5 could not be tested: " + pgError(err)
}

// fipsRefusal reports whether a server error is MD5 refused by OpenSSL in
// FIPS mode: md5() answers "could not compute ... hash"; pgcrypto's
// digest() answers SQLSTATE 22023 'Cannot use "md5": Cipher cannot be
// initialized' (seen on the bundled image).
func fipsRefusal(err error) bool {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) {
		return false
	}
	msg := strings.ToLower(pe.Message)
	switch {
	case strings.Contains(msg, "could not compute"), strings.Contains(msg, "fips"):
		return true
	case pe.Code == "22023" && strings.Contains(msg, "cannot be initialized"):
		return true
	}
	return false
}

// --- postgres_roles ----------------------------------------------------------

// Role problems (dbbootstrap.Check's rules, by finding).
const (
	problemSuperuser  = "superuser"
	problemBypassRLS  = "bypasses row-level security (BYPASSRLS)" // #nosec G101 -- a problem text, not a credential
	problemPrivileged = "may create roles or databases or replicate"
)

type roleAttrs struct{ super, bypass, createRole, createDB, repl, login bool }

// roleProblems applies dbbootstrap.Check's rules to the platform roles
// present: none a superuser, none bypassing row-level security, none able
// to create roles or databases or replicate, only the login roles log in,
// and no login role owns a relation, schema or function.
func roleProblems(got map[string]roleAttrs, owned map[string][]string) (bad map[string][]string, missing []string) {
	login := map[string]bool{}
	for _, r := range dbbootstrap.LoginRoles {
		login[r.Role] = true
	}
	bad = map[string][]string{}
	for _, name := range dbbootstrap.Roles() {
		a, ok := got[name]
		if !ok {
			missing = append(missing, name)
			continue
		}
		var ps []string
		if a.super {
			ps = append(ps, problemSuperuser)
		}
		if a.bypass {
			ps = append(ps, problemBypassRLS)
		}
		if a.createRole || a.createDB || a.repl {
			ps = append(ps, problemPrivileged)
		}
		if a.login != login[name] {
			ps = append(ps, fmt.Sprintf("login %t, want %t", a.login, login[name]))
		}
		if o := owned[name]; len(o) > 0 {
			ps = append(ps, "owns "+strings.Join(o, ", "))
		}
		if len(ps) > 0 {
			bad[name] = ps
		}
	}
	return bad, missing
}

// runPostgresRoles: the platform's roles (db/bootstrap/0001_roles.sql) by
// dbbootstrap.Check's rules. Before install fairctl creates them (missing
// roles are not assessed); an upgrade requires them. The administrative
// role must be able to create them (CREATEROLE or superuser; an
// observation records which).
func runPostgresRoles(ctx context.Context, in Input) (scanner.Result, error) {
	c := postgresRolesCheck
	res, done, err := pgGate(c, in)
	if done || err != nil {
		return res, err
	}
	conn, err := pgConnect(ctx, in.Deps)
	if err != nil {
		res.Findings = append(res.Findings, connectFailed(c, in.Deps, err))
		return res, nil
	}
	defer func() { _ = conn.Close(context.Background()) }()
	got := map[string]roleAttrs{}
	rows, err := conn.Query(ctx, `SELECT rolname, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication, rolcanlogin
		FROM pg_catalog.pg_roles WHERE rolname = ANY($1)`, dbbootstrap.Roles())
	if err != nil {
		return res, errors.New(pgError(err))
	}
	for rows.Next() {
		var name string
		var a roleAttrs
		if err := rows.Scan(&name, &a.super, &a.bypass, &a.createRole, &a.createDB, &a.repl, &a.login); err != nil {
			rows.Close()
			return res, err
		}
		got[name] = a
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, errors.New(pgError(err))
	}
	var logins []string
	for _, r := range dbbootstrap.LoginRoles {
		logins = append(logins, r.Role)
	}
	owned := map[string][]string{}
	rows, err = conn.Query(ctx, `SELECT r.rolname, o.kind || ' ' || o.name FROM (
			SELECT relowner AS owner, 'relation' AS kind, oid::regclass::text AS name FROM pg_catalog.pg_class
			UNION ALL SELECT nspowner, 'schema', nspname::text FROM pg_catalog.pg_namespace
			UNION ALL SELECT proowner, 'function', oid::regprocedure::text FROM pg_catalog.pg_proc
		) o JOIN pg_catalog.pg_roles r ON r.oid = o.owner WHERE r.rolname = ANY($1) ORDER BY 1, 2 LIMIT 100`, logins)
	if err != nil {
		return res, errors.New(pgError(err))
	}
	for rows.Next() {
		var role, what string
		if err := rows.Scan(&role, &what); err != nil {
			rows.Close()
			return res, err
		}
		if len(owned[role]) < 5 {
			owned[role] = append(owned[role], what)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, errors.New(pgError(err))
	}
	bad, missing := roleProblems(got, owned)
	names := make([]string, 0, len(bad))
	for n := range bad {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		sev := "high"
		if !slices.Contains(bad[n], problemSuperuser) && !slices.Contains(bad[n], problemBypassRLS) && !slices.Contains(bad[n], problemPrivileged) &&
			!slices.ContainsFunc(bad[n], func(p string) bool { return strings.HasPrefix(p, "owns ") }) {
			sev = "medium" // login attribute only
		}
		res.Findings = append(res.Findings, finding(c, sev, "role/"+n, map[string]any{"role": n, "problems": bad[n]}))
	}
	switch {
	case len(missing) > 0 && in.installing():
		res.Findings = append(res.Findings, pending(c, "roles/platform", NotAssessedProvisioned, map[string]any{"missing": missing}))
	case len(missing) > 0:
		res.Findings = append(res.Findings, finding(c, "high", "roles/platform", map[string]any{"missing": missing, "problems": []string{"platform roles are missing"}}))
	case len(bad) == 0:
		res.Observations = append(res.Observations, observation(c, "roles/platform", "verified", map[string]any{"roles": len(got)}))
	}
	var admin string
	var super, createRole bool
	if err := conn.QueryRow(ctx, "SELECT rolname, rolsuper, rolcreaterole FROM pg_catalog.pg_roles WHERE rolname = current_user").Scan(&admin, &super, &createRole); err != nil {
		return res, errors.New(pgError(err))
	}
	ad := map[string]any{"role": admin, "superuser": super, "createrole": createRole}
	if super || createRole {
		res.Observations = append(res.Observations, observation(c, "role/"+admin, "verified", ad))
	} else {
		ad["problems"] = []string{"the administrative role cannot create the platform's roles (CREATEROLE)"}
		res.Findings = append(res.Findings, finding(c, "high", "role/"+admin, ad))
	}
	return res, nil
}
