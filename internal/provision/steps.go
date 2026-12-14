package provision

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nkeys"

	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/dbbootstrap"
	"github.com/rformer/fair-app/internal/preflight"
)

// --- step 5: the database roles -------------------------------------------

// DBDialer connects to PostgreSQL as its administrator (Env.DB; nil: pgx),
// TLS verify-full against ca with serverName.
type DBDialer func(ctx context.Context, addr, user, password, database string, ca []byte, serverName string) (dbbootstrap.Conn, func(), error)

func pgxDial(ctx context.Context, addr, user, password, database string, ca []byte, serverName string) (dbbootstrap.Conn, func(), error) {
	cfg, err := connConfig(addr, user, password, database, ca, serverName)
	if err != nil {
		return nil, nil, err
	}
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("provision: connecting to PostgreSQL as %s: %w", user, err)
	}
	return c, func() { _ = c.Close(context.WithoutCancel(ctx)) }, nil
}

// connConfig is a connection with TLS 1.2 or later verified against ca
// with serverName, no fallbacks.
func connConfig(addr, user, password, database string, ca []byte, serverName string) (*pgx.ConnConfig, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		return nil, err
	}
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("provision: the database CA holds no certificate")
	}
	cfg.Host, cfg.Port, cfg.User, cfg.Password, cfg.Database = host, uint16(p), user, password, database // #nosec G115 -- a parsed port
	cfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: serverName}
	cfg.Fallbacks = nil
	return cfg, nil
}

// Database is install step 5's body (design §3.6): the platform's roles
// asserted with SCRAM verifiers of the delivered passwords (T-17's
// dbbootstrap), over the administrator's connection: the bundled
// PostgreSQL's superuser through a port-forward, or the brought database's
// administrator from the decisions.
func (e *Env) Database(ctx context.Context) error {
	return func() error {
		conn, database, closeConn, err := e.AdminConn(ctx)
		if err != nil {
			return err
		}
		defer closeConn()
		pws, err := credentials.RolePasswords(ctx, credentials.Stores{Secrets: e.Cluster, KV: e.KV})
		if err != nil {
			return err
		}
		if err := dbbootstrap.Run(ctx, conn, database, pws); err != nil {
			return err
		}
		e.fact("database roles", "asserted for database "+database+" (SCRAM-SHA-256 verifiers; no superuser, no BYPASSRLS, no login role owns objects)")
		return nil
	}()
}

// AdminConn connects as the database's administrator (the bundled
// PostgreSQL's superuser through a port-forward, or the brought database's
// administrator from the decisions), TLS verify-full; close releases the
// connection and the forward. A restore's checks run over it (F-014 T-26).
func (e *Env) AdminConn(ctx context.Context) (conn dbbootstrap.Conn, database string, closeConn func(), err error) {
	if err := e.check(); err != nil {
		return nil, "", nil, err
	}
	if err := e.openBao(ctx); err != nil {
		return nil, "", nil, err
	}
	dial := e.DB
	if dial == nil {
		dial = pgxDial
	}
	pg := e.Decisions.Dependencies.Postgres
	var addr, user, password, server string
	var ca []byte
	stop := func() {}
	if pg.Bundled {
		if err := e.waitReady(ctx, "postgresql.cnpg.io/v1", "Cluster", credentials.NSData, "fair-db"); err != nil {
			return nil, "", nil, err
		}
		a, st, err := e.Cluster.Forward(ctx, credentials.NSData, "fair-db-rw", 5432)
		if err != nil {
			return nil, "", nil, err
		}
		stop = st
		su, err := e.entry(ctx, credentials.NSData, "fair-db-superuser")
		if err != nil {
			stop()
			return nil, "", nil, err
		}
		if ca, err = secretData(ctx, e.Cluster, credentials.NSData, "fair-db-server-ca", "ca.crt"); err != nil {
			stop()
			return nil, "", nil, err
		}
		addr, user, password, database, server = a, string(su["username"]), string(su["password"]), "fair", "localhost"
	} else {
		pw, err := readDecisionFile(e.Decisions, pg.AdminPasswordFile)
		if err != nil {
			return nil, "", nil, err
		}
		if ca, err = readDecisionFile(e.Decisions, pg.CAFile); err != nil {
			return nil, "", nil, err
		}
		port := pg.Port
		if port == 0 {
			port = 5432
		}
		addr, user, password, database, server = net.JoinHostPort(pg.Host, strconv.Itoa(port)), pg.AdminUser, trim(pw), pg.Database, pg.Host
	}
	c, closeC, err := dial(ctx, addr, user, password, database, ca, server)
	if err != nil {
		stop()
		return nil, "", nil, err
	}
	return c, database, func() { closeC(); stop() }, nil
}

// MigratorConn connects as app_migrator once step 5 has asserted the roles
// (installrun.Database: steps 8 to 10 record through it): the bundled
// database through a port-forward kept open for the process, or the
// brought one. TLS verify-full.
func (e *Env) MigratorConn(ctx context.Context) (*pgx.Conn, error) {
	cfg, err := e.RoleConfig(ctx, "app_migrator")
	if err != nil {
		return nil, err
	}
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("provision: connecting to PostgreSQL as app_migrator: %w", err)
	}
	return c, nil
}

// RoleConfig is the connection of one of the platform's login roles (its
// delivered password; F-014 T-30 connects as app_audit too) to the bundled
// database through a port-forward kept open for the process, or to the
// brought one; TLS 1.2 or later, verify-full.
func (e *Env) RoleConfig(ctx context.Context, role string) (*pgx.ConnConfig, error) {
	if err := e.openBao(ctx); err != nil {
		return nil, err
	}
	pws, err := credentials.RolePasswords(ctx, credentials.Stores{Secrets: e.Cluster, KV: e.KV})
	if err != nil {
		return nil, err
	}
	if pws[role] == "" {
		return nil, fmt.Errorf("provision: no password is delivered for %s", role)
	}
	addr, database, server, ca, err := e.dbTarget(ctx)
	if err != nil {
		return nil, err
	}
	return connConfig(addr, role, pws[role], database, ca, server)
}

// dbTarget is where the platform's database is.
func (e *Env) dbTarget(ctx context.Context) (addr, database, server string, ca []byte, err error) {
	pg := e.Decisions.Dependencies.Postgres
	if pg.Bundled {
		a, _, err := e.Cluster.Forward(ctx, credentials.NSData, "fair-db-rw", 5432)
		if err != nil {
			return "", "", "", nil, err
		}
		if ca, err = secretData(ctx, e.Cluster, credentials.NSData, "fair-db-server-ca", "ca.crt"); err != nil {
			return "", "", "", nil, err
		}
		return a, "fair", "localhost", ca, nil
	}
	if ca, err = readDecisionFile(e.Decisions, pg.CAFile); err != nil {
		return "", "", "", nil, err
	}
	port := pg.Port
	if port == 0 {
		port = 5432
	}
	return net.JoinHostPort(pg.Host, strconv.Itoa(port)), pg.Database, pg.Host, ca, nil
}

// --- step 6: buckets and streams -------------------------------------------

// JetStream creates or updates a stream from its configuration (the
// server's JSON form, as fair-nats-streams holds it).
type JetStream interface {
	Ensure(ctx context.Context, config json.RawMessage) (name string, err error)
}

// NATSDialer connects to NATS over TLS with a credentials file's content
// (Env.NATS; nil: nats.go).
type NATSDialer func(ctx context.Context, url string, ca, creds []byte, serverName string) (JetStream, func(), error)

type realJS struct{ js jetstream.JetStream }

func (r realJS) Ensure(ctx context.Context, raw json.RawMessage) (string, error) {
	var cfg jetstream.StreamConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return "", fmt.Errorf("provision: a stream configuration: %w", err)
	}
	if _, err := r.js.CreateOrUpdateStream(ctx, cfg); err != nil {
		return cfg.Name, fmt.Errorf("provision: stream %s: %w", cfg.Name, err)
	}
	return cfg.Name, nil
}

func natsDial(_ context.Context, url string, ca, creds []byte, serverName string) (JetStream, func(), error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, nil, errors.New("provision: the NATS CA holds no certificate")
	}
	jwt, err := nkeys.ParseDecoratedJWT(creds)
	if err != nil {
		return nil, nil, errors.New("provision: unreadable NATS credentials")
	}
	kp, err := nkeys.ParseDecoratedNKey(creds)
	if err != nil {
		return nil, nil, errors.New("provision: unreadable NATS credentials")
	}
	nc, err := nats.Connect(url, nats.Secure(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: serverName}),
		nats.UserJWT(func() (string, error) { return jwt, nil }, kp.Sign), nats.Name("fairctl"), nats.Timeout(30*time.Second))
	if err != nil {
		return nil, nil, fmt.Errorf("provision: connecting to NATS: %w", err)
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, nil, err
	}
	return realJS{js}, nc.Close, nil
}

// Provision is install step 6's body (design §3.4, §3.6): the buckets
// (Object Lock for the audit store and the WORM copy, versioning for the
// report store; with the bundled store one account per bucket owning it)
// and every JetStream stream of fair-nats-streams.
func (e *Env) Provision(ctx context.Context) error {
	if err := e.check(); err != nil {
		return err
	}
	if err := e.openBao(ctx); err != nil {
		return err
	}
	if err := e.stores(ctx); err != nil {
		return err
	}
	return e.streams(ctx)
}

// streams creates or updates the release's JetStream streams.
func (e *Env) streams(ctx context.Context) error {
	cm := find(e.Release, "ConfigMap", credentials.NSPlatform, "fair-nats-streams")
	if cm == nil {
		return errors.New("provision: the release has no fair-nats-streams ConfigMap")
	}
	var cfgs []json.RawMessage
	if err := json.Unmarshal([]byte(str(cm, "data", "streams.json")), &cfgs); err != nil || len(cfgs) == 0 {
		return errors.New("provision: fair-nats-streams holds no stream")
	}
	dial := e.NATS
	if dial == nil {
		dial = natsDial
	}
	nt := e.Decisions.Dependencies.NATS
	var url, server string
	var ca, creds []byte
	if nt.Bundled {
		if err := e.waitReady(ctx, "apps/v1", "StatefulSet", credentials.NSPlatform, "nats"); err != nil {
			return err
		}
		addr, stop, err := e.Cluster.Forward(ctx, credentials.NSPlatform, "nats", 4222)
		if err != nil {
			return err
		}
		defer stop()
		if ca, err = secretData(ctx, e.Cluster, credentials.NSPlatform, "nats-tls", "ca.crt"); err != nil {
			return err
		}
		seed, err := secretData(ctx, e.Cluster, credentials.NSPlatform, "fair-nats-signing", "account.nk")
		if err != nil {
			return err
		}
		if creds, err = credentials.InstallerNATSCreds(seed, e.now(), time.Hour); err != nil {
			return err
		}
		url, server = "tls://"+addr, "localhost"
	} else {
		var err error
		if ca, err = readDecisionFile(e.Decisions, nt.CAFile); err != nil {
			return err
		}
		if creds, err = readDecisionFile(e.Decisions, nt.CredentialsFile); err != nil {
			return err
		}
		url = nt.URL
	}
	js, closeJS, err := dial(ctx, url, ca, creds, server)
	if err != nil {
		return err
	}
	defer closeJS()
	for _, c := range cfgs {
		// A freshly started bundled NATS enables JetStream for the
		// platform's account a moment after it accepts connections
		// (err_code 10039): retried until the timeout (F-014 T-18c).
		var name string
		err := e.retry(ctx, "a JetStream stream", func() error {
			var err error
			name, err = js.Ensure(ctx, c)
			if err != nil && !strings.Contains(err.Error(), "err_code=10039") {
				return backoffStop{err}
			}
			return err
		})
		var stop backoffStop
		if errors.As(err, &stop) {
			return stop.err
		}
		if err != nil {
			return err
		}
		e.fact("stream "+name, "created or updated")
	}
	return nil
}

// backoffStop ends a retry at once with its error.
type backoffStop struct{ err error }

func (b backoffStop) Error() string { return b.err.Error() }

// --- step 7: the chart -----------------------------------------------------

// ReleaseInstaller installs or upgrades the chart (Helm implements it with
// the Helm SDK; tests use a fake).
type ReleaseInstaller interface {
	InstallOrUpgrade(ctx context.Context, chartPath string, values map[string]any) (revision int, err error)
}

// Chart is install step 7's body: helm install (or upgrade, resuming)
// with its hooks (the in-cluster preflight, iam migrate), then the release
// manifest ConfigMap posture-scanner verifies (written after the chart,
// whose object is empty, design §3.6).
func (e *Env) Chart(ctx context.Context) error {
	return func() error {
		if err := e.check(); err != nil {
			return err
		}
		if e.Helm == nil || e.ChartPath == "" {
			return errors.New("provision: no chart to install")
		}
		if err := e.endRecovery(ctx); err != nil {
			return err
		}
		if err := e.hookDecisions(ctx); err != nil {
			return err
		}
		rev, err := e.Helm.InstallOrUpgrade(ctx, e.ChartPath, e.Values)
		if err != nil {
			return err
		}
		e.fact("chart", fmt.Sprintf("fair-platform installed (release %s, revision %d)", ReleaseName, rev))
		return e.releaseManifest(ctx)
	}()
}

// hookDecisions writes the ConfigMap fair-install-decisions the chart's
// in-cluster preflight reads by name (design §3.4, decided 2026-12-03;
// F-014 T-18d): the install's overrides and attestations, refused if any
// value looks secret.
func (e *Env) hookDecisions(ctx context.Context) error {
	if e.HookDecisions == nil {
		return nil
	}
	data, err := e.HookDecisions.Data()
	if err != nil {
		return err
	}
	if err := e.Cluster.ApplyConfigMap(ctx, preflight.InstallDecisionsNamespace, preflight.InstallDecisionsConfigMap,
		map[string]string{"app.kubernetes.io/name": preflight.InstallDecisionsConfigMap, "app.kubernetes.io/part-of": "fair-platform",
			"app.kubernetes.io/managed-by": FieldManager}, data); err != nil {
		return err
	}
	e.fact("install decisions", fmt.Sprintf("ConfigMap %s written for the in-cluster preflight (%d overrides, %d attestations)",
		preflight.InstallDecisionsConfigMap, len(e.HookDecisions.Overrides), len(e.HookDecisions.Attestations)))
	return nil
}

// ReleaseManifestFiles are the fair-release-manifest ConfigMap's keys.
var ReleaseManifestFiles = []string{"release-manifest.json", "release-manifest.json.sig", "release-signing.pub"}

func (e *Env) releaseManifest(ctx context.Context) error {
	data := map[string]string{}
	for _, k := range ReleaseManifestFiles {
		b := e.ReleaseManifest[k]
		if len(b) == 0 {
			return fmt.Errorf("provision: the package's %s is missing", k)
		}
		data[k] = string(b)
	}
	if err := e.Cluster.ApplyConfigMap(ctx, credentials.NSPlatform, "fair-release-manifest",
		map[string]string{"app.kubernetes.io/name": "fair-release-manifest", "app.kubernetes.io/part-of": "fair-platform"}, data); err != nil {
		return err
	}
	e.fact("release manifest", "ConfigMap fair-release-manifest written (signed manifest and release key)")
	return nil
}
