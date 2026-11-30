package preflight

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/scanner"
)

// The preflight dependency checks (F-014 T-15; AC-17; design §3.7):
// postgres_version, postgres_tls, postgres_fips, postgres_roles,
// keystore_access, audit_store, report_store, worm_copy, nats_tls and
// capacity, plus the database's and the object store's clocks in
// clock_skew. They read the brought dependencies the decisions name,
// read only: the database through a session with
// default_transaction_read_only on (catalog queries, md5() and the clock),
// the stores through objstore's CheckBucket and CheckVersioned (HEAD and GET
// of the bucket's versioning and Object Lock configuration), NATS through
// its INFO line and a connection that asks JetStream for the account's
// information, OpenBao through the token's own lookup. Every TLS endpoint
// is probed by tls_endpoints' own probe (checks.ProbeTLS), after the
// protocol's plaintext preamble where there is one, and is also connected
// to with verification against the decisions' CA.
//
// Bundled dependencies do not run before install: the release creates them
// (the bundled PostgreSQL, NATS and object store) and fairctl provisions
// what lives in them (the platform's roles, the buckets when the decisions
// allow it). In purposes install and check their findings are not assessed
// before install (shown, never passed, never refusing; release.go's rule);
// an upgrade assesses them, given their connection (fairctl upgrade, T-28),
// and a check without one cannot run (error, never passed).
//
// Hard floor (design §3.7): plaintext or TLS below 1.2 on a dependency
// connection (postgres_tls, nats_tls, the stores' endpoint in audit_store);
// postgres_fips failing under a FedRAMP- or CMMC-derived profile;
// audit_store without Object Lock; postgres_roles with a superuser or a
// BYPASSRLS platform role; keystore_access with a credential file, or a
// mounted key file, readable by other users.

// Dependencies are the dependencies a run checks (DependenciesFrom the
// decisions). Credentials are files; nothing here is a secret value.
type Dependencies struct {
	Postgres    PostgresDependency
	NATS        NATSDependency
	ObjectStore ObjectStoreDependency
	// KeyStoreTokenFile is a brought OpenBao's administrative token file
	// (keystore_access looks it up at the key store's address and CA:
	// ClusterOptions.KeyStore).
	KeyStoreTokenFile string
	// CredentialFiles are the decisions' credential files by field
	// (keystore_access: present, readable, not open to other users).
	CredentialFiles map[string]string
	// CAFiles are the decisions' CA and certificate files by field
	// (present, readable, certificates).
	CAFiles map[string]string
	// AuditQuota is the audit trail's storage quota in bytes (0: the
	// release's FAIR_AUDIT_STORAGE_QUOTA).
	AuditQuota int64
	// PostgresFIPS is the decisions' attestation that a brought (managed)
	// PostgreSQL runs its cryptography in FIPS mode (its reason; "" none).
	PostgresFIPS string
	// Dial opens TCP connections for the preambles and probes (nil: a
	// dialer with a 10-second timeout).
	Dial func(ctx context.Context, addr string) (net.Conn, error)
}

// PostgresDependency is the database.
type PostgresDependency struct {
	Bundled           bool
	Host              string
	Port              int // 0: 5432
	Database          string
	AdminUser         string
	AdminPasswordFile string
	CAFile            string
}

// NATSDependency is the message bus.
type NATSDependency struct {
	Bundled         bool
	URL             string // tls:// or nats:// (TLS is required either way)
	CAFile          string
	CredentialsFile string
}

// ObjectStoreDependency is the S3 store of the audit trail and reports.
type ObjectStoreDependency struct {
	Bundled       bool
	Endpoint      string // https URL
	Region        string
	AuditBucket   string
	ReportBucket  string
	WORMBucket    string
	AccessKeyFile string
	SecretKeyFile string
	CAFile        string
	CreateBuckets bool // fairctl creates missing buckets at install
}

// DependenciesFrom reads the dependency checks' inputs from the decisions:
// endpoints, credential and CA file paths (resolved against the decisions
// file), the audit storage quota and the PostgreSQL FIPS attestation.
func DependenciesFrom(d *installer.Decisions) *Dependencies {
	pg, nt, st := d.Dependencies.Postgres, d.Dependencies.NATS, d.Dependencies.ObjectStore
	out := &Dependencies{
		Postgres: PostgresDependency{Bundled: pg.Bundled, Host: pg.Host, Port: pg.Port, Database: pg.Database, AdminUser: pg.AdminUser,
			AdminPasswordFile: d.Path(pg.AdminPasswordFile), CAFile: d.Path(pg.CAFile)},
		NATS: NATSDependency{Bundled: nt.Bundled, URL: nt.URL, CAFile: d.Path(nt.CAFile), CredentialsFile: d.Path(nt.CredentialsFile)},
		ObjectStore: ObjectStoreDependency{Bundled: st.Bundled, Endpoint: st.Endpoint, Region: st.Region, AuditBucket: st.AuditBucket,
			ReportBucket: st.ReportBucket, WORMBucket: st.WORMBucket, AccessKeyFile: d.Path(st.AccessKeyFile), SecretKeyFile: d.Path(st.SecretKeyFile),
			CAFile: d.Path(st.CAFile), CreateBuckets: st.CreateBuckets},
		CredentialFiles: map[string]string{}, CAFiles: map[string]string{},
	}
	if d.KeyStore.Kind == KeyStoreOpenBao && !d.Dependencies.OpenBao.Bundled {
		out.KeyStoreTokenFile = d.Path(d.KeyStore.TokenFile)
	}
	for field, p := range map[string]string{
		"idp.client_secret_file":                    d.IDP.ClientSecretFile,
		"key_store.token_file":                      d.KeyStore.TokenFile,
		"tls.key_file":                              d.TLS.KeyFile,
		"dependencies.postgres.admin_password_file": pg.AdminPasswordFile,
		"dependencies.nats.credentials_file":        nt.CredentialsFile,
		"dependencies.object_store.access_key_file": st.AccessKeyFile,
		"dependencies.object_store.secret_key_file": st.SecretKeyFile,
	} {
		if p != "" {
			out.CredentialFiles[field] = d.Path(p)
		}
	}
	for field, p := range map[string]string{
		"key_store.ca_file":                 d.KeyStore.CAFile,
		"tls.ca_file":                       d.TLS.CAFile,
		"tls.cert_file":                     d.TLS.CertFile,
		"dependencies.postgres.ca_file":     pg.CAFile,
		"dependencies.nats.ca_file":         nt.CAFile,
		"dependencies.object_store.ca_file": st.CAFile,
	} {
		if p != "" {
			out.CAFiles[field] = d.Path(p)
		}
	}
	if q, err := parseQuantity(d.Sizes.AuditStorageQuota); err == nil {
		out.AuditQuota = int64(q)
	}
	if a := d.Attestations.PostgresFIPS; a != nil {
		out.PostgresFIPS = a.Reason
	}
	return out
}

func (d *Dependencies) dial(ctx context.Context, addr string) (net.Conn, error) {
	if d.Dial != nil {
		return d.Dial(ctx, addr)
	}
	dl := net.Dialer{Timeout: 10 * time.Second}
	return dl.DialContext(ctx, "tcp", addr)
}

// Not-assessed reasons of the dependency checks.
const (
	NotAssessedBundled     = "not assessed before install: the release creates this bundled dependency"
	NotAssessedProvisioned = "not assessed before install: fairctl provisions it at install"
)

var (
	postgresVersionCheck = Check{ID: "postgres_version", Title: "PostgreSQL is version 16 or later",
		Controls:    []string{"CM-2", "SA-22"},
		Remediation: "Run PostgreSQL 16 or later (upgrade the brought server, or use the bundled PostgreSQL)."}
	postgresTLSCheck = Check{ID: "postgres_tls", Title: "PostgreSQL is reachable only over verified TLS 1.2+",
		Controls:    []string{"SC-8", "SC-13", "SC-23"},
		Remediation: "Serve PostgreSQL with ssl on, ssl_min_protocol_version TLSv1.2, approved (ECDHE AES-GCM) suites and a certificate from the CA the decisions name, valid for the host name for more than 30 days; refuse non-TLS connections in pg_hba.conf (hostnossl ... reject)."}
	postgresFIPSCheck = Check{ID: "postgres_fips", Title: "PostgreSQL runs its cryptography in FIPS mode",
		Controls:    []string{"SC-13"},
		Remediation: "Run PostgreSQL against OpenSSL with a validated FIPS provider as the default (the bundled PostgreSQL does); for a managed service that cannot show it, attest it in the decisions (attestations.postgres_fips)."}
	postgresRolesCheck = Check{ID: "postgres_roles", Title: "The platform's database roles cannot bypass row-level security",
		Controls:    []string{"AC-3", "AC-6"},
		Remediation: "Re-run the database bootstrap (fairctl install, or scripts/db-bootstrap.sh) so every platform role is NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION and owns nothing; connect with an administrative role that has CREATEROLE."}
	keystoreAccessCheck = Check{ID: "keystore_access", Title: "Key store credentials and key files are readable by their owner only",
		Controls:    []string{"SC-12", "SC-28", "AC-6"},
		Remediation: "Give the credential files the decisions name to the installing user only (chmod 0600 or 0640), mount the platform's key Secrets with defaultMode 0440 or 0400, and give a brought OpenBao a valid administrative token."}
	auditStoreCheck = Check{ID: "audit_store", Title: "The audit store has Object Lock and is reached over verified TLS 1.2+",
		Controls:    []string{"AU-9", "AU-11", "SC-8"},
		Remediation: "Use an audit bucket created with versioning and Object Lock (compliance mode is set per record), served over TLS 1.2+ with a certificate from the decisions' CA, with credentials allowed to read its configuration."}
	reportStoreCheck = Check{ID: "report_store", Title: "The report store is versioned",
		Controls:    []string{"SI-12", "SC-8"},
		Remediation: "Use a report bucket with versioning enabled, reachable with the decisions' credentials."}
	wormCopyCheck = Check{ID: "worm_copy", Title: "The write-once checkpoint copy is present where required",
		Controls:    []string{"AU-9"},
		Remediation: "Name a WORM bucket (versioning and Object Lock) for the checkpoint copies; it is required in SaaS (F-002-AC-10)."}
	natsTLSCheck = Check{ID: "nats_tls", Title: "NATS JetStream is reachable only over verified TLS 1.2+",
		Controls:    []string{"SC-8", "SC-13", "SC-23"},
		Remediation: "Serve NATS with TLS required (tls { ... } without allow_non_tls), TLS 1.2+ and a certificate from the decisions' CA, with JetStream enabled for the platform's account."}
	capacityCheck = Check{ID: "capacity", Title: "The cluster has the capacity the sizing guide requires",
		Controls:    []string{"AU-4", "CP-2"},
		Remediation: "Add nodes or capacity so the release's requests fit within the sizing guide's share of allocatable CPU and memory, provide the storage classes its volumes name (or a default), and size the database above the audit storage quota."}
)

func init() {
	for _, c := range []struct {
		c     Check
		run   func(context.Context, Input) (scanner.Result, error)
		floor func(Finding, Context) bool
	}{
		{postgresVersionCheck, runPostgresVersion, nil},
		{postgresTLSCheck, runPostgresTLS, tlsFloor},
		{postgresFIPSCheck, runPostgresFIPS, func(f Finding, c Context) bool {
			return detailBool(f.Detail, "fips_mode") == "false" && c.fipsProfile()
		}},
		{postgresRolesCheck, runPostgresRoles, func(f Finding, _ Context) bool {
			for _, p := range detailStrings(f.Detail, "problems") {
				if p == problemSuperuser || p == problemBypassRLS {
					return true
				}
			}
			return false
		}},
		{keystoreAccessCheck, runKeystoreAccess, func(f Finding, _ Context) bool { return detailBool(f.Detail, "readable_by_others") == "true" }},
		{auditStoreCheck, runAuditStore, func(f Finding, c Context) bool {
			return tlsFloor(f, c) || detailBool(f.Detail, "object_lock") == "false"
		}},
		{reportStoreCheck, runReportStore, nil},
		{wormCopyCheck, runWORMCopy, nil},
		{natsTLSCheck, runNATSTLS, tlsFloor},
		{capacityCheck, runCapacity, nil},
	} {
		chk := c.c
		chk.run, chk.floor, chk.pending, chk.deps = c.run, c.floor, pendingBeforeInstall, true
		register(chk)
	}
}

// tlsFloor is tls_endpoints' rule (plaintext, no TLS 1.2+ handshake, TLS
// 1.0 or 1.1 accepted) for a dependency endpoint's problems.
func tlsFloor(f Finding, c Context) bool { return driftFloor["tls_endpoints"](f, c) }

// pendingBeforeInstall: a dependency finding whose detail says it is
// before_install (the body produces those only in purposes install and
// check).
func pendingBeforeInstall(f Finding, _ *releaseContext) string {
	var d struct {
		BeforeInstall string `json:"before_install"`
	}
	if json.Unmarshal(f.Detail, &d) != nil {
		return ""
	}
	return d.BeforeInstall
}

// detailBool returns a detail field's JSON text ("true", "false", "" when
// absent).
func detailBool(detail json.RawMessage, field string) string {
	var m map[string]json.RawMessage
	if json.Unmarshal(detail, &m) != nil {
		return ""
	}
	return string(m[field])
}

// installing reports whether the run comes before the release exists
// (purposes install and check).
func (in Input) installing() bool { return in.Purpose != PurposeUpgrade }

// pending is a finding not assessed before install.
func pending(c Check, subject, reason string, detail map[string]any) scanner.Finding {
	if detail == nil {
		detail = map[string]any{}
	}
	detail["before_install"] = reason
	return finding(c, "low", subject, detail)
}

// errNoDeps is a dependency check run without dependencies (Run reports
// those not_applicable; a direct call is a programming error).
var errNoDeps = errors.New("no dependencies given")

// bundledGate handles a bundled dependency: in install and check runs a
// not-assessed finding (done true); in an upgrade, the connection must be
// given (an error otherwise).
func bundledGate(c Check, in Input, bundled bool, given bool, subject, what string) (scanner.Result, bool, error) {
	var res scanner.Result
	if !bundled {
		return res, false, nil
	}
	if in.installing() {
		res.Findings = append(res.Findings, pending(c, subject, NotAssessedBundled, map[string]any{"dependency": what, "bundled": true}))
		return res, true, nil
	}
	if !given {
		return res, true, fmt.Errorf("the bundled %s's connection is not given (an upgrade reads it from the installation)", what)
	}
	return res, false, nil
}

// severityOf is the highest of severities.
func severityOf(ss ...string) string {
	rank := map[string]int{"": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	out := ""
	for _, s := range ss {
		if rank[s] > rank[out] {
			out = s
		}
	}
	return out
}

// problems collects an endpoint's problems with their severity.
type problems struct {
	list     []string
	severity string
}

func (p *problems) add(severity, problem string) {
	p.list = append(p.list, problem)
	p.severity = severityOf(p.severity, severity)
}

// caPool reads a PEM CA file ("" : nil, the system roots).
func caPool(file string) (*x509.CertPool, error) {
	if file == "" {
		return nil, nil
	}
	b, err := os.ReadFile(file) // #nosec G304 -- a CA file the decisions name
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("the CA file holds no certificate")
	}
	return pool, nil
}

// hostPort splits an endpoint URL into host:port, the scheme's default port
// when none is named.
func hostPort(raw string, schemes map[string]string) (host, addr string, err error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", "", fmt.Errorf("%q is not a URL with a host", raw)
	}
	def, ok := schemes[u.Scheme]
	if !ok {
		return "", "", fmt.Errorf("%q: scheme %q", raw, u.Scheme)
	}
	port := u.Port()
	if port == "" {
		port = def
	}
	return u.Hostname(), net.JoinHostPort(u.Hostname(), port), nil
}

// parseQuantity parses a Kubernetes quantity ("500m", "2", "1.5Gi",
// "512M", "200GiB") into base units (cores or bytes).
func parseQuantity(s string) (float64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("empty quantity")
	}
	if strings.HasSuffix(s, "iB") { // FAIR_AUDIT_STORAGE_QUOTA's form
		s = strings.TrimSuffix(s, "B")
	}
	mult := 1.0
	for _, u := range []struct {
		suffix string
		m      float64
	}{{"Ki", 1 << 10}, {"Mi", 1 << 20}, {"Gi", 1 << 30}, {"Ti", 1 << 40}, {"Pi", 1 << 50}, {"Ei", 1 << 60},
		{"m", 1e-3}, {"k", 1e3}, {"M", 1e6}, {"G", 1e9}, {"T", 1e12}, {"P", 1e15}, {"E", 1e18}} {
		if strings.HasSuffix(s, u.suffix) {
			s, mult = strings.TrimSuffix(s, u.suffix), u.m
			break
		}
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("%q is not a quantity", s)
	}
	return v * mult, nil
}
