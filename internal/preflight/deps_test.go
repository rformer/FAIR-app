package preflight

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/scanner/objreader"
)

// T-15 (AC-17; design §3.7): the dependency checks over fake servers. The
// real PostgreSQL, versitygw and NATS are TestPreflightDependencies'.

// runDep runs one registered dependency check and classifies its result as
// Run does (hard floor, not assessed before install).
func runDep(t *testing.T, id string, in Input) CheckResult {
	t.Helper()
	var chk Check
	for _, c := range Checks() {
		if c.ID == id {
			chk = c
		}
	}
	if chk.run == nil || !chk.deps {
		t.Fatalf("%s is not a dependency check", id)
	}
	if in.Purpose == "" {
		in.Purpose = PurposeUpgrade
	}
	if in.Mode == "" {
		in.Mode = ModeSelfHosted
	}
	if in.Profile == "" {
		in.Profile = "fedramp-moderate"
	}
	if in.Reader == nil {
		in.Reader = objreader.New()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	res, err := chk.run(ctx, in)
	c := Context{Mode: in.Mode, Profile: in.Profile}
	if in.installing() {
		c.release = &releaseContext{endpoints: map[string]bool{}}
	}
	var r CheckResult
	r.fill(chk, res, err, c)
	return r
}

// testCA is a CA and a server certificate for 127.0.0.1 and localhost.
type testCA struct {
	file string // the CA, PEM
	pem  []byte
	cert tls.Certificate
}

func newTestCA(t *testing.T) testCA {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "preflight test CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leafT, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, p, 0o600); err != nil {
		t.Fatal(err)
	}
	return testCA{file: file, pem: p, cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}
}

// serverTLS is the platform's server TLS: 1.2+, AES-GCM suites.
func (c testCA) serverTLS() *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{c.cert}, MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384}}
}

// listen serves each connection with handle until the test ends.
func listen(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	lis, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
				handle(conn)
			}()
		}
	}()
	return lis.Addr().String()
}

func secretFile(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil { // #nosec G703 -- a test file in t.TempDir()
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func problemsOf(f Finding) []string { return detailStrings(f.Detail, "problems") }

func hasProblem(r CheckResult, subject, prefix string) bool {
	for _, f := range r.Findings {
		if f.Subject == subject && slices.ContainsFunc(problemsOf(f), func(p string) bool { return strings.HasPrefix(p, prefix) }) {
			return true
		}
	}
	return false
}

// fakePostgres answers SSLRequest with tls ('S': a TLS handshake follows)
// or 'N', and a plaintext startup with 'R' (accepted) or SQLSTATE 28000.
func fakePostgres(t *testing.T, ca testCA, tlsOn, plaintextOK bool) (host string, port int) {
	t.Helper()
	addr := listen(t, func(conn net.Conn) {
		hdr := make([]byte, 8)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return
		}
		n, code := binary.BigEndian.Uint32(hdr[:4]), binary.BigEndian.Uint32(hdr[4:])
		if code == 80877103 { // SSLRequest
			if !tlsOn {
				_, _ = conn.Write([]byte{'N'})
				return
			}
			_, _ = conn.Write([]byte{'S'})
			tc := tls.Server(conn, ca.serverTLS())
			_ = tc.HandshakeContext(context.Background())
			_ = tc.Close()
			return
		}
		_, _ = io.CopyN(io.Discard, conn, int64(n)-8)
		if plaintextOK {
			_, _ = conn.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 10}) // SASL
			return
		}
		body := "SFATAL\x00C28000\x00Mno pg_hba.conf entry, no encryption\x00\x00"
		msg := binary.BigEndian.AppendUint32([]byte{'E'}, uint32(len(body)+4)) // #nosec G115 -- short
		_, _ = conn.Write(append(msg, body...))
	})
	h, p, _ := net.SplitHostPort(addr)
	pi, _ := strconv.Atoi(p)
	return h, pi
}

func TestDependencyChecksRegistered(t *testing.T) {
	var ids []string
	for _, c := range Checks() {
		if c.deps {
			ids = append(ids, c.ID)
			if c.Source != SourcePreflight || c.Anchor == "" || len(c.Controls) == 0 || c.Remediation == "" || c.pending == nil {
				t.Errorf("%+v", c)
			}
		}
	}
	want := []string{"postgres_version", "postgres_tls", "postgres_fips", "postgres_roles", "keystore_access", "audit_store", "report_store", "worm_copy", "nats_tls", "capacity"}
	if !slices.Equal(ids, want) {
		t.Fatalf("dependency checks %v", ids)
	}
	// A run without dependencies (the cluster alone) reports them not
	// applicable, never passed.
	r, err := Run(context.Background(), Options{Live: objreader.New(), Release: "1.0.0", Purpose: PurposeCheck, Mode: ModeSelfHosted})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range r.Checks {
		if slices.Contains(want, c.ID) && c.Result != ResultNotApplicable {
			t.Errorf("%s: %s", c.ID, c.Result)
		}
	}
}

func TestDependenciesFrom(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "formats", "fair-install-decisions-v1.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(b), "\r\n", "\n")
	i := strings.Index(doc, "## Example\n```yaml\n")
	j := strings.Index(doc[i+19:], "```")
	dir := t.TempDir()
	p := filepath.Join(dir, "decisions.yaml")
	ex := doc[i+19 : i+19+j]
	ex = strings.Replace(ex, "attestations:\n", "attestations:\n  postgres_fips:\n    reason: The managed service runs its FIPS endpoint\n", 1)
	if err := os.WriteFile(p, []byte(ex), 0o600); err != nil { // #nosec G703 -- a test file in t.TempDir()
		t.Fatal(err)
	}
	d, err := installer.LoadDecisions(p)
	if err != nil {
		t.Fatal(err)
	}
	deps := DependenciesFrom(d)
	if deps.Postgres.Host != "db.example.com" || deps.Postgres.AdminPasswordFile != filepath.Join(dir, "secrets/postgres-admin-password") ||
		!deps.NATS.Bundled || deps.ObjectStore.WORMBucket != "fair-audit-worm" || deps.AuditQuota != 500<<30 ||
		deps.KeyStoreTokenFile != filepath.Join(dir, "secrets/openbao-admin-token") || deps.PostgresFIPS == "" {
		t.Fatalf("%+v", deps)
	}
	if got := sortedKeys(deps.CredentialFiles); !slices.Equal(got, []string{"dependencies.object_store.access_key_file", "dependencies.object_store.secret_key_file",
		"dependencies.postgres.admin_password_file", "idp.client_secret_file", "key_store.token_file"}) {
		t.Errorf("credential files %v", got)
	}
	if got := sortedKeys(deps.CAFiles); !slices.Equal(got, []string{"dependencies.postgres.ca_file", "key_store.ca_file"}) {
		t.Errorf("CA files %v", got)
	}
	// The attestation is for a brought PostgreSQL only.
	if _, err := installer.ParseDecisions([]byte(strings.Replace(ex, "  postgres:\n    host: db.example.com\n    port: 5432\n    database: fair\n    admin_user: fair_admin\n    admin_password_file: secrets/postgres-admin-password\n    ca_file: certs/postgres-ca.pem\n",
		"  postgres:\n    bundled: true\n", 1))); err == nil || !strings.Contains(err.Error(), "attestations.postgres_fips") {
		t.Errorf("an attestation for the bundled PostgreSQL: %v", err)
	}
}

func TestParseQuantity(t *testing.T) {
	for s, want := range map[string]float64{"500m": 0.5, "2": 2, "1.5Gi": 1.5 * (1 << 30), "512M": 512e6, "200GiB": 200 << 30, "1TiB": 1 << 40, "16Ki": 16 << 10} {
		if got, err := parseQuantity(s); err != nil || got != want {
			t.Errorf("%s: %v %v", s, got, err)
		}
	}
	for _, s := range []string{"", "x", "-1", "Gi"} {
		if _, err := parseQuantity(s); err == nil {
			t.Errorf("%q parsed", s)
		}
	}
}

// Bundled dependencies: not assessed before install; an upgrade needs
// their connection.
func TestBundledDependencies(t *testing.T) {
	deps := &Dependencies{Postgres: PostgresDependency{Bundled: true}, NATS: NATSDependency{Bundled: true}, ObjectStore: ObjectStoreDependency{Bundled: true}}
	for _, id := range []string{"postgres_version", "postgres_tls", "postgres_fips", "postgres_roles", "audit_store", "report_store", "worm_copy", "nats_tls"} {
		for _, purpose := range []string{PurposeInstall, PurposeCheck} {
			r := runDep(t, id, Input{Deps: deps, Purpose: purpose})
			if r.Result != ResultNotAssessed || len(r.Findings) != 1 || r.Findings[0].NotAssessedReason != NotAssessedBundled {
				t.Errorf("%s %s: %s %+v", id, purpose, r.Result, r.Findings)
			}
		}
		if r := runDep(t, id, Input{Deps: deps, Purpose: PurposeUpgrade}); r.Result != ResultError || !strings.Contains(r.Error, "connection is not given") {
			t.Errorf("%s upgrade: %s %s", id, r.Result, r.Error)
		}
	}
}

func TestPostgresTLSProbe(t *testing.T) {
	ca := newTestCA(t)
	pw := secretFile(t, "not-the-password\n", 0o600)
	dep := func(host string, port int) *Dependencies {
		return &Dependencies{Postgres: PostgresDependency{Host: host, Port: port, Database: "fair", AdminUser: "admin", AdminPasswordFile: pw, CAFile: ca.file}}
	}
	// Plaintext only: on the hard floor.
	h, p := fakePostgres(t, ca, false, true)
	r := runDep(t, "postgres_tls", Input{Deps: dep(h, p)})
	if r.Result != ResultFailed || len(r.Findings) != 1 || !r.Findings[0].HardFloor || !slices.Equal(problemsOf(r.Findings[0]), []string{"plaintext (not TLS)"}) {
		t.Fatalf("%+v", r)
	}
	// TLS 1.2+ with approved suites, plaintext refused: the probe passes;
	// the fake ends the session after the handshake, so the verified
	// session is the one problem (off the floor).
	h, p = fakePostgres(t, ca, true, false)
	r = runDep(t, "postgres_tls", Input{Deps: dep(h, p)})
	f := r.Findings[0]
	if len(r.Findings) != 1 || f.HardFloor || len(problemsOf(f)) != 1 || !strings.HasPrefix(problemsOf(f)[0], "no verified TLS session") ||
		!strings.Contains(string(f.Detail), `"negotiated":"TLS 1.3`) {
		t.Fatalf("%+v %s", r, f.Detail)
	}
	// TLS offered but plaintext accepted too.
	h, p = fakePostgres(t, ca, true, true)
	if r := runDep(t, "postgres_tls", Input{Deps: dep(h, p)}); !hasProblem(r, "postgres/"+net.JoinHostPort(h, strconv.Itoa(p)), "accepts connections without TLS") || r.Findings[0].HardFloor {
		t.Fatalf("%+v", r)
	}
	// Unreachable: failed, not on the floor; the other checks say no session.
	r = runDep(t, "postgres_tls", Input{Deps: dep("127.0.0.1", 1)})
	if !hasProblem(r, "postgres/127.0.0.1:1", "unreachable") || r.Findings[0].HardFloor {
		t.Fatalf("%+v", r)
	}
	for _, id := range []string{"postgres_version", "postgres_fips", "postgres_roles"} {
		if r := runDep(t, id, Input{Deps: dep("127.0.0.1", 1)}); !hasProblem(r, "postgres/127.0.0.1:1", "no verified TLS session") || r.Findings[0].HardFloor {
			t.Errorf("%s: %+v", id, r)
		}
	}
}

func TestPostgresRoleRules(t *testing.T) {
	ok := map[string]roleAttrs{}
	for _, r := range []string{"fair_owner", "authz_definer", "posture_definer", "rollup_definer", "bu_guard_definer", "audit_definer", "risk_definer",
		"estimate_definer", "analysis_definer", "register_definer", "acceptance_definer", "notify_definer", "report_definer", "integration_definer",
		"framework_definer", "install_definer"} {
		ok[r] = roleAttrs{}
	}
	for _, r := range []string{"app_migrator", "app_rw", "app_engine", "app_posture", "app_gateway", "app_audit", "app_notify", "app_integrate"} {
		ok[r] = roleAttrs{login: true}
	}
	if bad, missing := roleProblems(ok, nil); len(bad) != 0 || len(missing) != 0 {
		t.Fatalf("%v %v", bad, missing)
	}
	got := map[string]roleAttrs{}
	for k, v := range ok {
		got[k] = v
	}
	got["app_rw"] = roleAttrs{login: true, super: true}
	got["app_gateway"] = roleAttrs{login: true, bypass: true}
	got["app_audit"] = roleAttrs{login: true, createRole: true}
	got["fair_owner"] = roleAttrs{login: true}
	delete(got, "install_definer")
	bad, missing := roleProblems(got, map[string][]string{"app_notify": {"relation public.t"}})
	if !slices.Equal(bad["app_rw"], []string{problemSuperuser}) || !slices.Equal(bad["app_gateway"], []string{problemBypassRLS}) ||
		!slices.Equal(bad["app_audit"], []string{problemPrivileged}) || !slices.Equal(bad["fair_owner"], []string{"login true, want false"}) ||
		!slices.Equal(bad["app_notify"], []string{"owns relation public.t"}) || !slices.Equal(missing, []string{"install_definer"}) {
		t.Fatalf("%v %v", bad, missing)
	}
	c := Context{Profile: "enterprise-baseline"}
	for role, floor := range map[string]bool{"app_rw": true, "app_gateway": true, "app_audit": false, "app_notify": false} {
		b, _ := json.Marshal(map[string]any{"role": role, "problems": bad[role]})
		if HardFloor("postgres_roles", Finding{Subject: "role/" + role, Detail: b}, c) != floor {
			t.Errorf("%s: hard floor %t", role, !floor)
		}
	}
	// postgres_fips: on the floor only where the profile requires FIPS.
	notFIPS := Finding{Detail: json.RawMessage(`{"fips_mode":false}`)}
	if !HardFloor("postgres_fips", notFIPS, Context{Profile: "fedramp-moderate"}) || HardFloor("postgres_fips", notFIPS, Context{Profile: "enterprise-baseline"}) ||
		HardFloor("postgres_fips", Finding{Detail: json.RawMessage(`{"problems":["no verified TLS session: x"]}`)}, Context{Profile: "cmmc-l2-r2"}) {
		t.Error("postgres_fips floor")
	}
}

// fakeS3 answers the bucket configuration reads CheckBucket and
// CheckVersioned make.
func fakeS3(t *testing.T, ca testCA, buckets map[string]string, date time.Time) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !date.IsZero() {
			w.Header().Set("Date", date.UTC().Format(http.TimeFormat))
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			t.Errorf("a write: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		name := strings.Trim(r.URL.Path, "/")
		kind, ok := buckets[name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `<Error><Code>NoSuchBucket</Code><Message>no bucket</Message></Error>`)
			return
		}
		q := r.URL.Query()
		switch {
		case q.Has("versioning"):
			status := "Enabled"
			if kind == "plain" {
				status = ""
			}
			_, _ = io.WriteString(w, `<VersioningConfiguration><Status>`+status+`</Status></VersioningConfiguration>`)
		case q.Has("object-lock"):
			if kind != "locked" {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `<Error><Code>ObjectLockConfigurationNotFoundError</Code><Message>no lock</Message></Error>`)
				return
			}
			_, _ = io.WriteString(w, `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	srv.TLS = ca.serverTLS()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return "https://" + srv.Listener.Addr().String()
}

func TestObjectStoreChecks(t *testing.T) {
	ca := newTestCA(t)
	ak, sk := secretFile(t, "access\n", 0o600), secretFile(t, "secretsecret\n", 0o600)
	ep := fakeS3(t, ca, map[string]string{"audit": "locked", "audit-plain": "versioned", "reports": "versioned", "reports-plain": "plain", "worm": "locked"}, time.Time{})
	store := func(audit, report, worm string, create bool) *Dependencies {
		return &Dependencies{ObjectStore: ObjectStoreDependency{Endpoint: ep, Region: "us-east-1", AuditBucket: audit, ReportBucket: report, WORMBucket: worm,
			AccessKeyFile: ak, SecretKeyFile: sk, CAFile: ca.file, CreateBuckets: create}}
	}
	if r := runDep(t, "audit_store", Input{Deps: store("audit", "reports", "worm", false)}); r.Result != ResultPassed || len(r.Observations) != 2 {
		t.Fatalf("%+v", r)
	}
	r := runDep(t, "audit_store", Input{Deps: store("audit-plain", "reports", "", false)})
	if r.Result != ResultFailed || len(r.Findings) != 1 || r.Findings[0].Subject != "bucket/audit-plain" || !r.Findings[0].HardFloor {
		t.Fatalf("an audit bucket without Object Lock: %+v", r)
	}
	if r := runDep(t, "report_store", Input{Deps: store("audit", "reports", "", false)}); r.Result != ResultPassed {
		t.Fatalf("%+v", r)
	}
	if r := runDep(t, "report_store", Input{Deps: store("audit", "reports-plain", "", false)}); r.Result != ResultFailed || r.Findings[0].HardFloor {
		t.Fatalf("an unversioned report bucket: %+v", r)
	}
	// A missing bucket the decisions let fairctl create: not assessed
	// before install, failed in an upgrade.
	if r := runDep(t, "report_store", Input{Deps: store("audit", "new-reports", "", true), Purpose: PurposeInstall}); r.Result != ResultNotAssessed ||
		r.Findings[0].NotAssessedReason != NotAssessedProvisioned {
		t.Fatalf("%+v", r)
	}
	if r := runDep(t, "report_store", Input{Deps: store("audit", "new-reports", "", true)}); r.Result != ResultFailed {
		t.Fatalf("%+v", r)
	}
	// The WORM copy: required in SaaS only; a bucket without Object Lock fails.
	if r := runDep(t, "worm_copy", Input{Deps: store("audit", "reports", "", false), Mode: ModeSaaS}); r.Result != ResultFailed {
		t.Fatalf("%+v", r)
	}
	if r := runDep(t, "worm_copy", Input{Deps: store("audit", "reports", "", false)}); r.Result != ResultPassed {
		t.Fatalf("%+v", r)
	}
	if r := runDep(t, "worm_copy", Input{Deps: store("audit", "reports", "worm", false), Mode: ModeSaaS}); r.Result != ResultPassed {
		t.Fatalf("%+v", r)
	}
	if r := runDep(t, "worm_copy", Input{Deps: store("audit", "reports", "reports", false)}); r.Result != ResultFailed {
		t.Fatalf("a versioned bucket as WORM: %+v", r)
	}
	// An untrusted certificate.
	other := newTestCA(t)
	d := store("audit", "reports", "", false)
	d.ObjectStore.CAFile = other.file
	if r := runDep(t, "audit_store", Input{Deps: d}); !hasProblem(r, "bucket/audit", "") || r.Result != ResultFailed {
		t.Fatalf("%+v", r)
	}
	// The store's clock (clock_skew's object store source).
	skewed := fakeS3(t, ca, map[string]string{}, time.Now().Add(20*time.Minute))
	dc := dependencyClocks(context.Background(), Input{Deps: &Dependencies{ObjectStore: ObjectStoreDependency{Endpoint: skewed, CAFile: ca.file}}, Purpose: PurposeUpgrade},
		5*time.Minute, time.Now)
	if len(dc.Findings) != 1 || dc.Findings[0].Subject != "clock/object-store" {
		t.Fatalf("%+v", dc)
	}
	dc = dependencyClocks(context.Background(), Input{Deps: &Dependencies{ObjectStore: ObjectStoreDependency{Endpoint: ep, CAFile: ca.file}}, Purpose: PurposeUpgrade},
		5*time.Minute, time.Now)
	if len(dc.Findings) != 0 || len(dc.Observations) != 1 {
		t.Fatalf("%+v", dc)
	}
}

// fakeNATS sends INFO, then for TLS completes the handshake and closes.
func fakeNATS(t *testing.T, ca testCA, info string, tlsOn bool) string {
	t.Helper()
	return listen(t, func(conn net.Conn) {
		_, _ = io.WriteString(conn, "INFO "+info+"\r\n")
		if !tlsOn {
			_, _ = bufio.NewReader(conn).ReadString('\n')
			return
		}
		tc := tls.Server(conn, ca.serverTLS())
		_ = tc.HandshakeContext(context.Background())
		_ = tc.Close()
	})
}

func TestNATSTLSProbe(t *testing.T) {
	ca := newTestCA(t)
	dep := func(addr string) *Dependencies {
		return &Dependencies{NATS: NATSDependency{URL: "tls://" + addr, CAFile: ca.file}}
	}
	r := runDep(t, "nats_tls", Input{Deps: dep(fakeNATS(t, ca, `{"server_id":"x"}`, false))})
	if r.Result != ResultFailed || !r.Findings[0].HardFloor || !slices.Equal(problemsOf(r.Findings[0]), []string{"plaintext (not TLS)"}) {
		t.Fatalf("plaintext NATS: %+v", r)
	}
	r = runDep(t, "nats_tls", Input{Deps: dep(fakeNATS(t, ca, `{"tls_required":true}`, true))})
	if r.Findings[0].HardFloor || !strings.Contains(string(r.Findings[0].Detail), `"negotiated":"TLS 1.3`) ||
		slices.ContainsFunc(problemsOf(r.Findings[0]), func(p string) bool { return strings.Contains(p, "plaintext") || strings.Contains(p, "without TLS") }) {
		t.Fatalf("TLS NATS (the fake ends the session after the handshake): %+v %s", r, r.Findings[0].Detail)
	}
	r = runDep(t, "nats_tls", Input{Deps: dep(fakeNATS(t, ca, `{"tls_available":true}`, true))})
	if !slices.Contains(problemsOf(r.Findings[0]), "accepts connections without TLS") || r.Findings[0].HardFloor {
		t.Fatalf("TLS optional: %+v", r)
	}
}

func TestKeystoreAccess(t *testing.T) {
	ca := newTestCA(t)
	good, open := secretFile(t, "s3cret\n", 0o600), secretFile(t, "s3cret\n", 0o644)
	deps := &Dependencies{CredentialFiles: map[string]string{"a.good": good, "b.open": open, "c.missing": filepath.Join(t.TempDir(), "none")},
		CAFiles: map[string]string{"ca.good": ca.file, "ca.bad": good}}
	release := []map[string]any{
		{"kind": "Deployment", "metadata": map[string]any{"name": "gateway", "namespace": "fair-platform"}, "spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"volumes": []any{
				map[string]any{"name": "keys-jwt", "secret": map[string]any{"secretName": "fair-gateway-jwt", "defaultMode": 288}},
				map[string]any{"name": "keys-secrets", "secret": map[string]any{"secretName": "fair-gateway-secrets"}}, // Kubernetes' 0644
				map[string]any{"name": "tls", "secret": map[string]any{"secretName": "gateway-tls"}},                   // not the key store's
				map[string]any{"name": "proj", "projected": map[string]any{"defaultMode": 256, "sources": []any{
					map[string]any{"secret": map[string]any{"name": "fair-iam-jwt", "items": []any{map[string]any{"key": "k", "path": "k", "mode": 420}}}}}}},
			}}}}},
	}
	r := runDep(t, "keystore_access", Input{Deps: deps, Release: release})
	floor := map[string]bool{}
	for _, f := range r.Findings {
		floor[f.Subject] = f.HardFloor
	}
	want := map[string]bool{"file/b.open": true, "file/c.missing": false, "file/ca.bad": false, "workload/fair-platform/deployment/gateway": true}
	if len(floor) != len(want) {
		t.Fatalf("findings %v", floor)
	}
	for s, f := range want {
		if v, ok := floor[s]; !ok || v != f {
			t.Errorf("%s: floor %v (present %v)", s, v, ok)
		}
	}
	var mounted []string
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Subject, "workload/") {
			mounted = append(mounted, problemsOf(f)...)
		}
	}
	if len(mounted) != 2 || !strings.Contains(mounted[0], "fair-gateway-secrets mode 0644") && !strings.Contains(mounted[1], "fair-gateway-secrets mode 0644") {
		t.Errorf("mounted %v", mounted)
	}
	// A brought OpenBao's administrative token: looked up, read only.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/auth/token/lookup-self" || r.Header.Get("X-Vault-Token") != "good-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"policies":["fair-admin"],"ttl":3600}}`)
	}))
	srv.TLS = ca.serverTLS()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	cl := ClusterOptions{KeyStore: KeyStore{Kind: KeyStoreOpenBao, Address: srv.URL, CA: ca.pem}}
	for tok, pass := range map[string]bool{"good-token": true, "bad-token": false} {
		d := &Dependencies{KeyStoreTokenFile: secretFile(t, tok+"\n", 0o600)}
		r := runDep(t, "keystore_access", Input{Deps: d, Cluster: cl})
		if (r.Result == ResultPassed) != pass {
			t.Errorf("%s: %+v", tok, r)
		}
	}
}

func TestCapacity(t *testing.T) {
	node := func(name, cpu, mem string, extra map[string]any) map[string]any {
		n := map[string]any{"apiVersion": "v1", "kind": "Node", "metadata": map[string]any{"name": name},
			"status": map[string]any{"allocatable": map[string]any{"cpu": cpu, "memory": mem}, "conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}
		for k, v := range extra {
			n[k] = v
		}
		return n
	}
	sc := map[string]any{"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": map[string]any{"name": "fast",
		"annotations": map[string]any{"storageclass.kubernetes.io/is-default-class": "true"}}}
	deploy := func(replicas int, cpu, mem string) map[string]any {
		return map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "svc", "namespace": "fair-platform"},
			"spec": map[string]any{"replicas": replicas, "template": map[string]any{"spec": map[string]any{"containers": []any{
				map[string]any{"name": "c", "resources": map[string]any{"requests": map[string]any{"cpu": cpu, "memory": mem}},
					"env": []any{map[string]any{"name": "FAIR_AUDIT_STORAGE_QUOTA", "value": "100GiB"}}}}}}}}
	}
	db := func(size, class string) map[string]any {
		return map[string]any{"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster", "metadata": map[string]any{"name": "fair-db", "namespace": "fair-data"},
			"spec": map[string]any{"instances": 3, "storage": map[string]any{"size": size, "storageClass": class}, "resources": map[string]any{"requests": map[string]any{"cpu": "500m", "memory": "1Gi"}}}}
	}
	run := func(cluster []map[string]any, release []map[string]any, quota int64) CheckResult {
		s := objreader.New()
		for _, o := range cluster {
			if _, err := s.Add(o); err != nil {
				t.Fatal(err)
			}
		}
		applied, err := objreader.Applied(release)
		if err != nil {
			t.Fatal(err)
		}
		return runDep(t, "capacity", Input{Reader: s, Release: applied, Deps: &Dependencies{AuditQuota: quota}})
	}
	nodes := []map[string]any{node("a", "8", "32Gi", nil), node("b", "8", "32Gi", nil),
		node("cp", "64", "256Gi", map[string]any{"spec": map[string]any{"taints": []any{map[string]any{"key": "control-plane", "effect": "NoSchedule"}}}}), sc}
	if r := run(nodes, []map[string]any{deploy(4, "1", "2Gi"), db("200Gi", "")}, 0); r.Result != ResultPassed {
		t.Fatalf("%+v", r)
	}
	r := run(nodes, []map[string]any{deploy(12, "1", "2Gi"), db("50Gi", "slow")}, 0)
	got := subjects(r)
	if !slices.Equal(got, []string{"cluster/cpu", "database/fair-data/fair-db", "storageclass/slow"}) {
		t.Fatalf("%v %+v", got, r.Findings)
	}
	if r := run(nodes[:2], []map[string]any{deploy(1, "1", "1Gi"), db("200Gi", "")}, 1<<30); !slices.Equal(subjects(r), []string{"audit/quota", "storageclass/(default)"}) {
		t.Fatalf("no default class, a quota below the minimum: %v", subjects(r))
	}
	var none []map[string]any
	if r := run(none, nil, 0); !slices.Equal(subjects(r), []string{"cluster/nodes"}) {
		t.Fatalf("%v", subjects(r))
	}
}
