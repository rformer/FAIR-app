package preflight

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/rformer/fair-app/internal/config"
	"github.com/rformer/fair-app/internal/dbbootstrap"
)

// TestPreflightDependencies (F-014 T-15; AC-17; design §3.7) runs the
// dependency checks against real servers started by
// scripts/preflight-deps-test.sh on their own network: PostgreSQL 16
// without TLS (refused, hard floor) and with TLS required (passes), a
// superuser and a BYPASSRLS platform role (refused, hard floor), versitygw
// buckets with and without Object Lock, NATS plain (refused, hard floor)
// and with TLS (passes).
func TestPreflightDependencies(t *testing.T) {
	if os.Getenv("FAIR_TEST_PREFLIGHT_DEPS") != "1" {
		t.Skip("set FAIR_TEST_PREFLIGHT_DEPS=1 (eval \"$(scripts/preflight-deps-test.sh start)\") to run the live dependency checks")
	}
	ca, pwFile := os.Getenv("FAIR_PFD_CA_FILE"), os.Getenv("FAIR_PFD_PG_PASSWORD_FILE")
	pg := func(t *testing.T, env string) *Dependencies {
		t.Helper()
		host, port, err := net.SplitHostPort(os.Getenv(env))
		if err != nil {
			t.Fatalf("%s: %v", env, err)
		}
		p, _ := strconv.Atoi(port)
		return &Dependencies{Postgres: PostgresDependency{Host: host, Port: p, Database: "postgres", AdminUser: "postgres", AdminPasswordFile: pwFile, CAFile: ca}}
	}
	want := func(t *testing.T, r CheckResult, result string, floor bool) {
		t.Helper()
		if r.Result != result {
			for _, f := range r.Findings {
				t.Logf("%s %s %s", f.Subject, f.Severity, f.Detail)
			}
			t.Fatalf("%s: %s, want %s %s", r.ID, r.Result, result, r.Error)
		}
		if result == ResultFailed && !slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.HardFloor == floor }) {
			t.Fatalf("%s: no finding with hard floor %t: %+v", r.ID, floor, r.Findings)
		}
	}

	t.Run("postgres without TLS", func(t *testing.T) {
		d := pg(t, "FAIR_PFD_PG_PLAIN")
		r := runDep(t, "postgres_tls", Input{Deps: d})
		want(t, r, ResultFailed, true)
		if !slices.Equal(problemsOf(r.Findings[0]), []string{"plaintext (not TLS)"}) {
			t.Fatalf("%+v", r.Findings)
		}
		want(t, runDep(t, "postgres_version", Input{Deps: d}), ResultFailed, false)
	})

	t.Run("postgres with TLS", func(t *testing.T) {
		d := pg(t, "FAIR_PFD_PG_TLS")
		want(t, runDep(t, "postgres_tls", Input{Deps: d}), ResultPassed, false)
		want(t, runDep(t, "postgres_version", Input{Deps: d}), ResultPassed, false)
		// postgres:16 is not built against a FIPS provider: md5() works.
		want(t, runDep(t, "postgres_fips", Input{Deps: d, Profile: "enterprise-baseline"}), ResultPassed, false)
		want(t, runDep(t, "postgres_fips", Input{Deps: d, Profile: "fedramp-moderate"}), ResultFailed, true)
		att := *d
		att.PostgresFIPS = "the managed service's FIPS endpoint"
		if r := runDep(t, "postgres_fips", Input{Deps: &att, Profile: "fedramp-moderate"}); r.Result != ResultPassed || r.Observations[0].Method != "attested" {
			t.Fatalf("%+v", r)
		}
		// The database's clock.
		if dc := dependencyClocks(context.Background(), Input{Deps: d, Purpose: PurposeUpgrade}, 5*time.Minute, time.Now); len(dc.Observations) != 1 || len(dc.Findings) != 0 {
			t.Fatalf("%+v", dc)
		}
		// A wrong CA: the session does not verify.
		wrong := *d
		wrong.Postgres.CAFile = newTestCA(t).file
		if r := runDep(t, "postgres_tls", Input{Deps: &wrong}); !hasProblem(r, "postgres/"+d.Postgres.addr(), "no verified TLS session") || r.Findings[0].HardFloor {
			t.Fatalf("%+v", r)
		}

		// Roles: before the bootstrap they are fairctl's to create.
		conn, err := pgConnectAdmin(t, d)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close(context.Background()) }()
		var have bool
		_ = conn.QueryRow(context.Background(), "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fair_owner')").Scan(&have)
		if !have {
			r := runDep(t, "postgres_roles", Input{Deps: d, Purpose: PurposeInstall})
			if r.Result != ResultNotAssessed || r.Findings[0].NotAssessedReason != NotAssessedProvisioned {
				t.Fatalf("%+v", r)
			}
		}
		passwords := map[string]string{}
		for _, lr := range dbbootstrap.LoginRoles {
			b := make([]byte, 24)
			_, _ = rand.Read(b)
			passwords[lr.Role] = hex.EncodeToString(b)
		}
		if err := dbbootstrap.Run(context.Background(), conn, "postgres", passwords); err != nil {
			t.Fatal(err)
		}
		want(t, runDep(t, "postgres_roles", Input{Deps: d}), ResultPassed, false)
		// A superuser and a BYPASSRLS platform role: on the hard floor.
		if _, err := conn.Exec(context.Background(), "ALTER ROLE app_rw SUPERUSER; ALTER ROLE app_gateway BYPASSRLS"); err != nil {
			t.Fatal(err)
		}
		r := runDep(t, "postgres_roles", Input{Deps: d})
		want(t, r, ResultFailed, true)
		if got := subjects(r); !slices.Equal(got, []string{"role/app_gateway", "role/app_rw"}) || !r.Findings[0].HardFloor || !r.Findings[1].HardFloor {
			t.Fatalf("%v %+v", got, r.Findings)
		}
		// The bootstrap re-asserts the roles.
		if err := dbbootstrap.Run(context.Background(), conn, "postgres", passwords); err != nil {
			t.Fatal(err)
		}
		want(t, runDep(t, "postgres_roles", Input{Deps: d}), ResultPassed, false)
	})

	t.Run("versitygw", func(t *testing.T) {
		if os.Getenv("FAIR_TEST_S3") != "1" {
			t.Fatal("the S3 test server's environment is missing (scripts/preflight-deps-test.sh exports it)")
		}
		ep, ak, sk, s3ca := os.Getenv("FAIR_TEST_S3_ENDPOINT"), os.Getenv("FAIR_TEST_S3_ACCESS_KEY"), os.Getenv("FAIR_TEST_S3_SECRET_KEY"), os.Getenv("FAIR_TEST_S3_CA_FILE")
		akf, skf := secretFile(t, ak+"\n", 0o600), secretFile(t, sk+"\n", 0o600)
		admin := s3Admin(t, ep, ak, sk, s3ca)
		stamp := time.Now().UnixNano()
		locked, plain, versioned := fmt.Sprintf("pfl%d", stamp), fmt.Sprintf("pfp%d", stamp), fmt.Sprintf("pfv%d", stamp)
		ctx := context.Background()
		for b, lock := range map[string]bool{locked: true, plain: false, versioned: false} {
			if err := admin.MakeBucket(ctx, b, minio.MakeBucketOptions{ObjectLocking: lock, Region: "us-east-1"}); err != nil {
				t.Fatal(err)
			}
		}
		if err := admin.EnableVersioning(ctx, versioned); err != nil {
			t.Fatal(err)
		}
		store := func(audit, report, worm string) *Dependencies {
			return &Dependencies{ObjectStore: ObjectStoreDependency{Endpoint: "https://" + ep, Region: "us-east-1", AuditBucket: audit, ReportBucket: report,
				WORMBucket: worm, AccessKeyFile: akf, SecretKeyFile: skf, CAFile: s3ca}}
		}
		// The upstream versitygw accepts ChaCha20 and the test certificate
		// lasts a day: findings on the store's endpoint, off the floor. The
		// buckets are what these runs show.
		bucket := func(t *testing.T, r CheckResult, name string) []Finding {
			t.Helper()
			var out []Finding
			for _, f := range r.Findings {
				switch f.Subject {
				case "bucket/" + name:
					out = append(out, f)
				case "store/" + ep:
					if f.HardFloor || slices.ContainsFunc(problemsOf(f), func(p string) bool {
						return !strings.HasPrefix(p, "accepts non-approved cipher suite TLS_ECDHE_ECDSA_WITH_CHACHA20") && !strings.HasPrefix(p, "certificate expires in")
					}) {
						t.Fatalf("the store's endpoint: %s", f.Detail)
					}
				default:
					t.Fatalf("%s %s", f.Subject, f.Detail)
				}
			}
			return out
		}
		if f := bucket(t, runDep(t, "audit_store", Input{Deps: store(locked, versioned, "")}), locked); len(f) != 0 {
			t.Fatalf("a bucket with Object Lock: %s", f[0].Detail)
		}
		for _, b := range []string{versioned, plain} {
			if f := bucket(t, runDep(t, "audit_store", Input{Deps: store(b, versioned, "")}), b); len(f) != 1 || !f[0].HardFloor {
				t.Fatalf("an audit bucket without Object Lock: %+v", f)
			}
		}
		want(t, runDep(t, "report_store", Input{Deps: store(locked, versioned, "")}), ResultPassed, false)
		want(t, runDep(t, "report_store", Input{Deps: store(locked, plain, "")}), ResultFailed, false)
		want(t, runDep(t, "worm_copy", Input{Deps: store(locked, versioned, locked), Mode: ModeSaaS}), ResultPassed, false)
		want(t, runDep(t, "worm_copy", Input{Deps: store(locked, versioned, versioned), Mode: ModeSaaS}), ResultFailed, false)
		if dc := dependencyClocks(ctx, Input{Deps: store(locked, versioned, ""), Purpose: PurposeUpgrade}, 5*time.Minute, time.Now); len(dc.Observations) != 1 {
			t.Fatalf("the store's clock: %+v", dc)
		}
	})

	t.Run("nats", func(t *testing.T) {
		nats := func(env string) *Dependencies {
			return &Dependencies{NATS: NATSDependency{URL: "tls://" + os.Getenv(env), CAFile: ca}}
		}
		r := runDep(t, "nats_tls", Input{Deps: nats("FAIR_PFD_NATS_PLAIN")})
		want(t, r, ResultFailed, true)
		if !slices.Equal(problemsOf(r.Findings[0]), []string{"plaintext (not TLS)"}) {
			t.Fatalf("%+v", r.Findings)
		}
		want(t, runDep(t, "nats_tls", Input{Deps: nats("FAIR_PFD_NATS_TLS")}), ResultPassed, false)
		wrong := nats("FAIR_PFD_NATS_TLS")
		wrong.NATS.CAFile = newTestCA(t).file
		want(t, runDep(t, "nats_tls", Input{Deps: wrong}), ResultFailed, false)
	})
}

// pgConnectAdmin is the test's own administrative session (writable: the
// bootstrap and the role changes are the test's set-up).
func pgConnectAdmin(t *testing.T, d *Dependencies) (*pgx.Conn, error) {
	t.Helper()
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return nil, err
	}
	pw, err := config.ReadSecretFile(d.Postgres.AdminPasswordFile)
	if err != nil {
		return nil, err
	}
	pool, err := caPool(d.Postgres.CAFile)
	if err != nil {
		return nil, err
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User, cfg.Password = d.Postgres.Host, uint16(d.Postgres.Port), "postgres", "postgres", pw // #nosec G115 -- a test port
	cfg.TLSConfig, cfg.Fallbacks = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: d.Postgres.Host}, nil
	return pgx.ConnectConfig(context.Background(), cfg)
}

// s3Admin is the S3 test server's root client (bucket creation is the
// installer's; the test does it directly).
func s3Admin(t *testing.T, ep, ak, sk, caFile string) *minio.Client {
	t.Helper()
	b, err := os.ReadFile(caFile) // #nosec G304 G703 -- the test server's CA
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(b)
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	c, err := minio.New(ep, &minio.Options{Creds: credentials.NewStaticV4(ak, sk, ""), Secure: true, Transport: tr})
	if err != nil {
		t.Fatal(err)
	}
	return c
}
