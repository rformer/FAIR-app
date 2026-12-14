package main

import (
	"context"
	"crypto/fips140"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/rformer/fair-app/internal/installdb"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/internal/migrate"
	"github.com/rformer/fair-app/internal/migrate/shipped"
	"github.com/rformer/fair-app/pkg/audit"
	"github.com/rformer/fair-app/pkg/telemetry"
)

// exitChecksum is the exit status for a modified applied migration, kept from
// scripts/db-migrate.sh so operators' runbooks still apply.
const exitChecksum = 3

// runMigrate implements `iam migrate` (F-001 T-02b): apply the embedded
// migrations and the release catalog as app_migrator, then exit. In mode
// saas (F-014 T-34b) it then records the instance's installation on the
// first run and installs its licence or a renewal (saasFromEnv).
//
// Environment: FAIR_ENV (default production), FAIR_MIGRATOR_PASSWORD_FILE,
// FAIR_REQUIRE_FIPS, the libpq connection variables, FAIR_DEPLOYMENT_MODE
// and, in mode saas, the fleet's FAIR_INSTANCE, FAIR_SAAS_LICENSE_FILE,
// FAIR_SAAS_DECISIONS_FILE, FAIR_RELEASE, FAIR_RELEASE_MANIFEST_SHA256.
func runMigrate() int {
	logger := slog.New(telemetry.Logs(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))).
		With("service", "iam", "command", "migrate", "version", version)

	env := os.Getenv("FAIR_ENV")
	if env == "" {
		env = "production"
	}
	if os.Getenv("FAIR_REQUIRE_FIPS") != "false" || env == "production" {
		if !fips140.Enabled() {
			logger.Error("FIPS 140 mode is required but not enabled")
			return 1
		}
	}

	// Read the SaaS inputs first: a Job missing one fails before migrating.
	saas, err := saasFromEnv(os.Getenv, license.NewVerifier)
	if err != nil {
		logger.Error("SaaS installation", "error", err.Error())
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()

	res, err := migrateOnce(ctx, env)
	if err != nil {
		logger.Error("migration failed", "error", err.Error())
		if errors.Is(err, migrate.ErrChecksum) {
			return exitChecksum
		}
		return 1
	}

	// Audit failures fail closed (ADR-006): the run reports failure if its
	// evidence cannot be recorded.
	sink, err := auditSink()
	if err != nil {
		logger.Error("audit sink", "error", err.Error())
		return 1
	}
	emitter, err := migrateSink(ctx, env, sink)
	if err != nil {
		logger.Error("audit sink", "error", err.Error())
		return 1
	}
	if err := emitter.Emit(ctx, shipped.Event(res, "system:migrate")); err != nil {
		logger.Error("audit emit failed", "error", err.Error())
		return 1
	}
	logger.Info("migration complete", "applied", len(res.Applied), "catalog_version", res.Sync.Version)
	if saas == nil {
		return 0
	}
	saas.Sink = sink
	saas.Say = func(format string, a ...any) { logger.Info(fmt.Sprintf(format, a...)) }
	out, err := saasOnce(ctx, env, saas)
	if err != nil {
		logger.Error("SaaS installation failed", "error", err.Error())
		return 1
	}
	logger.Info("SaaS installation complete", "installation_id", out.InstallationID, "recorded", out.Recorded,
		"license", out.License.LicenseID, "license_outcome", out.License.Outcome, "license_state", out.License.State)
	return 0
}

// saasFromEnv reads the SaaS installation step's inputs (F-014 T-34b;
// design §3.18): nil unless FAIR_DEPLOYMENT_MODE is saas. The fleet
// delivers the instance's licence and decisions as files (ConfigMap
// iam-migrate-saas) and the release as FAIR_RELEASE and
// FAIR_RELEASE_MANIFEST_SHA256 (ConfigMap iam-migrate-release, rendered by
// releasegen fleet); a missing one fails closed.
func saasFromEnv(getenv func(string) string, verifier func() (*license.Verifier, error)) (*installdb.SaaS, error) {
	if getenv("FAIR_DEPLOYMENT_MODE") != license.ModeSaaS {
		return nil, nil
	}
	var missing []string
	for _, k := range []string{"FAIR_INSTANCE", "FAIR_SAAS_LICENSE_FILE", "FAIR_SAAS_DECISIONS_FILE", "FAIR_RELEASE", "FAIR_RELEASE_MANIFEST_SHA256"} {
		if strings.TrimSpace(getenv(k)) == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("mode saas needs %s (the fleet's iam-migrate-saas and iam-migrate-release)", strings.Join(missing, ", "))
	}
	digest := strings.TrimSpace(getenv("FAIR_RELEASE_MANIFEST_SHA256"))
	if !sha256Hex.MatchString(digest) {
		return nil, errors.New("FAIR_RELEASE_MANIFEST_SHA256 is not a hex SHA-256")
	}
	lic, err := installdb.ReadLicenseFile(getenv("FAIR_SAAS_LICENSE_FILE"))
	if err != nil {
		return nil, err
	}
	d, err := installer.LoadDecisions(getenv("FAIR_SAAS_DECISIONS_FILE"))
	if err != nil {
		return nil, err
	}
	v, err := verifier()
	if err != nil {
		return nil, err
	}
	return &installdb.SaaS{Instance: strings.TrimSpace(getenv("FAIR_INSTANCE")), Decisions: d, License: lic, Verifier: v,
		Release: installdb.Release{Release: strings.TrimSpace(getenv("FAIR_RELEASE")), ManifestDigest: digest}}, nil
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func saasOnce(ctx context.Context, env string, s *installdb.SaaS) (installdb.SaaSResult, error) {
	cfg, err := migrate.ConnConfig(env, os.Getenv("FAIR_MIGRATOR_PASSWORD_FILE"))
	if err != nil {
		return installdb.SaaSResult{}, err
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return installdb.SaaSResult{}, fmt.Errorf("saas: connect: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	return s.Run(ctx, conn)
}

// runMigratePlan implements `iam migrate -plan` (F-014 T-28; design
// §3.10): the pending migrations, the release's profile packages and the
// active profile's package changes, as one JSON document on out, applying
// nothing. Same environment as `iam migrate`.
func runMigratePlan(out io.Writer) int {
	env := os.Getenv("FAIR_ENV")
	if env == "" {
		env = "production"
	}
	if (os.Getenv("FAIR_REQUIRE_FIPS") != "false" || env == "production") && !fips140.Enabled() {
		fmt.Fprintln(os.Stderr, "iam migrate -plan: FIPS 140 mode is required but not enabled")
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cfg, err := migrate.ConnConfig(env, os.Getenv("FAIR_MIGRATOR_PASSWORD_FILE"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "iam migrate -plan:", err)
		return 1
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "iam migrate -plan: connect:", err)
		return 1
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	p, err := shipped.Plan(ctx, conn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "iam migrate -plan:", err)
		if errors.Is(err, migrate.ErrChecksum) {
			return exitChecksum
		}
		return 1
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(p); err != nil {
		return 1
	}
	return 0
}

func migrateOnce(ctx context.Context, env string) (migrate.Result, error) {
	cfg, err := migrate.ConnConfig(env, os.Getenv("FAIR_MIGRATOR_PASSWORD_FILE"))
	if err != nil {
		return migrate.Result{}, err
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return migrate.Result{}, fmt.Errorf("migrate: connect: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	return shipped.Run(ctx, conn)
}

// migrateSink is the install log (JSON lines) plus the audit trail: the
// migrator records db.migrated as fair_owner (F-002 T-06) once the trail
// exists, which it does after the migrations it has just applied.
func migrateSink(ctx context.Context, env string, sink audit.Emitter) (audit.Emitter, error) {
	cfg, err := migrate.ConnConfig(env, os.Getenv("FAIR_MIGRATOR_PASSWORD_FILE"))
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig(cfg))
	if err != nil {
		return nil, fmt.Errorf("migrate: audit trail: %w", err)
	}
	context.AfterFunc(ctx, pool.Close)
	return audit.WithTrail(sink, audit.Trail{DB: pool, Role: "fair_owner"}), nil
}

func poolConfig(cc *pgx.ConnConfig) *pgxpool.Config {
	pc, _ := pgxpool.ParseConfig("")
	pc.ConnConfig = cc
	pc.MaxConns = 1
	return pc
}
