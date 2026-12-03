package main

import (
	"context"
	"crypto/fips140"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/rformer/fair-app/internal/migrate"
	"github.com/rformer/fair-app/internal/migrate/shipped"
	"github.com/rformer/fair-app/pkg/audit"
	"github.com/rformer/fair-app/pkg/telemetry"
)

// exitChecksum is the exit status for a modified applied migration, kept from
// scripts/db-migrate.sh so operators' runbooks still apply.
const exitChecksum = 3

// runMigrate implements `iam migrate` (F-001 T-02b): apply the embedded
// migrations and the release catalog as app_migrator, then exit.
//
// Environment: FAIR_ENV (default production), FAIR_MIGRATOR_PASSWORD_FILE,
// FAIR_REQUIRE_FIPS, and the libpq connection variables.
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
	emitter, err := migrateSink(ctx, env)
	if err != nil {
		logger.Error("audit sink", "error", err.Error())
		return 1
	}
	if err := emitter.Emit(ctx, shipped.Event(res, "system:migrate")); err != nil {
		logger.Error("audit emit failed", "error", err.Error())
		return 1
	}
	logger.Info("migration complete", "applied", len(res.Applied), "catalog_version", res.Sync.Version)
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
func migrateSink(ctx context.Context, env string) (audit.Emitter, error) {
	sink, err := auditSink()
	if err != nil {
		return nil, err
	}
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
