package upgrade

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/install"
	"github.com/rformer/fair-app/internal/installdb"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/migrate"
	"github.com/rformer/fair-app/internal/migrate/shipped"
	"github.com/rformer/fair-app/internal/posture"
	"github.com/rformer/fair-app/internal/preflight"
	"github.com/rformer/fair-app/pkg/audit"
)

// PG is Database and RollbackDatabase over an app_migrator connection
// (migration 0179's install.upgrade_status, begin_upgrade, finish_upgrade,
// record_rollback; the posture, licence and backup readers granted to
// app_migrator). Events the Go code records (db.migrated, the scanner's
// consent, install.preflight_run) go to the trail as fair_owner in their
// transaction; audit failures fail closed.
type PG struct {
	Conn *pgx.Conn
	// Operator is the operator's stated name (actor operator:<name>).
	Operator string
	// MigratePlan and MigrateRun default to the build's (shipped): fairctl
	// upgrades to the release it was built with.
	MigratePlan func(ctx context.Context, conn *pgx.Conn) (migrate.Plan, error)
	MigrateRun  func(ctx context.Context, conn *pgx.Conn) (migrate.Result, error)
}

func (d *PG) actor() string { a, _ := installer.OperatorActor(d.Operator); return a }

func (d *PG) emitter() (audit.Emitter, error) {
	cat, err := audit.DefaultCatalog()
	if err != nil {
		return nil, err
	}
	return audit.WithTrail(audit.Validating{Next: audit.NewMemory(), Catalog: cat}, audit.Trail{DB: d.Conn, Role: "fair_owner"}), nil
}

// Status implements Database.
func (d *PG) Status(ctx context.Context) (Status, error) {
	var b []byte
	if err := d.Conn.QueryRow(ctx, "SELECT install.upgrade_status()").Scan(&b); err != nil {
		return Status{}, err
	}
	var s Status
	if err := json.Unmarshal(b, &s); err != nil {
		return Status{}, fmt.Errorf("upgrade: install.upgrade_status: %w", err)
	}
	return s, nil
}

// UpdatesUntil implements Database.
func (d *PG) UpdatesUntil(ctx context.Context) (string, error) {
	s, err := install.LicenseStatus(ctx, d.Conn)
	if err != nil || s.License == nil {
		return "", err
	}
	return s.License.UpdatesUntil, nil
}

// Backups implements Database (install.backups, newest first).
func (d *PG) Backups(ctx context.Context) ([]Backup, error) {
	rows, err := d.Conn.Query(ctx, "SELECT set_id::text, purpose, state, finished_at FROM install.backups(50)")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Backup, error) {
		var b Backup
		err := r.Scan(&b.SetID, &b.Purpose, &b.State, &b.FinishedAt)
		return b, err
	})
}

// ExpiredExceptions implements Database.
func (d *PG) ExpiredExceptions(ctx context.Context) ([]ExpiredException, error) {
	rows, err := d.Conn.Query(ctx, `SELECT exception_id::text, check_id, subject, expires_at, recheck, blocks
		FROM posture.expired_deployment_exceptions()`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ExpiredException, error) {
		var e ExpiredException
		err := r.Scan(&e.ID, &e.Check, &e.Subject, &e.ExpiresAt, &e.Recheck, &e.Blocks)
		return e, err
	})
}

// Consent implements Database.
func (d *PG) Consent(ctx context.Context) (Consent, error) {
	var c Consent
	err := installdb.AsOwner(ctx, d.Conn, func(tx pgx.Tx) error {
		st, err := posture.AccessStatusOf(ctx, tx)
		c = Consent{State: st.State, Digest: st.Digest}
		return err
	})
	return c, err
}

// Plan implements Database.
func (d *PG) Plan(ctx context.Context) (migrate.Plan, error) {
	if d.MigratePlan != nil {
		return d.MigratePlan(ctx, d.Conn)
	}
	return shipped.Plan(ctx, d.Conn)
}

// Begin implements Database.
func (d *PG) Begin(ctx context.Context, to Release, from, operator string) (string, error) {
	var id string
	err := d.Conn.QueryRow(ctx, "SELECT install.begin_upgrade($1, $2, $3, $4, $5, $6)::text", to.Release, to.ManifestDigest,
		installdb.Nullable(to.PackageDigest), installdb.Nullable(to.ComponentDefinitionDigest), from, operator).Scan(&id)
	return id, err
}

// PauseWrites implements Database.
func (d *PG) PauseWrites(ctx context.Context, operator string) error {
	_, err := d.Conn.Exec(ctx, "SELECT install.set_state('upgrading', 'upgrade: migrations running', $1)", operator)
	return err
}

// ResumeWrites implements Database.
func (d *PG) ResumeWrites(ctx context.Context, operator string) error {
	_, err := d.Conn.Exec(ctx, "SELECT install.set_state('open', 'upgrade: migrations applied', $1)", operator)
	return err
}

// Migrate implements Database: the release's migrations and content, then
// db.migrated in the trail.
func (d *PG) Migrate(ctx context.Context) (migrate.Result, error) {
	run := d.MigrateRun
	if run == nil {
		run = shipped.Run
	}
	res, err := run(ctx, d.Conn)
	if err != nil {
		return res, err
	}
	em, err := d.emitter()
	if err != nil {
		return res, err
	}
	return res, em.Emit(ctx, shipped.Event(res, d.actor()))
}

// RecordConsent implements Database.
func (d *PG) RecordConsent(ctx context.Context, action, reason string) error {
	em, err := d.emitter()
	if err != nil {
		return err
	}
	return installdb.AsOwner(ctx, d.Conn, func(tx pgx.Tx) error {
		_, err := posture.DecideK8sAccessTx(ctx, tx, em, action, reason, d.actor())
		return err
	})
}

// Finish implements Database.
func (d *PG) Finish(ctx context.Context, id, outcome, failedStep, operator string) error {
	_, err := d.Conn.Exec(ctx, "SELECT install.finish_upgrade($1::uuid, $2, $3, $4)", id, outcome, installdb.Nullable(failedStep), operator)
	return err
}

// RecordRollback implements RollbackDatabase.
func (d *PG) RecordRollback(ctx context.Context, to Release, reason, operator string) (string, error) {
	var id string
	err := d.Conn.QueryRow(ctx, "SELECT install.record_rollback($1, $2, $3, $4)::text", to.Release, to.ManifestDigest, reason, operator).Scan(&id)
	return id, err
}

// RecordPreflight records the upgrade's preflight run (install.preflight,
// purpose upgrade), its events (install.preflight_run, one
// install.preflight_override per override) and its overrides as deployment
// exceptions (design §3.8), in one transaction.
func (d *PG) RecordPreflight(ctx context.Context, rep *preflight.Report) (*preflight.Record, error) {
	id, err := preflight.NewRunID()
	if err != nil {
		return nil, err
	}
	rec, err := rep.Record(id)
	if err != nil {
		return nil, err
	}
	em, err := d.emitter()
	if err != nil {
		return nil, err
	}
	err = pgx.BeginFunc(ctx, d.Conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT install.record_preflight($1, $2, $3, $4, $5, $6, $7, $8)", rec.RunID, rec.Release, rec.Purpose,
			rec.Started, rec.Finished, rec.Result, rec.Report, rec.Digest); err != nil {
			return err
		}
		if rec.Result == preflight.PassedWithOverrides { // as app_migrator (posture.add_deployment_exception)
			if _, err := preflight.RecordDeploymentExceptions(ctx, tx, rec, d.Operator, rep); err != nil {
				return err
			}
		}
		// The events in the same transaction, submitted as fair_owner as
		// the installer's own transactions do (audit.Trail.Role is not
		// taken inside a caller's transaction).
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE fair_owner"); err != nil {
			return err
		}
		ctx := audit.WithTx(ctx, tx)
		if err := em.Emit(ctx, audit.Event{Type: "install.preflight_run", Severity: audit.SeverityHigh, Actor: d.actor(),
			Target: "preflight_run:" + rec.RunID, Attributes: map[string]string{"run_id": rec.RunID, "release": rec.Release,
				"purpose": rec.Purpose, "result": rec.Result, "digest": rec.Digest}}); err != nil {
			return err
		}
		for _, o := range rep.Overrides {
			if err := em.Emit(ctx, audit.Event{Type: "install.preflight_override", Severity: audit.SeverityHigh, Actor: d.actor(),
				Target: "preflight_run:" + rec.RunID, Reason: o.Reason, Attributes: map[string]string{"run_id": rec.RunID,
					"check_id": o.Check, "subject": o.Subject, "applied": fmt.Sprint(o.Applied)}}); err != nil {
				return err
			}
		}
		return nil
	})
	return rec, err
}

// Now is the database's clock (backups are dated by it).
func (d *PG) Now(ctx context.Context) (time.Time, error) {
	var t time.Time
	err := d.Conn.QueryRow(ctx, "SELECT now()").Scan(&t)
	return t, err
}
