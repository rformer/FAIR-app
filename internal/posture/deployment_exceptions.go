package posture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/rformer/fair-app/pkg/authz"
)

// Deployment exceptions (F-014 T-16; AC-19, AC-20; design §3.8, D-OQ14;
// migration 0171). A preflight override that is not on the hard floor
// becomes a deployment exception: recorded by the installer
// (posture.add_deployment_exception, as app_migrator), owned and approved by
// the Installer account, expiring after exception.max_duration, signed with
// a row MAC, renewable only here with dual approval, re-checked at expiry.
// The database enforces every rule and emits the events
// posture.deployment_exception_created, _renewed and _expired in the
// transaction that makes the change.

// CheckDeploymentExceptionExpired is the drift check an expired deployment
// exception opens while the scanner still reports its finding.
const CheckDeploymentExceptionExpired = "deployment_exception_expired"

// Re-check outcomes of an expired deployment exception.
const (
	RecheckPending    = "pending"    // no scanner run of the check since the expiry
	RecheckPassed     = "passed"     // the scanner no longer reports the finding
	RecheckFailing    = "failing"    // the scanner still reports it: deployment_exception_expired is open
	RecheckUnverified = "unverified" // Kubernetes access not granted, or a preflight-only check: the next preflight re-checks it
)

// DeploymentException is a recorded preflight override.
type DeploymentException struct {
	ID           string          `json:"exception_id"`
	CheckID      string          `json:"check_id"`
	CheckSource  string          `json:"check_source"` // drift or preflight
	Subject      string          `json:"subject"`
	Severity     string          `json:"severity"`
	Controls     []string        `json:"controls"`
	Finding      json.RawMessage `json:"finding"` // as the preflight report gave it
	Reason       string          `json:"reason"`
	Operator     string          `json:"operator,omitempty"`      // the installer's stated name (install-time records)
	PreflightRun string          `json:"preflight_run,omitempty"` // the run it came from
	Release      string          `json:"release,omitempty"`
	OwnerID      string          `json:"owner_id"`
	ApprovedBy   string          `json:"approved_by"`
	CreatedAt    time.Time       `json:"created_at"`
	ExpiresAt    time.Time       `json:"expires_at"`
	RenewedFrom  string          `json:"renewed_from,omitempty"`
	State        string          `json:"state"` // active, expired, renewed or superseded
	// RecheckRequestedAt and Recheck: set once expired.
	RecheckRequestedAt *time.Time `json:"recheck_requested_at,omitempty"`
	Recheck            string     `json:"recheck,omitempty"`
}

// Open reports whether the exception still stands for an insecure
// deployment: active, or expired while its re-check has not passed.
func (d DeploymentException) Open() bool {
	return d.State == "active" || (d.State == "expired" && d.Recheck != RecheckPassed)
}

const deploymentExceptionColumns = `exception_id::text, check_id, check_source, subject, severity, controls, finding, reason,
	coalesce(operator, ''), coalesce(preflight_run::text, ''), coalesce(release, ''), owner_id::text, approved_by::text, created_at,
	expires_at, coalesce(renewed_from::text, ''), state, recheck_requested_at, coalesce(recheck, '')`

func scanDeploymentException(r pgx.CollectableRow) (DeploymentException, error) {
	var d DeploymentException
	err := r.Scan(&d.ID, &d.CheckID, &d.CheckSource, &d.Subject, &d.Severity, &d.Controls, &d.Finding, &d.Reason, &d.Operator,
		&d.PreflightRun, &d.Release, &d.OwnerID, &d.ApprovedBy, &d.CreatedAt, &d.ExpiresAt, &d.RenewedFrom, &d.State,
		&d.RecheckRequestedAt, &d.Recheck)
	d.CreatedAt, d.ExpiresAt, d.RecheckRequestedAt = d.CreatedAt.UTC(), d.ExpiresAt.UTC(), utcPtr(d.RecheckRequestedAt)
	if d.Controls == nil {
		d.Controls = []string{}
	}
	return d, err
}

// DeploymentExceptions lists every deployment exception, active first.
// Connect as app_posture.
func DeploymentExceptions(ctx context.Context, db Reader) ([]DeploymentException, error) {
	rows, err := db.Query(ctx, "SELECT "+deploymentExceptionColumns+" FROM posture.deployment_exceptions_view()")
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, scanDeploymentException)
	if err != nil {
		return nil, mapErr(err)
	}
	return out, nil
}

// GetDeploymentException returns one exception (pgx.ErrNoRows when none).
func GetDeploymentException(ctx context.Context, db Reader, id string) (DeploymentException, error) {
	rows, err := db.Query(ctx, "SELECT "+deploymentExceptionColumns+" FROM posture.deployment_exceptions_view() WHERE exception_id::text = $1", id)
	if err != nil {
		return DeploymentException{}, mapErr(err)
	}
	return pgx.CollectExactlyOneRow(rows, scanDeploymentException)
}

// ExpiredDeploymentException is an expired exception and its re-check;
// Blocks means fairctl upgrade refuses (the re-check has not passed).
type ExpiredDeploymentException struct {
	ID, CheckID, Subject, Recheck string
	ExpiresAt                     time.Time
	Blocks                        bool
}

// ExpiredDeploymentExceptions lists the expired exceptions (fairctl upgrade,
// T-28, as app_migrator; the Posture page as app_posture).
func ExpiredDeploymentExceptions(ctx context.Context, db Reader) ([]ExpiredDeploymentException, error) {
	rows, err := db.Query(ctx, `SELECT exception_id::text, check_id, subject, expires_at, recheck, blocks FROM posture.expired_deployment_exceptions()`)
	if err != nil {
		return nil, mapErr(err)
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ExpiredDeploymentException, error) {
		var x ExpiredDeploymentException
		err := r.Scan(&x.ID, &x.CheckID, &x.Subject, &x.ExpiresAt, &x.Recheck, &x.Blocks)
		x.ExpiresAt = x.ExpiresAt.UTC()
		return x, err
	})
}

// RequestDeploymentRenewal asks, as p (settings.change), to renew a
// deployment exception; the approval goes to the other holders of
// settings.approve (approval kind deployment_exception.renew). duration 0
// is the exception.max_duration in force.
func (ev Evaluator) RequestDeploymentRenewal(ctx context.Context, p authz.Principal, exceptionID, justification string, duration time.Duration) (Renewal, error) {
	var r Renewal
	err := authz.WithDBContext(ctx, ev.DB, p.DBToken, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT renewal_id, approval_request_id FROM posture.request_deployment_renewal($1, $2, $3)",
			exceptionID, justification, durationArg(duration)).Scan(&r.ID, &r.ApprovalID)
	})
	return r, mapErr(err)
}

// ApplyDeploymentRenewal applies, as p (settings.change), the exception's
// latest pending renewal once approved: a new exception renewed from the
// old one. ErrNotApproved until a second person approved it.
func (ev Evaluator) ApplyDeploymentRenewal(ctx context.Context, p authz.Principal, exceptionID string) (DeploymentException, error) {
	var d DeploymentException
	err := authz.WithDBContext(ctx, ev.DB, p.DBToken, func(tx pgx.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, "SELECT posture.apply_deployment_renewal($1)::text", exceptionID).Scan(&id); err != nil {
			return err
		}
		var err error
		d, err = GetDeploymentException(ctx, tx, id)
		return err
	})
	if err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "AP004" {
			return DeploymentException{}, fmt.Errorf("%w: %s", ErrNotApproved, pg.Message)
		}
		return DeploymentException{}, mapErr(err)
	}
	return d, nil
}

// ExpireDeploymentExceptions marks the exceptions past their expiry expired
// and requests their re-check (posture.deployment_exception_expired is
// recorded in the same transaction). Returns the ids expired now.
func ExpireDeploymentExceptions(ctx context.Context, db *pgxpool.Pool) ([]string, error) {
	var ids []string
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT exception_id::text FROM posture.expire_deployment_exceptions()")
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return nil, mapErr(err)
	}
	return ids, nil
}

// DeploymentExceptionNotices queues the 14-, 7- and 1-day notices now due
// (F-009 kind deployment_exception.expiring). Returns how many.
func DeploymentExceptionNotices(ctx context.Context, db *pgxpool.Pool) (int, error) {
	var n int
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT exception_id FROM posture.deployment_exception_notices()")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			n++
		}
		return rows.Err()
	})
	return n, mapErr(err)
}
