package preflight

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Overrides as deployment exceptions (F-014 T-16; AC-19, AC-20; design §3.8,
// D-OQ14). An override applied by Run (never on the hard floor, never in
// SaaS) lets the install or upgrade proceed past a failed finding; once the
// database exists, fairctl records each overridden finding as a deployment
// exception through posture.add_deployment_exception (app_migrator), which
// re-checks the same rules: owner and approver the Installer account, the
// operator's stated name in the record, expiring after the profile's
// exception.max_duration, signed with a row MAC, and the event
// posture.deployment_exception_created. The report keeps listing the
// overrides as it did.

// DeploymentException is one overridden finding to record.
type DeploymentException struct {
	Check   string          // the check's identifier
	Source  string          // SourceDrift or SourcePreflight
	Subject string          // the finding's subject
	Finding json.RawMessage // the finding as the report gives it (hard_floor false)
	Reason  string          // the override's reason
}

// ErrNoOverrides is returned by DeploymentExceptions for a report that
// refused or passed without an override: there is nothing to record.
var ErrNoOverrides = errors.New("preflight: the run applied no override")

// DeploymentExceptions are the report's overridden findings, in report
// order: one per finding an applied override covers. A refused run records
// nothing (the install stops), and neither does a SaaS run (no override
// applies there).
func (r *Report) DeploymentExceptions() ([]DeploymentException, error) {
	if r.Result != PassedWithOverrides {
		return nil, ErrNoOverrides
	}
	if r.Mode == ModeSaaS {
		return nil, errors.New("preflight: SaaS allows no override")
	}
	var out []DeploymentException
	for _, c := range r.Checks {
		for _, f := range c.Findings {
			if !f.Overridden {
				continue
			}
			if f.HardFloor || f.NotAssessed {
				return nil, fmt.Errorf("preflight: %s on %s is overridden but on the hard floor or not assessed", c.ID, f.Subject)
			}
			reason := ""
			for _, o := range r.Overrides {
				if o.Applied && o.Check == c.ID && o.Subject == f.Subject {
					reason = o.Reason
					break
				}
			}
			if reason == "" {
				return nil, fmt.Errorf("preflight: %s on %s is overridden without a reason", c.ID, f.Subject)
			}
			b, err := json.Marshal(f)
			if err != nil {
				return nil, err
			}
			out = append(out, DeploymentException{Check: c.ID, Source: c.Source, Subject: f.Subject, Finding: b, Reason: reason})
		}
	}
	if len(out) == 0 {
		return nil, ErrNoOverrides
	}
	return out, nil
}

// Querier runs a statement returning one row (a pgx connection, pool or
// transaction connected as app_migrator).
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// RecordDeploymentExceptions records a run's overrides as deployment
// exceptions, as operator (the installer's stated name), and returns their
// identifiers in report order. rec is the run's record (Record), so each
// exception names the run and release it came from; recording the same
// run again returns the same exceptions (fairctl install -resume). Run it
// inside the caller's transaction to record all or nothing.
func RecordDeploymentExceptions(ctx context.Context, db Querier, rec *Record, operator string, r *Report) ([]string, error) {
	if rec == nil || rec.RunID == "" {
		return nil, errors.New("preflight: record the run first (Record)")
	}
	des, err := r.DeploymentExceptions()
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(des))
	for _, d := range des {
		var id string
		if err := db.QueryRow(ctx, "SELECT posture.add_deployment_exception($1, $2, $3, $4, $5, $6, $7, $8)::text",
			d.Check, d.Source, d.Subject, d.Finding, d.Reason, operator, rec.RunID, rec.Release).Scan(&id); err != nil {
			return nil, fmt.Errorf("preflight: recording the override of %s on %s: %w", d.Check, d.Subject, err)
		}
		ids = append(ids, id)
	}
	return ids, nil
}
