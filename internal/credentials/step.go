package credentials

import (
	"context"
	"time"

	"github.com/rformer/fair-app/internal/dbbootstrap"
	"github.com/rformer/fair-app/internal/installer"
)

// Step runs install step 4 (design §3.4): plan, generate and deliver,
// recorded as the step's states (names and states only) and printed as the
// summary (names, states and public facts only). fairctl install (T-18)
// calls it; the summary goes into the install report.
func Step(ctx context.Context, rec *installer.Recorder, out *installer.Output, s Stores, d *installer.Decisions, now time.Time) (Summary, error) {
	if err := rec.Set(ctx, installer.StepCredentials, installer.StateRunning); err != nil {
		return Summary{}, err
	}
	sum, err := func() (Summary, error) {
		plan, err := Plan(d)
		if err != nil {
			return Summary{}, err
		}
		return Deliver(ctx, s, d, plan, now)
	}()
	if err != nil {
		_ = rec.Set(ctx, installer.StepCredentials, installer.StateFailed)
		return sum, err
	}
	sum.Print(out)
	return sum, rec.Set(ctx, installer.StepCredentials, installer.StateDone)
}

// DatabaseStep runs install step 5: the role bootstrap on the
// administrator's connection to database, with the passwords the
// credentials step delivered (sent as SCRAM verifiers only).
func DatabaseStep(ctx context.Context, rec *installer.Recorder, out *installer.Output, s Stores, conn dbbootstrap.Conn, database string) error {
	if err := rec.Set(ctx, installer.StepDatabase, installer.StateRunning); err != nil {
		return err
	}
	err := func() error {
		pw, err := RolePasswords(ctx, s)
		if err != nil {
			return err
		}
		return dbbootstrap.Run(ctx, conn, database, pw)
	}()
	if err != nil {
		_ = rec.Set(ctx, installer.StepDatabase, installer.StateFailed)
		return err
	}
	out.Fact("database roles", "asserted for database "+database+" (SCRAM-SHA-256 verifiers; no superuser, no BYPASSRLS, no login role owns objects)")
	return rec.Set(ctx, installer.StepDatabase, installer.StateDone)
}
