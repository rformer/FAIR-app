package posture

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// LicenseTransition is a licence transition recorded by LicenseSweep (kind:
// expiring_60 ... expiring_7, ended, grace, limited) or the notice it
// queued (notice: license.expiring:<days>, license.grace, license.limited).
type LicenseTransition struct {
	LicenseID string
	Kind      string
	Notice    string
}

// LicenseSweep records the current licence's transitions once each, with
// their audit events, and queues one notice for the latest milestone
// crossed (F-014 T-21, AC-25, AC-26, AC-28; install.license_sweep, as
// app_posture). The posture service runs it in its notices loop.
func LicenseSweep(ctx context.Context, db *pgxpool.Pool) ([]LicenseTransition, error) {
	var out []LicenseTransition
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT license_id, coalesce(kind, ''), coalesce(notice, '') FROM install.license_sweep()")
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (LicenseTransition, error) {
			var t LicenseTransition
			return t, r.Scan(&t.LicenseID, &t.Kind, &t.Notice)
		})
		return err
	})
	return out, mapErr(err)
}
