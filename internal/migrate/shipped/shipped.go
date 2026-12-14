// Package shipped is what a build ships to its database besides the code:
// the embedded migrations and the release content migrate.Run applies after
// them (the permission catalog, the profile packages, the security event
// catalog, the starter library, the calibration bank, the notice kinds and
// the shipped frameworks). `iam migrate` (the chart's hook) and `fairctl
// install`'s step 5 (F-014 T-18d; design §3.4, "Migrations and records
// before the chart") apply the same release through Run.
package shipped

import (
	"context"
	"fmt"
	"io/fs"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/db"
	"github.com/rformer/fair-app/internal/access/catalog"
	"github.com/rformer/fair-app/internal/estimate/bank"
	"github.com/rformer/fair-app/internal/framework/content"
	"github.com/rformer/fair-app/internal/migrate"
	"github.com/rformer/fair-app/internal/notify"
	"github.com/rformer/fair-app/internal/profilepkg"
	"github.com/rformer/fair-app/internal/risk/starter"
	"github.com/rformer/fair-app/pkg/audit"
	"github.com/rformer/fair-app/profiles"
)

// Migrations are the build's migration files.
func Migrations() (fs.FS, error) { return fs.Sub(db.Migrations, "migrations") }

// Release is the build's release content.
func Release() (migrate.Release, error) {
	c, roles, err := catalog.Release()
	if err != nil {
		return migrate.Release{}, err
	}
	payload, err := catalog.SyncPayload(c, roles)
	if err != nil {
		return migrate.Release{}, err
	}
	cat, err := audit.DefaultCatalog()
	if err != nil {
		return migrate.Release{}, err
	}
	events, err := cat.SyncPayload()
	if err != nil {
		return migrate.Release{}, err
	}
	pkgs, err := Packages()
	if err != nil {
		return migrate.Release{}, err
	}
	questions, err := bank.SyncPayload()
	if err != nil {
		return migrate.Release{}, err
	}
	starterLib, err := starter.SyncPayload()
	if err != nil {
		return migrate.Release{}, err
	}
	kinds, err := notify.SyncPayload()
	if err != nil {
		return migrate.Release{}, err
	}
	frameworks, err := content.SyncPayload() // F-013 T-04
	if err != nil {
		return migrate.Release{}, err
	}
	return migrate.Release{Catalog: payload, ProfilePackages: pkgs, Events: events, Starter: starterLib, Bank: questions,
		NoticeKinds: kinds, Frameworks: frameworks}, nil
}

// Packages returns the embedded profile packages, each checked against the
// digest pinned in the embedded manifest (F-015 T-10).
func Packages() ([][]byte, error) {
	dir, err := fs.Sub(profiles.Packages, "packages")
	if err != nil {
		return nil, err
	}
	return profilepkg.LoadRelease(dir, "manifest.json")
}

// Run applies the build's migrations and release content over conn
// (connected as app_migrator).
func Run(ctx context.Context, conn *pgx.Conn) (migrate.Result, error) {
	migrations, err := Migrations()
	if err != nil {
		return migrate.Result{}, err
	}
	rel, err := Release()
	if err != nil {
		return migrate.Result{}, err
	}
	return migrate.Run(ctx, conn, migrations, rel)
}

// Plan reads what Run would do over conn (app_migrator), changing nothing
// (`iam migrate -plan`; fairctl upgrade, F-014 T-28).
func Plan(ctx context.Context, conn *pgx.Conn) (migrate.Plan, error) {
	migrations, err := Migrations()
	if err != nil {
		return migrate.Plan{}, err
	}
	rel, err := Release()
	if err != nil {
		return migrate.Plan{}, err
	}
	return migrate.PlanRun(ctx, conn, migrations, rel)
}

// Event is the db.migrated event of a run, by actor: high when the
// permission catalog changed (admins are notified, F-001 AC-57).
func Event(res migrate.Result, actor string) audit.Event {
	sev := audit.SeverityInfo
	s := res.Sync
	if s.PreviousVersion > 0 && len(s.AddedPermissions)+len(s.RetiredPermissions)+len(s.ReclassifiedPermissions)+len(s.CustomRolesChanged) > 0 {
		sev = audit.SeverityHigh
	}
	return audit.Event{
		Type:     "db.migrated",
		Severity: sev,
		Actor:    actor,
		Attributes: map[string]string{
			"applied":                  strings.Join(res.Applied, ","),
			"catalog_version":          fmt.Sprint(s.Version),
			"catalog_previous":         fmt.Sprint(s.PreviousVersion),
			"added_permissions":        strings.Join(s.AddedPermissions, ","),
			"created_roles":            strings.Join(s.CreatedRoles, ","),
			"versioned_roles":          strings.Join(s.VersionedRoles, ","),
			"retired_permissions":      strings.Join(s.RetiredPermissions, ","),
			"restored_permissions":     strings.Join(s.RestoredPermissions, ","),
			"reclassified_permissions": strings.Join(s.ReclassifiedPermissions, ","),
			"custom_roles_changed":     strings.Join(s.CustomRolesChanged, ","),
			"profiles_imported":        strings.Join(res.Packages.Imported, ","),
			"event_types_added":        strings.Join(res.Events.Added, ","),
			"event_types_retired":      strings.Join(res.Events.Retired, ","),
		},
	}
}
