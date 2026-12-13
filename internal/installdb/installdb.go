// Package installdb holds the installation's database records that both
// fairctl install's step 5 (internal/installrun's Bootstrap, F-014 T-18d)
// and a SaaS instance's migration Job (SaaS, F-014 T-34b; `iam migrate`)
// write as app_migrator: the installation with its install release
// record, the deployment mode and the posture seed. It links no Kubernetes
// or Helm code (ADR-019), so the services' images may use it.
package installdb

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/posture"
	"github.com/rformer/fair-app/pkg/audit"
)

// Release is a verified release, as an install release record names it.
type Release struct {
	Release        string `json:"release"`
	ManifestDigest string `json:"manifest_digest"` // SHA-256 of release-manifest.json
	PackageDigest  string `json:"package_digest"`  // SHA-256 of package-manifest.json
	// ComponentDefinitionDigest is the SHA-256 of the package's
	// compliance/component-definition.json (F-014 T-29, AC-46): the
	// posture exports reference it.
	ComponentDefinitionDigest string `json:"component_definition_digest,omitempty"`
}

// AsOwner runs f in a transaction as fair_owner (the installer's role, as
// `iam migrate` and `risk currency set` take it).
func AsOwner(ctx context.Context, conn *pgx.Conn, f func(tx pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE fair_owner"); err != nil {
			return err
		}
		return f(tx)
	})
}

// BeginInstall records the installation and its install release record
// (install.begin_install; the same again returns the same record) and
// returns the record's id: step 5's database:installation part.
func BeginInstall(ctx context.Context, conn *pgx.Conn, installationID, customerID, mode string, rel Release, operator string) (string, error) {
	var id string
	err := conn.QueryRow(ctx, "SELECT install.begin_install($1, $2, $3, $4, $5, $6, $7, $8)::text", installationID, customerID,
		mode, rel.Release, rel.ManifestDigest, Nullable(rel.PackageDigest), Nullable(rel.ComponentDefinitionDigest), operator).Scan(&id)
	return id, err
}

// SetMode records the deployment mode (posture.set_deployment_mode, as
// fair_owner): step 5's database:mode part.
func SetMode(ctx context.Context, conn *pgx.Conn, mode string) error {
	return AsOwner(ctx, conn, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "SELECT posture.set_deployment_mode($1)", mode)
		return err
	})
}

// SeedProfile seeds profile once (posture seed, as fair_owner; nil when it
// is seeded already); a seed of another profile is refused. Step 5's
// database:seed part.
func SeedProfile(ctx context.Context, conn *pgx.Conn, em audit.Emitter, actor, profile string) (*posture.Seeded, error) {
	var out *posture.Seeded
	err := AsOwner(ctx, conn, func(tx pgx.Tx) error {
		var seeded, version string
		err := tx.QueryRow(ctx, "SELECT profile_id, version FROM posture.seeded_profile()").Scan(&seeded, &version)
		switch {
		case err == nil && seeded == profile:
			return nil
		case err == nil:
			return fmt.Errorf("posture is seeded with %s, not %s", seeded, profile)
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		s, err := posture.SeedTx(ctx, tx, em, actor, profile, "")
		if err == nil {
			out = &s
		}
		return err
	})
	return out, err
}

// Nullable is s, or SQL NULL when blank.
func Nullable(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return &s
}
