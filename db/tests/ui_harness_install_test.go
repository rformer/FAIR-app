package tests

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/license/licensetest"
	"github.com/rformer/fair-app/internal/preflight"
	"github.com/rformer/fair-app/pkg/settings"
)

// harnessLicenseFile is where the UI harness writes a renewed licence for
// web/e2e/installation.spec.ts to install (git-ignored).
var harnessLicenseFile = filepath.Join("..", "..", "web", ".harness-license.json")

// seedInstallation builds what the Posture page's installation sections
// show (F-014 T-32): an installation recorded as fairctl install does, with
// an attested fact and its install report, a licence valid for a year,
// a preflight run with an override (a deployment exception), backup sets
// (a verified scheduled set, a key snapshot, a failed scheduled run, a
// fresh manual set) and backup.max_age_hours registered. It returns the
// issuer whose key the Posture API must trust, and writes a renewal for
// the issuer to web/.harness-license.json.
func seedInstallation(t *testing.T, e *env) *licensetest.Issuer {
	t.Helper()
	ctx := context.Background()
	if err := (settings.DBRegistrar{DB: e.posturePool()}).Register(ctx, "F-014", "1", settings.F014Defs()); err != nil {
		t.Fatal(err)
	}
	iss := licensetest.New(t)
	recordTestInstallation(t, e, iss)
	run := "6f2c1d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f"
	rep := overriddenReport([3]string{"pod_hardening", preflight.SourceDrift, "workload/fair-platform/Deployment/iam"})
	rec, err := rep.Record(run)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := installer(t, e).Exec(ctx, "SELECT install.record_preflight($1, $2, $3, $4, $5, $6, $7, $8)", rec.RunID, rec.Release, rec.Purpose,
		rec.Started, rec.Finished, rec.Result, rec.Report, rec.Digest); err != nil {
		t.Fatal(err)
	}
	if _, err := recordOverrides(t, e, run, rep); err != nil {
		t.Fatal(err)
	}
	recordTestBackup(t, e, "11111111-1111-4111-8111-111111111111", "data", "scheduled", 30*time.Hour, "")
	recordTestBackup(t, e, "22222222-2222-4222-8222-222222222222", "keys", "manual", 29*time.Hour, "")
	recordTestBackup(t, e, "33333333-3333-4333-8333-333333333333", "data", "scheduled", 6*time.Hour, "the backup bucket refused the write")
	recordTestBackup(t, e, "44444444-4444-4444-8444-444444444444", "data", "manual", 2*time.Hour, "")
	renewal := iss.Issue(t, licensetest.License("lic-renewal", testInstallation, time.Now().Add(2*365*24*time.Hour)))
	// Readable by the browser run, which is another user than the harness's
	// container; the file is a throwaway test licence, not a secret.
	if err := os.WriteFile(harnessLicenseFile, renewal, 0o644); err != nil { //nolint:gosec // G306: see above
		t.Fatal(err)
	}
	t.Log("installation seeded")
	return iss
}
