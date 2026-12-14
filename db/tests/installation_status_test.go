package tests

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	inst "github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/installrun"
	"github.com/rformer/fair-app/internal/license/licensetest"
	"github.com/rformer/fair-app/pkg/settings"
)

// testInstallReport is an install report as fairctl records it (step 10).
func testInstallReport(release, manifest string) *installrun.InstallReport {
	return &installrun.InstallReport{Format: installrun.ReportFormat, Release: release, ManifestDigest: manifest,
		PackageDigest: strings.Repeat("cd", 32), InstallationID: testInstallation, CustomerID: "acme", Mode: "self-hosted",
		Profile: settings.ProfileEnterpriseBaseline, Operator: "Ops Olga", Started: "2026-12-01T09:00:00Z", Finished: "2026-12-01T09:24:00Z",
		Decisions: []installrun.ReportDecision{
			{Key: "mode", Value: json.RawMessage(`"self-hosted"`), Status: installrun.Decided},
			{Key: "attestations.node_fips", Value: json.RawMessage(`true`), Attested: true, Status: installrun.AttestedNotVerified,
				Reason: "nodes run RHEL 9 in FIPS mode"},
		},
		Attestations: []installrun.ReportAttestation{{Key: "attestations.node_fips", Reason: "nodes run RHEL 9 in FIPS mode",
			Status: installrun.AttestedNotVerified}},
		Preflight: []installrun.ReportPreflight{{RunID: "6f2c1d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f", Purpose: "install", Result: "passed_with_overrides",
			Digest: strings.Repeat("ef", 32), Started: "2026-12-01T09:01:00Z", Finished: "2026-12-01T09:02:00Z",
			Failures:    []installrun.ReportFinding{{Check: "pod_hardening", Subject: "workload/fair-platform/Deployment/iam", Severity: "high", Overridden: true}},
			NotAssessed: []installrun.ReportFinding{}}},
		Overrides:   []installrun.ReportOverride{{Check: "pod_hardening", Subject: "workload/fair-platform/Deployment/iam", Reason: "vendor fix scheduled for Q1", Applied: true}},
		Provisioned: []installrun.Provisioned{{Step: inst.StepProvision, Items: []string{"bucket fair-audit", "stream FAIR_IAM"}}},
		Steps:       []installrun.ReportStep{{Step: inst.StepVerify, Started: "2026-12-01T09:00:00Z", Finished: "2026-12-01T09:01:00Z", Seconds: 60}},
	}
}

// recordTestInstallation records an installation as fairctl install does
// (app_migrator): the release, decisions (one attested), the install
// report, the installation open; and, with iss, a licence for a year.
func recordTestInstallation(t *testing.T, e *env, iss *licensetest.Issuer) string {
	t.Helper()
	ctx := context.Background()
	c := installer(t, e)
	manifest := strings.Repeat("ab", 32)
	var rid string
	if err := c.QueryRow(ctx, "SELECT install.begin_install($1, 'acme', 'self-hosted', '1.2.3', $2, $3, $4, 'Ops Olga')::text",
		testInstallation, manifest, strings.Repeat("cd", 32), strings.Repeat("0e", 32)).Scan(&rid); err != nil {
		t.Fatal(err)
	}
	for _, d := range []struct {
		key, value string
		attested   bool
		reason     string
	}{
		{"mode", `"self-hosted"`, false, ""},
		{"profile", `"` + settings.ProfileEnterpriseBaseline + `"`, false, ""},
		{"attestations.node_fips", `true`, true, "nodes run RHEL 9 in FIPS mode"},
	} {
		if _, err := c.Exec(ctx, "SELECT install.record_decision($1, $2, $3, $4, 'Ops Olga')", d.key, d.value, d.attested, d.reason); err != nil {
			t.Fatal(err)
		}
	}
	rep := testInstallReport("1.2.3", manifest)
	b, err := rep.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "SELECT install.complete($1, $2, $3, 'Ops Olga')", rid, b, rep.Text()); err != nil {
		t.Fatal(err)
	}
	if iss != nil {
		file := iss.Issue(t, licensetest.License("lic-ui", testInstallation, time.Now().Add(365*24*time.Hour)))
		if _, err := installrun.InstallLicenseFile(ctx, c, iss.Verifier(nil), file, "Ops Olga", ""); err != nil {
			t.Fatal(err)
		}
	}
	return rid
}

// recordTestBackup records a backup set as fairctl or the CronJob does,
// finished at point in time pit (verified) or failed; pit's age moves the
// started and finished times back as a test's clock would.
func recordTestBackup(t *testing.T, e *env, id, purpose, origin string, age time.Duration, failure string) {
	t.Helper()
	ctx := context.Background()
	c := installer(t, e)
	actor := "operator:Ops Olga"
	if origin == "scheduled" {
		actor = "system:backup"
	}
	if _, err := c.Exec(ctx, "SELECT install.begin_backup($1, $2, $3, 's3:fair-backup/sets/', '1.2.3', $4)", id, purpose, origin, actor); err != nil {
		t.Fatal(err)
	}
	if failure != "" {
		if _, err := c.Exec(ctx, "SELECT install.fail_backup($1, $2)", id, failure); err != nil {
			t.Fatal(err)
		}
	} else if _, err := c.Exec(ctx, `SELECT install.finish_backup($1, now() - $2::interval, '[{"name":"postgres","kind":"pg-index"}]', $3)`,
		id, age.String(), strings.Repeat("ab", 32)); err != nil {
		t.Fatal(err)
	}
	e.admin(e.db, "SET session_replication_role = replica; UPDATE install.backup SET started_at = now() - '"+age.String()+"'::interval - interval '5 minutes', "+
		"finished_at = now() - '"+age.String()+"'::interval WHERE set_id = '"+id+"'")
}

// F-014 T-32 (F-014-AC-13, AC-55; design §3.16, §6.1): the Posture API's
// installation status. Without posture.view the routes do not exist (404).
// Before an installation is recorded there is none and no backup. Once
// fairctl recorded one, GET /installation gives the installation, its
// decisions with attested facts marked, and each release with its install
// report as JSON and as text; GET /license its licence without the
// signature; GET /backups the sets newest first with the newest verified
// data set's freshness against backup.max_age_hours (stale, then fresh),
// the last scheduled run (failed) and the newest key snapshot. Nothing in
// the answers is secret.
func TestPostureAPIInstallationStatus(t *testing.T) {
	ae := apiFixture(t, settings.ProfileEnterpriseBaseline)
	e := ae.e
	ctx := context.Background()
	if err := (settings.DBRegistrar{DB: e.posturePool()}).Register(ctx, "F-014", "1", settings.F014Defs()); err != nil {
		t.Fatal(err)
	}
	iss := licensetest.New(t)
	api := licenseAPI(t, ae, iss, ae.mem)

	for _, p := range []string{"/installation", "/backups", "/license", "/preflight"} {
		if r := api.call(t, "nobody", "GET", p, "", nil); r.code != 404 {
			t.Errorf("nobody %s: %d %s", p, r.code, r.raw)
		}
	}
	r := api.call(t, "auditor", "GET", "/installation", "", nil)
	if r.code != 200 || r.body["installation"] != nil || r.body["state"] != "open" || r.raw == "" ||
		!strings.Contains(r.raw, `"releases":[]`) || !strings.Contains(r.raw, `"decisions":[]`) {
		t.Fatalf("before an installation: %d %s", r.code, r.raw)
	}
	r = api.call(t, "auditor", "GET", "/backups", "", nil)
	if fr, _ := r.body["freshness"].(map[string]any); r.code != 200 || fr["state"] != "none" || fr["max_age_hours"] != 24.0 ||
		!strings.Contains(r.raw, `"sets":[]`) || r.body["newest_verified"] != nil {
		t.Fatalf("no backups: %d %s", r.code, r.raw)
	}

	rid := recordTestInstallation(t, e, iss)
	r = api.call(t, "auditor", "GET", "/installation", "", nil)
	inst, _ := r.body["installation"].(map[string]any)
	if r.code != 200 || r.body["state"] != "open" || inst["installation_id"] != testInstallation || inst["mode"] != "self-hosted" {
		t.Fatalf("installation: %d %s", r.code, r.raw)
	}
	var attested []string
	for _, d := range r.body["decisions"].([]any) {
		if m := d.(map[string]any); m["attested"] == true {
			attested = append(attested, m["key"].(string)+": "+m["reason"].(string))
		}
	}
	if strings.Join(attested, ",") != "attestations.node_fips: nodes run RHEL 9 in FIPS mode" {
		t.Errorf("attested: %v", attested)
	}
	rels, _ := r.body["releases"].([]any)
	if len(rels) != 1 {
		t.Fatalf("releases: %s", r.raw)
	}
	rel := rels[0].(map[string]any)
	report, _ := rel["report"].(map[string]any)
	text, _ := rel["report_text"].(string)
	if rel["id"] != rid || rel["outcome"] != "succeeded" || report["format"] != installrun.ReportFormat ||
		!strings.HasPrefix(text, "install report (fair.install-report.v1)\n") || !strings.Contains(text, "attested, not verified") {
		t.Fatalf("release: %v", rel)
	}

	r = api.call(t, "auditor", "GET", "/license", "", nil)
	if lic, _ := r.body["license"].(map[string]any); r.code != 200 || r.body["state"] != "valid" || lic["license_id"] != "lic-ui" ||
		strings.Contains(r.raw, "signature") {
		t.Fatalf("licence: %d %s", r.code, r.raw)
	}

	// Backups: a scheduled set 30 hours old is stale against 24 hours.
	const old, keys, failed, fresh = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222",
		"33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"
	recordTestBackup(t, e, old, "data", "scheduled", 30*time.Hour, "")
	recordTestBackup(t, e, keys, "keys", "manual", 29*time.Hour, "")
	r = api.call(t, "auditor", "GET", "/backups", "", nil)
	fr, _ := r.body["freshness"].(map[string]any)
	if nv, _ := r.body["newest_verified"].(map[string]any); fr["state"] != "stale" || nv["set_id"] != old || fr["age_hours"].(float64) < 29.9 {
		t.Fatalf("stale: %s", r.raw)
	}
	if ks, _ := r.body["newest_key_snapshot"].(map[string]any); ks["set_id"] != keys {
		t.Errorf("key snapshot: %s", r.raw)
	}
	// A failed scheduled run, then a fresh manual set.
	recordTestBackup(t, e, failed, "data", "scheduled", 2*time.Hour, "the backup bucket refused the write")
	recordTestBackup(t, e, fresh, "data", "manual", time.Hour, "")
	r = api.call(t, "auditor", "GET", "/backups", "", nil)
	fr, _ = r.body["freshness"].(map[string]any)
	nv, _ := r.body["newest_verified"].(map[string]any)
	ls, _ := r.body["last_scheduled"].(map[string]any)
	sets, _ := r.body["sets"].([]any)
	if fr["state"] != "fresh" || nv["set_id"] != fresh || ls["set_id"] != failed || ls["error"] != "the backup bucket refused the write" ||
		r.body["failed"] != 1.0 || len(sets) != 4 || sets[0].(map[string]any)["set_id"] != fresh {
		t.Fatalf("fresh: %s", r.raw)
	}
	// The setting decides: at 1 hour the same set is stale.
	if _, err := ae.set.Set(ctx, e.principal("admin"), settings.Request{Key: settings.KeyBackupMaxAge, Value: 1}); err != nil {
		t.Fatal(err)
	}
	if r = api.call(t, "auditor", "GET", "/backups", "", nil); r.body["freshness"].(map[string]any)["state"] != "stale" {
		t.Errorf("at 1 hour: %s", r.raw)
	}

	// No secret in any answer: no signature, no key material, no credential.
	for _, p := range []string{"/installation", "/backups", "/license", "/preflight"} {
		raw := api.call(t, "auditor", "GET", p, "", nil).raw
		for _, bad := range []string{"signature", "PRIVATE KEY", "password", "secret_key"} {
			if strings.Contains(raw, bad) {
				t.Errorf("%s holds %q", p, bad)
			}
		}
	}
	// install.report_texts() is app_posture's (and the owner's) alone.
	for _, role := range []string{"app_rw", "app_gateway", "app_audit", "app_notify", "app_integrate"} {
		if got := e.sqlstate(role, "PERFORM install.report_texts()"); got != "42501" {
			t.Errorf("%s reads the report texts: %s", role, got)
		}
	}
}
