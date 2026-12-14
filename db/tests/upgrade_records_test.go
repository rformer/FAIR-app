package tests

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/rformer/fair-app/internal/migrate"
	"github.com/rformer/fair-app/internal/migrate/shipped"
	"github.com/rformer/fair-app/internal/preflight"
	"github.com/rformer/fair-app/internal/profilepkg"
	"github.com/rformer/fair-app/internal/upgrade"
	"github.com/rformer/fair-app/pkg/settings"
)

// F-014 T-28 (F-014-AC-31, AC-33, AC-34; design §3.10, §5): upgrade
// records name both releases; an upgrade starts only from the running
// release of an open installation, resumes its own record and refuses
// another; it ends succeeded or failed with the step, the installation
// open again; a rollback returns to the newest upgrade's previous release
// only, once, with a reason that is never a secret; the events carry both
// releases; `iam migrate -plan` on an up-to-date database plans nothing.
func TestUpgradeRecords(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	c := installer(t, e)
	q := func(sql string, args ...any) string {
		t.Helper()
		var s string
		if err := c.QueryRow(ctx, sql, args...).Scan(&s); err != nil {
			return pgState(err)
		}
		return s
	}
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if got := q("SELECT install.begin_upgrade('v1.5.0', $1, NULL, NULL, 'v1.4.0', 'Ops Olga')::text", b); got != "PF035/not_installed" {
		t.Fatalf("before an installation: %s", got)
	}
	inst := q("SELECT install.begin_install($1, 'acme', 'self-hosted', 'v1.4.0', $2, NULL, NULL, 'Ops Olga')::text", testInstallation, a)
	if got := q("SELECT install.begin_upgrade('v1.5.0', $1, NULL, NULL, 'v1.4.0', 'Ops Olga')::text", b); got != "PF035/state" {
		t.Fatalf("while installing: %s", got)
	}
	if _, err := c.Exec(ctx, "SELECT install.finish_release($1::uuid, 'succeeded'), install.set_state('open', 'installed', 'Ops Olga')", inst); err != nil {
		t.Fatal(err)
	}
	db := &upgrade.PG{Conn: c, Operator: "Ops Olga"}
	st, err := db.Status(ctx)
	if err != nil || st.Running == nil || st.Running.Release != "v1.4.0" || st.Installation.State != "open" || st.LastUpgrade != nil {
		t.Fatalf("status %+v %v", st, err)
	}

	for _, sql := range []string{
		"SELECT install.begin_upgrade('v1.5.0', $1, NULL, NULL, 'v1.3.0', 'Ops Olga')::text", // not the running release
	} {
		if got := q(sql, b); got != "PF035/running_release" {
			t.Errorf("%s: %s", sql, got)
		}
	}
	if got := q("SELECT install.record_rollback('v1.4.0', $1, 'r', 'Ops Olga')::text", a); got != "PF035/no_upgrade" {
		t.Errorf("rollback without an upgrade: %s", got)
	}
	up := q("SELECT install.begin_upgrade('v1.5.0', $1, NULL, NULL, 'v1.4.0', 'Ops Olga')::text", b)
	if len(up) != 36 {
		t.Fatalf("begin: %s", up)
	}
	if got := q("SELECT install.begin_upgrade('v1.5.0', $1, NULL, NULL, 'v1.4.0', 'Ops Olga')::text", b); got != up {
		t.Errorf("resume: %s", got)
	}
	if got := q("SELECT install.begin_upgrade('v1.6.0', $1, NULL, NULL, 'v1.4.0', 'Ops Olga')::text", b); got != "PF035/upgrade_unfinished" {
		t.Errorf("another upgrade: %s", got)
	}
	// Writes pause around the migrations only.
	if err := db.PauseWrites(ctx, "Ops Olga"); err != nil {
		t.Fatal(err)
	}
	if got := q("SELECT install.state()"); got != "upgrading" {
		t.Fatalf("state %s", got)
	}
	if got := q("SELECT install.finish_upgrade($1::uuid, 'failed', NULL, 'Ops Olga')::text", up); got != "PF035/failed_step" {
		t.Errorf("failed without a step: %s", got)
	}
	if err := db.Finish(ctx, up, "failed", "chart", "Ops Olga"); err != nil {
		t.Fatal(err)
	}
	if err := db.Finish(ctx, up, "failed", "chart", "Ops Olga"); err != nil {
		t.Errorf("the same end again: %v", err)
	}
	if got := q("SELECT install.finish_upgrade($1::uuid, 'succeeded', NULL, 'Ops Olga')::text", up); got != "PF035/release_finished" {
		t.Errorf("another end: %s", got)
	}
	if got := q("SELECT install.state()"); got != "open" {
		t.Fatalf("after a failed upgrade: %s", got)
	}
	st, _ = db.Status(ctx)
	if st.Running.Release != "v1.4.0" || st.LastUpgrade == nil || st.LastUpgrade.Outcome == nil || *st.LastUpgrade.Outcome != "failed" {
		t.Fatalf("after a failed upgrade %+v", st)
	}

	// The rollback: the previous release only, a reason, never a secret.
	for _, c := range []struct{ rel, reason, want string }{
		{"v1.3.0", "smoke test failed", "PF035/previous_release"},
		{"v1.4.0", " ", "PF035/reason"},
		{"v1.4.0", "token Bearer abcdefghijklmnopqrstuvwx", "PF035/secret"},
	} {
		if got := q("SELECT install.record_rollback($1, $2, $3, 'Ops Olga')::text", c.rel, a, c.reason); got != c.want {
			t.Errorf("rollback to %s (%q): %s", c.rel, c.reason, got)
		}
	}
	rb, err := db.RecordRollback(ctx, upgrade.Release{Release: "v1.4.0", ManifestDigest: a}, "the chart did not become ready", "Ops Olga")
	if err != nil {
		t.Fatal(err)
	}
	if got := q("SELECT install.record_rollback('v1.4.0', $1, 'again', 'Ops Olga')::text", a); got != "PF035/no_upgrade" {
		t.Errorf("a second rollback: %s", got)
	}
	st, _ = db.Status(ctx)
	if st.Running.Release != "v1.4.0" || st.Running.Kind != "rollback" || !st.LastUpgrade.RolledBack {
		t.Fatalf("after the rollback %+v %+v", st.Running, st.LastUpgrade)
	}

	// A later upgrade succeeds from the release the rollback left.
	up2, err := db.Begin(ctx, upgrade.Release{Release: "v1.5.0", ManifestDigest: b}, "v1.4.0", "Ops Olga")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Finish(ctx, up2, "succeeded", "", "Ops Olga"); err != nil {
		t.Fatal(err)
	}
	st, _ = db.Status(ctx)
	if st.Running.Release != "v1.5.0" || st.Running.Kind != "upgrade" {
		t.Fatalf("after the second upgrade %+v", st.Running)
	}
	if got := e.adminQuery("SELECT previous_release FROM install.release WHERE id = '" + rb + "'"); got != "v1.5.0" {
		t.Errorf("the rollback's previous release: %s", got)
	}
	if got := e.adminState("UPDATE install.release SET previous_release = 'v0.1.0' WHERE id = '" + up2 + "'"); !strings.HasPrefix(got, "PF035") {
		t.Errorf("a finished upgrade changed: %s", got)
	}

	// Events with both releases.
	got := e.adminQuery(`SELECT string_agg(body->>'type' || ':' || coalesce(body->'attributes'->>'from_release', '') || '>' ||
		coalesce(body->'attributes'->>'to_release', '') || coalesce(':' || (body->'attributes'->>'failed_step'), ''), ',' ORDER BY id)
		FROM audit.intake WHERE body->>'type' IN ('install.upgrade_started', 'install.upgrade_completed', 'install.upgrade_failed', 'install.rolled_back')`)
	want := "install.upgrade_started:v1.4.0>v1.5.0,install.upgrade_failed:v1.4.0>v1.5.0:chart,install.rolled_back:v1.5.0>v1.4.0," +
		"install.upgrade_started:v1.4.0>v1.5.0,install.upgrade_completed:v1.4.0>v1.5.0"
	if got != want {
		t.Errorf("events\n got %s\nwant %s", got, want)
	}
	if got := e.adminQuery(`SELECT body->'attributes'->>'reason' FROM audit.intake WHERE body->>'type' = 'install.rolled_back'`); got != "the chart did not become ready" {
		t.Errorf("rollback reason %q", got)
	}
	for _, role := range []string{"app_rw", "app_posture", "app_gateway", "app_audit"} {
		if got := e.adminState("SET ROLE " + role + "; PERFORM install.upgrade_status()"); got != "42501" {
			t.Errorf("%s reads the upgrade status: %s", role, got)
		}
	}

	// iam migrate -plan: nothing pending on a migrated database; the
	// release's packages are loaded.
	p, err := shipped.Plan(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Pending) != 0 || p.Applied == 0 || len(p.Packages) == 0 {
		t.Fatalf("plan %+v", p)
	}
	for _, pk := range p.Packages {
		if pk.State != "loaded" {
			t.Errorf("package %s: %s", pk.Package, pk.State)
		}
	}

	// A release with a newer package of the active profile: the package is
	// new and the plan names the settings that change; a migration the
	// database has not run is pending.
	seedPosture(t, e)
	files, _ := releaseFiles(t)
	newer := variant(t, files, settings.ProfileEnterpriseBaseline, "1.12.0", func(s map[string]profilepkg.Setting) {
		x := s[settings.KeyAuthLockoutThreshold]
		x.Default, x.Bound = 4, 4
		s[settings.KeyAuthLockoutThreshold] = x
	})
	migs, err := shipped.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	extra := fstest.MapFS{"9999_future.sql": {Data: []byte("SELECT 1;\n")}}
	all, _ := fs.Glob(migs, "*.sql")
	for _, n := range all {
		b, _ := fs.ReadFile(migs, n)
		extra[n] = &fstest.MapFile{Data: b}
	}
	p, err = migrate.PlanRun(ctx, c, extra, migrate.Release{ProfilePackages: [][]byte{newer}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Pending, []string{"9999_future"}) || len(p.Packages) != 1 || p.Packages[0].State != "new" ||
		p.ActiveProfile != settings.ProfileEnterpriseBaseline+"@1.11.0" || p.NewerProfile != settings.ProfileEnterpriseBaseline+"@1.12.0" {
		t.Fatalf("plan %+v", p)
	}
	if len(p.ProfileChanges) != 1 || p.ProfileChanges[0].Key != settings.KeyAuthLockoutThreshold || p.ProfileChanges[0].Change != "changed" ||
		string(p.ProfileChanges[0].ToDefault) != "4" {
		t.Fatalf("changes %+v", p.ProfileChanges)
	}
	// A recorded migration whose file changed stops the plan, as it stops
	// iam migrate.
	extra["0179_upgrades.sql"] = &fstest.MapFile{Data: []byte("-- changed\n")}
	if _, err := migrate.PlanRun(ctx, c, extra, migrate.Release{}); !errors.Is(err, migrate.ErrChecksum) {
		t.Fatalf("a changed migration: %v", err)
	}
}

// F-014 T-28: the upgrade's preflight run is recorded as fairctl upgrade
// records it (upgrade.PG.RecordPreflight, as app_migrator): the run, its
// overrides as deployment exceptions, and the events in the same
// transaction submitted as fair_owner (the first kind run failed here:
// audit.submit refused app_migrator inside the transaction).
func TestUpgradeRecordPreflight(t *testing.T) {
	ae := apiFixture(t, settings.ProfileEnterpriseBaseline)
	e := ae.e
	ctx := context.Background()
	rep := overriddenReport([3]string{"pod_hardening", preflight.SourceDrift, "workload/fair-platform/Deployment/iam"})
	rep.Purpose = preflight.PurposeUpgrade
	db := &upgrade.PG{Conn: installer(t, e), Operator: "Ops Olga"}
	rec, err := db.RecordPreflight(ctx, rep)
	if err != nil {
		t.Fatal(err)
	}
	if got := e.adminQuery("SELECT count(*) FROM posture.deployment_exception WHERE preflight_run = '" + rec.RunID + "'"); got != "1" {
		t.Errorf("deployment exceptions: %s", got)
	}
	if got := e.adminQuery(`SELECT string_agg(body->>'type' || ':' || (body->'attributes'->>'run_id'), ',' ORDER BY id) FROM audit.intake
		WHERE body->>'type' IN ('install.preflight_run', 'install.preflight_override')`); got !=
		"install.preflight_run:"+rec.RunID+",install.preflight_override:"+rec.RunID {
		t.Errorf("events: %s", got)
	}
}
