package tests

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rformer/fair-app/internal/posture"
	"github.com/rformer/fair-app/pkg/settings"
)

// F-014 T-25 (F-014-AC-41; design §3.11; migration 0177): the drift check
// backup_freshness. Nothing before an installation is recorded; once the
// newest verified data set (or, with none, the installation's record) is
// older than backup.max_age_hours, backup:newest_verified opens high and
// is queued for the holders of drift.acknowledge (Platform Admins) through
// posture.finding_outbox; a failed scheduled run opens
// backup:last_scheduled_run. A fresh verified set and a verified scheduled
// run resolve them. The value in force is read: tightening the setting
// makes a set stale. Key snapshots and manual failures do not count as
// data backups or scheduled runs; SaaS reports nothing.
func TestBackupFreshness(t *testing.T) {
	ctx := context.Background()
	de := driftFixture(t)
	e := de.e
	if err := (settings.DBRegistrar{DB: e.posturePool()}).Register(ctx, "F-014", "1", settings.F014Defs()); err != nil {
		t.Fatal(err)
	}
	c := installer(t, e)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := c.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	const (
		stale    = "backup_freshness backup:newest_verified"
		failed   = "backup_freshness backup:last_scheduled_run"
		set1     = "a1111111-1111-4111-8111-111111111111"
		set2     = "a2222222-2222-4222-8222-222222222222"
		set3     = "a3333333-3333-4333-8333-333333333333"
		set4     = "a4444444-4444-4444-8444-444444444444"
		set5     = "a5555555-5555-4555-8555-555555555555"
		keysSet  = "a6666666-6666-4666-8666-666666666666"
		manualKO = "a7777777-7777-4777-8777-777777777777"
	)
	digest := strings.Repeat("cd", 32)
	verified := func(id, origin, purpose, at string) {
		t.Helper()
		exec("SELECT install.begin_backup($1, $2, $3, 's3:fair-backup/', 'v1', 'system:backup')", id, purpose, origin)
		exec(`SELECT install.finish_backup($1, now() - $2::interval, '[{"name":"postgres","kind":"pg-index"}]', $3)`, id, at, digest)
	}
	failedRun := func(id, origin string) {
		t.Helper()
		exec("SELECT install.begin_backup($1, 'data', $2, 's3:fair-backup/', 'v1', 'system:backup')", id, origin)
		exec("SELECT install.fail_backup($1, 'the destination refused the upload')", id)
	}

	// Before an installation is recorded: nothing to back up yet.
	wantIDs(t, "no installation", ids(de.scan(t).Findings))
	exec("SELECT install.record_installation($1, 'acme', 'self-hosted', 'Ops Olga')", testInstallation)
	wantIDs(t, "just installed", ids(de.scan(t).Findings))

	// Stale: no verified set a day after the installation.
	e.admin(e.db, "SET session_replication_role = replica; UPDATE install.installation SET created_at = now() - interval '25 hours'")
	res := de.scan(t)
	wantIDs(t, "stale, never backed up", ids(res.Opened), stale)
	if res.Opened[0].Severity != "high" || res.Opened[0].Kind != "app" {
		t.Errorf("finding: %+v", res.Opened[0])
	}
	if got := e.adminQuery("SELECT string_agg(check_id || ':' || severity, ',') FROM posture.finding_outbox WHERE check_id = 'backup_freshness'"); got != "backup_freshness:high" {
		t.Errorf("notice queued: %q", got)
	}
	// The finding's notice goes to the holders of drift.acknowledge: the
	// Platform Admins (admin, admin2).
	if got := e.adminQuery("SELECT string_agg(email, ',' ORDER BY email) FROM iam.app_user u WHERE iam.holds_permission(u.id, 'drift.acknowledge', NULL)"); got != "admin2@example.test,admin@example.test" {
		t.Errorf("drift.acknowledge holders: %q", got)
	}
	if ev := de.mem.OfType(posture.EventDriftDetected); len(ev) != 1 || ev[0].Severity != "high" || ev[0].Attributes["check_id"] != posture.CheckBackupFreshness {
		t.Errorf("drift_detected: %+v", ev)
	}

	// A key snapshot is not a data backup; an old data set is still stale.
	verified(keysSet, "manual", "keys", "1 hour")
	verified(set1, "manual", "data", "30 hours")
	if res := de.scan(t); len(res.Opened) != 0 || len(res.Resolved) != 0 {
		t.Fatalf("key snapshot or old set changed findings: %v %v", ids(res.Opened), ids(res.Resolved))
	}

	// Recovered: a fresh verified set.
	verified(set2, "scheduled", "data", "1 hour")
	wantIDs(t, "fresh set", ids(de.scan(t).Resolved), stale)
	wantIDs(t, "open after a fresh set", de.open(t))

	// Failed: the last scheduled run failed (a manual failure does not count).
	failedRun(manualKO, "manual")
	wantIDs(t, "manual failure", ids(de.scan(t).Findings))
	failedRun(set3, "scheduled")
	res = de.scan(t)
	wantIDs(t, "scheduled failure", ids(res.Opened), failed)
	var detail map[string]any
	if err := json.Unmarshal(res.Opened[0].Detail, &detail); err != nil || detail["set_id"] != set3 || detail["error"] != "the destination refused the upload" {
		t.Errorf("detail: %s %v", res.Opened[0].Detail, err)
	}
	// A verified manual set does not clear a failed schedule.
	verified(set4, "manual", "data", "0 hours")
	wantIDs(t, "manual set after a failure", ids(de.scan(t).Findings), failed)
	// The next scheduled run verified: recovered.
	verified(set5, "scheduled", "data", "0 hours")
	wantIDs(t, "scheduled run verified", ids(de.scan(t).Resolved), failed)

	// The value in force decides: six hours makes a two-hour-old set fine
	// and an eight-hour-old one stale.
	if r, err := de.set.Set(ctx, e.principal("admin"), settings.Request{Key: settings.KeyBackupMaxAge, Value: json.RawMessage(`6`)}); err != nil || r.Outcome != settings.Applied {
		t.Fatalf("tighten: %+v %v", r, err)
	}
	wantIDs(t, "within six hours", ids(de.scan(t).Findings))
	e.admin(e.db, "SET session_replication_role = replica; UPDATE install.backup SET point_in_time = now() - interval '8 hours' WHERE state = 'verified'")
	wantIDs(t, "older than six hours", ids(de.scan(t).Opened), stale)

	// SaaS backups are the platform's own: nothing is reported.
	e.admin(e.db, "SET session_replication_role = replica; UPDATE install.installation SET mode = 'saas'")
	wantIDs(t, "saas", ids(de.scan(t).Resolved), stale)

	// Only the posture service reads the check.
	for _, role := range []string{"app_rw", "app_gateway", "app_audit", "app_notify", "app_integrate"} {
		if got := e.adminState("SET ROLE " + role + "; PERFORM * FROM posture.backup_scan()"); got != "42501" {
			t.Errorf("%s runs posture.backup_scan: %s", role, got)
		}
		if got := e.adminState("SET ROLE " + role + "; PERFORM * FROM install.backup_freshness()"); got != "42501" {
			t.Errorf("%s runs install.backup_freshness: %s", role, got)
		}
	}
}
