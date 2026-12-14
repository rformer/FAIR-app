package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	auditsvc "github.com/rformer/fair-app/internal/audit"
	"github.com/rformer/fair-app/internal/audit/evidence"
	"github.com/rformer/fair-app/internal/decommission"
	"github.com/rformer/fair-app/pkg/audit"
)

// F-014 T-30 (F-014-AC-47 to AC-50; design §3.14): uninstall and
// decommissioning in the database and the trail.

func openInstallation(t *testing.T, e *env) *pgx.Conn {
	t.Helper()
	c := installer(t, e)
	for _, sql := range []string{
		fmt.Sprintf("SELECT install.record_installation('%s', 'acme', 'self-hosted', 'Ops Olga')", testInstallation),
		"SELECT install.set_state('open', 'installed', 'Ops Olga')",
	} {
		if _, err := c.Exec(context.Background(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	return c
}

// TestDecommissionRecords: only fairctl (app_migrator) records an
// uninstall, starts decommissioning and records final exports, each with
// its event; an uninstall leaves the installation's state as it is and is
// refused while installing; decommissioning starts once from open or
// closed; final exports are recorded only while decommissioning, never with
// a secret, append-only, the latest per kind in the status with the root
// business unit.
func TestDecommissionRecords(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	for _, role := range []string{"app_rw", "app_audit", "app_posture", "app_gateway", "app_notify", "app_integrate"} {
		for _, call := range []string{"install.record_uninstall('[]', 'x')", "install.decommission_start('x', 'y')",
			"install.record_final_export('risk', 'f', 'x', 1, '{}', 'y')", "install.decommission_status()"} {
			if got := e.adminState("SET ROLE " + role + "; PERFORM " + call); got != "42501" {
				t.Errorf("%s calls %s: %s", role, call, got)
			}
		}
	}
	c := installer(t, e)
	scan := func(sql string, args ...any) (string, string) {
		t.Helper()
		var s string
		err := c.QueryRow(ctx, sql, args...).Scan(&s)
		return s, pgState(err)
	}
	kept := `[{"what":"the database","where":"database fair on db.example.com"},{"what":"the backups","where":"bucket fair-backups"}]`
	if _, st := scan("SELECT install.record_uninstall($1::jsonb, 'Ops Olga')", kept); st != "PF035/not_installed" {
		t.Fatalf("no installation: %s", st)
	}
	if _, err := c.Exec(ctx, fmt.Sprintf("SELECT install.record_installation('%s', 'acme', 'self-hosted', 'Ops Olga')", testInstallation)); err != nil {
		t.Fatal(err)
	}
	if _, st := scan("SELECT install.record_uninstall($1::jsonb, 'Ops Olga')", kept); st != "PF035/installing" {
		t.Fatalf("while installing: %s", st)
	}
	if _, st := scan("SELECT install.decommission_start('end', 'Ops Olga')::text"); st != "PF035/state_move" {
		t.Fatalf("decommissioning while installing: %s", st)
	}
	if _, err := c.Exec(ctx, "SELECT install.set_state('open', 'installed', 'Ops Olga')"); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]any{
		"no operator": {kept, " "}, "not a list": {`{"what":"x"}`, "Ops Olga"},
		"a secret": {`[{"what":"the keys","where":"Bearer abcdefghijklmnopqrstuv"}]`, "Ops Olga"},
	} {
		if _, st := scan("SELECT install.record_uninstall($1::jsonb, $2)", args...); !strings.HasPrefix(st, "PF035/") {
			t.Errorf("%s: %s", name, st)
		}
	}
	if s, st := scan("SELECT install.record_uninstall($1::jsonb, 'Ops Olga')", kept); st != "ok" || s != "open" {
		t.Fatalf("uninstall: %s %s", s, st)
	}
	if got := e.adminQuery("SELECT state FROM install.installation"); got != "open" {
		t.Fatalf("uninstall changed the state to %s", got)
	}
	evs := trailIntake(t, e, "install.uninstalled")
	if len(evs) != 1 || !strings.Contains(fmt.Sprint(evs[0]["attributes"]), "the database, the backups") || evs[0]["actor"] != "operator:Ops Olga" ||
		evs[0]["severity"] != "high" {
		t.Fatalf("install.uninstalled: %v", evs)
	}

	// Final exports only while decommissioning.
	if _, st := scan("SELECT install.record_final_export('risk', 'risk-export.json', $1, 10, '{}', 'Ops Olga')::text", strings.Repeat("a", 64)); st != "PF035/not_decommissioning" {
		t.Fatalf("an export before decommissioning: %s", st)
	}
	if _, st := scan("SELECT install.decommission_start('contract ended', ' ')::text"); st != "PF035/operator" {
		t.Fatalf("no operator: %s", st)
	}
	first, st := scan("SELECT install.decommission_start('contract ended', 'Ops Olga')::text")
	if st != "ok" {
		t.Fatal(st)
	}
	again, st := scan("SELECT install.decommission_start('another reason', 'Ops Olga')::text")
	if st != "ok" || again != first {
		t.Fatalf("a second start: %s %s (first %s)", again, st, first)
	}
	if evs := trailIntake(t, e, "install.decommission_started"); len(evs) != 1 || !strings.Contains(fmt.Sprint(evs[0]["attributes"]), "contract ended") {
		t.Fatalf("install.decommission_started: %v", evs)
	}
	for i, sum := range []string{strings.Repeat("a", 64), strings.Repeat("b", 64)} {
		if _, st := scan("SELECT install.record_final_export('risk', 'risk-export.json', $1, $2, '{\"id\":\"x\"}', 'Ops Olga')::text", sum, int64(10+i)); st != "ok" {
			t.Fatal(st)
		}
	}
	if _, st := scan("SELECT install.record_final_export('audit', 'audit-export.zip', $1, 5, '{\"note\":\"Bearer abcdefabcdefabcdef1234\"}', 'Ops Olga')::text",
		strings.Repeat("c", 64)); st != "PF035/secret" {
		t.Errorf("a secret in a final export's details: %s", st)
	}
	if got := e.adminState("UPDATE install.final_export SET size = 1"); got != "PF035" {
		t.Errorf("a final export changed: %s", got)
	}
	if got := e.adminState("DELETE FROM install.final_export"); got != "PF035" {
		t.Errorf("a final export deleted: %s", got)
	}
	raw, st := scan("SELECT install.decommission_status()::text")
	if st != "ok" {
		t.Fatal(st)
	}
	s, err := decommission.ParseStatus([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	root := e.adminQuery("SELECT id FROM iam.bu WHERE parent_id IS NULL")
	if s.InstallationID != testInstallation || s.State != "decommissioning" || s.RootBU != root || s.StartedAt == nil || s.Operator != "Ops Olga" ||
		len(s.Exports) != 1 || s.Exports[0].SHA256 != strings.Repeat("b", 64) || s.Exports[0].Size != 11 {
		t.Fatalf("status %+v", s)
	}
	if evs := trailIntake(t, e, "install.final_export_recorded"); len(evs) != 2 {
		t.Fatalf("install.final_export_recorded: %d", len(evs))
	}
	// Uninstalling a decommissioning installation leaves it decommissioning.
	if s, st := scan("SELECT install.record_uninstall('[]', 'Ops Olga')"); st != "ok" || s != "decommissioning" {
		t.Fatalf("uninstall while decommissioning: %s %s", s, st)
	}
}

// trailIntake returns the events of a type submitted to the trail (intake
// or sequenced), oldest first.
func trailIntake(t *testing.T, e *env, typ string) []map[string]any {
	t.Helper()
	raw := e.adminQuery(fmt.Sprintf(`SELECT coalesce(jsonb_agg(b ORDER BY s), '[]') FROM (
		SELECT convert_from(body, 'UTF8')::jsonb AS b, seq AS s FROM audit.record WHERE type = '%[1]s'
		UNION ALL SELECT body, 9223372036854775807 FROM audit.intake WHERE body->>'type' = '%[1]s') x`, typ))
	var out []map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestDecommissionFinalRun (AC-48, AC-49): while decommissioning, the whole
// trail's evidence export is requested by the installer over every
// business unit and verifies against the trail's checkpoint keys; the
// final run is refused while a legal hold is active and before
// decommissioning; it sequences what waits, closes the last segment,
// archives every segment whatever its age, each locked until its newest
// record's total retention at least, leaves no record in the database,
// verifies the archives, and adds nothing to the trail after its last
// checkpoint (its events are returned for the decommissioning record).
func TestDecommissionFinalRun(t *testing.T) {
	ctx := context.Background()
	xe := newExportEnv(t, auditAPIFixture(t))
	e := xe.e
	submitN(t, e, "early", 4)
	xe.closeSegment(t)
	submitN(t, e, "late", 3)
	xe.closeSegment(t)
	submitN(t, e, "open", 2) // left in intake and the open segment

	c := openInstallation(t, e)
	cp := *xe.exporter.Checkpointer
	keep := audit.NewMemory()
	run := auditsvc.FinalRun{Sequencer: xe.seq, Checkpointer: cp,
		Archiver: auditsvc.Archiver{DB: xe.pool, Store: xe.store, Audit: keep, Retention: func() (time.Duration, time.Duration) { return testOnline, testTotal }},
		Verifier: auditsvc.Verifier{DB: xe.pool, Audit: keep, Archive: xe.store}}

	// Not while open: neither the request nor the run.
	if _, err := auditsvc.FinalExportRequest(ctx, xe.pool, "decommissioning"); pgState(err) != "PF003" {
		t.Fatalf("an export request while open: %v", err)
	}
	if _, err := run.Run(ctx); err == nil || !strings.Contains(err.Error(), "decommissioning") {
		t.Fatalf("a final run while open: %v", err)
	}
	if _, err := c.Exec(ctx, "SELECT install.decommission_start('contract ended', 'Ops Olga')"); err != nil {
		t.Fatal(err)
	}

	// The whole trail's export, by the installer over every business unit.
	id, err := auditsvc.FinalExportRequest(ctx, xe.pool, "final export before decommissioning")
	if err != nil {
		t.Fatal(err)
	}
	if got := e.adminQuery("SELECT (requested_by = iam.installer_user()) || '/' || (cardinality(scope_bus) = (SELECT count(*) FROM iam.bu)) || '/' || filter::text FROM audit.export WHERE id = '" + id + "'"); got != "true/true/{}" {
		t.Fatalf("the final export request: %s", got)
	}
	res, err := xe.exporter.Run(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := xe.store.read(res.Object)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := auditsvc.PlatformKeys(ctx, rolePool(t, e, "app_migrator"))
	if err != nil {
		t.Fatal(err)
	}
	vr, err := evidence.VerifyExport(bytes.NewReader(bundle), int64(len(bundle)), keys)
	if err != nil || !vr.Pinned || vr.Records < 9 {
		t.Fatalf("the final export: %+v %v", vr, err)
	}

	// A legal hold stops the run before anything is archived.
	hold := xe.placeHold(t, "admin", map[string]string{"target": "test:a"})
	if _, err := run.Run(ctx); !errors.Is(err, auditsvc.ErrLegalHold) {
		t.Fatalf("under a hold: %v", err)
	}
	if n := e.adminQuery("SELECT count(*) FROM audit.archive"); n != "0" {
		t.Fatalf("archived under a hold: %s", n)
	}
	if r := xe.do(t, "admin", "POST", "/holds/"+hold+"/release", idem(), map[string]any{"reason": "settled"}); r.code != 200 {
		t.Fatalf("release: %d %s", r.code, r.raw)
	}

	before := e.adminQuery("SELECT max(segment) FROM audit.checkpoint")
	fr, err := run.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	st, err := auditsvc.ReadFinalState(ctx, xe.pool)
	if err != nil || st.Online != 0 || st.Intake != 0 || st.Holds != 0 {
		t.Fatalf("left in the database: %+v %v", st, err)
	}
	if !fr.Verified.OK || len(fr.Archives) < 3 || fmt.Sprint(fr.Last.Segment) == before {
		t.Fatalf("final run: %+v", fr)
	}
	// Each archive is locked until its newest record's total retention.
	locks := e.adminQuery(fmt.Sprintf(`SELECT count(*) FROM audit.archive WHERE destroy_after < newest_at + interval '%d hours'`, int(testTotal.Hours())))
	if locks != "0" {
		t.Errorf("%s archives would leave their retention early", locks)
	}
	for _, a := range fr.Archives {
		until, ok := xe.store.locks[a.Object]
		if !ok || until.Before(a.DestroyAfter) {
			t.Errorf("segment %d is not locked in the store until %s", a.Segment, a.DestroyAfter)
		}
	}
	// Nothing after the last checkpoint: the run's events are its own.
	if got := e.adminQuery("SELECT count(*) FROM audit.intake"); got != "0" {
		t.Errorf("%s events reached the trail after its last checkpoint", got)
	}
	types := map[string]int{}
	for _, ev := range fr.Events {
		types[ev.Type]++
	}
	if types["audit.checkpoint"] != 1 || types["audit.records_archived"] < 3 {
		t.Errorf("the run's events: %v", types)
	}
	// A second run finds nothing to do and still verifies.
	fr2, err := run.Run(ctx)
	if err != nil || len(fr2.Archived) != 0 || !fr2.Verified.OK {
		t.Fatalf("a second run: %+v %v", fr2, err)
	}
}
