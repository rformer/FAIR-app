package tests

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/approvals"
	"github.com/rformer/fair-app/internal/oscal"
	"github.com/rformer/fair-app/internal/posture"
	"github.com/rformer/fair-app/internal/preflight"
	"github.com/rformer/fair-app/pkg/audit"
	"github.com/rformer/fair-app/pkg/settings"
)

// F-014 T-16 (F-014-AC-19, AC-20; design §3.7, §3.8, D-OQ14): preflight
// overrides recorded as deployment exceptions (migration 0171).

const installerID = "00000000-0000-4000-8000-00000000f001"

// overriddenReport is a preflight run that passed with every named finding
// overridden: [check, source, subject] each.
func overriddenReport(overrides ...[3]string) *preflight.Report {
	r := &preflight.Report{Format: preflight.Format, Release: "1.2.3", Purpose: preflight.PurposeInstall, Mode: preflight.ModeSelfHosted,
		Profile: settings.ProfileEnterpriseBaseline, Started: "2026-11-28T10:00:00Z", Finished: "2026-11-28T10:01:00Z",
		Result: preflight.PassedWithOverrides}
	for _, o := range overrides {
		r.Checks = append(r.Checks, preflight.CheckResult{ID: o[0], Title: o[0], Source: o[1], Controls: []string{"CM-7"},
			Result: preflight.ResultOverridden, Observations: []preflight.Observation{},
			Findings: []preflight.Finding{{Subject: o[2], Severity: "high", Controls: []string{"CM-7", "AC-6(10)"},
				Detail: json.RawMessage(`{"problems":["runs as root"]}`), Remediation: "Run as non-root.", Overridden: true}}})
		r.Overrides = append(r.Overrides, preflight.OverrideResult{Override: preflight.Override{Check: o[0], Subject: o[2],
			Reason: "vendor fix scheduled for Q1"}, Applied: true})
	}
	return r
}

// recordOverrides records a report's overrides as fairctl does (app_migrator).
func recordOverrides(t *testing.T, e *env, runID string, r *preflight.Report) ([]string, error) {
	t.Helper()
	rec, err := r.Record(runID)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	err = pgx.BeginFunc(context.Background(), installer(t, e), func(tx pgx.Tx) error {
		var err error
		ids, err = preflight.RecordDeploymentExceptions(context.Background(), tx, rec, "Ops Olga", r)
		return err
	})
	return ids, err
}

// moveDeployment changes a deployment exception's times as a test's clock
// would: past the rules (replica mode, as the owner), then signed again as
// the posture functions would sign it, so the row MAC stays valid.
func moveDeployment(e *env, id, set string) {
	e.t.Helper()
	e.admin(e.db, "SET session_replication_role = replica; UPDATE posture.deployment_exception SET "+set+" WHERE id = '"+id+"'; "+
		"UPDATE posture.deployment_exception d SET row_mac = authz.hmac(posture.deployment_exception_mac_input(d), m.secret, 'sha256') "+
		"FROM posture.mac_key m WHERE m.key_id = d.mac_key_id AND d.id = '"+id+"'")
}

// scannerReport records a scan of check reporting a failed finding on each
// subject, as posture's ScannerService does.
func scannerReport(t *testing.T, e *env, check string, subjects ...string) {
	t.Helper()
	fs := []map[string]any{}
	for _, s := range subjects {
		fs = append(fs, map[string]any{"check_id": check, "severity": "high", "controls": []string{"CM-7"}, "subject": s,
			"detail": map[string]any{}, "remediation": "Run as non-root."})
	}
	b, _ := json.Marshal(fs)
	err := pgx.BeginFunc(context.Background(), e.posturePool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(context.Background(), "SELECT count(*) FROM posture.sync_drift_findings($1, $2, 'deployment')", []string{check}, b); err != nil {
			return err
		}
		_, err := tx.Exec(context.Background(), "SELECT posture.record_scanner_report('scanner-1', now(), now(), $1, '[]', $2)", []string{check}, len(fs))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func grantK8sAccess(e *env) {
	e.t.Helper()
	mustAs(e, "app_posture", "SELECT posture.decide_k8s_access('granted', NULL, '"+strings.Repeat("a", 64)+"', 'system:installer')")
}

func eventCount(e *env, typ, target string) string {
	return e.adminQuery("SELECT count(*) FROM audit.intake WHERE body ->> 'type' = '" + typ + "' AND body ->> 'target' = '" + target + "'")
}

func deploymentState(e *env, id string) string {
	return e.adminQuery("SELECT state FROM posture.deployment_exception WHERE id = '" + id + "'")
}

// TestDeploymentExceptions: the lifecycle end to end. fairctl records the
// overrides (owner and approver the Installer, the operator named, 90 days,
// signed, audited; a resume records nothing twice); the Posture API lists
// them with the preflight runs; notices at 14, 7, 1 days; renewal with dual
// approval; expiry requests a re-check, and the scanner's next run decides
// it: still failing opens deployment_exception_expired and blocks upgrades,
// passing resolves it; the POA&M and Assessment Results carry them.
func TestDeploymentExceptions(t *testing.T) {
	ae := apiFixture(t, settings.ProfileEnterpriseBaseline)
	e := ae.e
	ctx := context.Background()
	pool := e.posturePool()
	run := "6f2c1d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f"
	rep := overriddenReport([3]string{"pod_hardening", preflight.SourceDrift, "workload/fair-platform/Deployment/iam"},
		[3]string{"kubernetes_version", preflight.SourcePreflight, "cluster"})
	recorded, err := recordOverrides(t, e, run, rep)
	if err != nil || len(recorded) != 2 {
		t.Fatalf("record: %v %v", recorded, err)
	}
	pod, kv := recorded[0], recorded[1]
	if got := e.adminQuery(`SELECT owner_id || ':' || approved_by || ':' || operator || ':' || state || ':' || preflight_run || ':' || release || ':' ||
		(expires_at - created_at = interval '90 days') || ':' || check_source FROM posture.deployment_exception WHERE id = '` + pod + `'`); got !=
		installerID+":"+installerID+":Ops Olga:active:"+run+":1.2.3:true:drift" {
		t.Fatalf("recorded: %s", got)
	}
	if got := eventCount(e, "posture.deployment_exception_created", "deployment_exception:"+pod); got != "1" {
		t.Fatalf("created events: %s", got)
	}
	if got := e.adminQuery(`SELECT (body ->> 'actor') || ':' || (body ->> 'severity') || ':' || (body #>> '{attributes,check_id}') FROM audit.intake
		WHERE body ->> 'target' = 'deployment_exception:` + pod + `'`); got != "operator:Ops Olga:high:pod_hardening" {
		t.Fatalf("created event: %s", got)
	}
	// fairctl install -resume: the same exceptions, nothing recorded twice.
	again, err := recordOverrides(t, e, run, rep)
	if err != nil || strings.Join(again, ",") != strings.Join(recorded, ",") {
		t.Fatalf("resume: %v %v", again, err)
	}
	if got := e.adminQuery("SELECT count(*) FROM audit.intake WHERE body ->> 'type' = 'posture.deployment_exception_created'"); got != "2" {
		t.Fatalf("created events after resume: %s", got)
	}
	// A later run while the exception is active: it stands.
	if later, err := recordOverrides(t, e, "7a2c1d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f", rep); err != nil || later[0] != pod {
		t.Fatalf("later run: %v %v", later, err)
	}
	if got := mustAs(e, "app_posture", "SELECT count(*) FROM posture.mac_mismatches()"); got != "0" {
		t.Fatalf("%s MAC mismatches", got)
	}

	// The Posture API (design §6.1).
	rec, _ := rep.Record(run)
	c := installer(t, e)
	if _, err := c.Exec(ctx, "SELECT install.record_preflight($1, $2, $3, $4, $5, $6, $7, $8)", rec.RunID, rec.Release, rec.Purpose, rec.Started,
		rec.Finished, rec.Result, rec.Report, rec.Digest); err != nil {
		t.Fatal(err)
	}
	r := ae.call(t, "auditor", "GET", "/deployment-exceptions", "", nil)
	if list, _ := r.body["deployment_exceptions"].([]any); r.code != 200 || len(list) != 2 {
		t.Fatalf("list: %d %s", r.code, r.raw)
	}
	if r := ae.call(t, "auditor", "GET", "/deployment-exceptions/"+pod, "", nil); r.code != 200 || r.body["check_id"] != "pod_hardening" ||
		r.body["operator"] != "Ops Olga" || r.body["state"] != "active" {
		t.Fatalf("get: %d %s", r.code, r.raw)
	}
	if r := ae.call(t, "auditor", "GET", "/preflight", "", nil); r.code != 200 || len(r.body["runs"].([]any)) != 1 ||
		len(r.body["deployment_exceptions"].([]any)) != 2 {
		t.Fatalf("preflight: %d %s", r.code, r.raw)
	}
	for _, p := range []string{"/deployment-exceptions", "/deployment-exceptions/" + pod, "/preflight"} {
		if r := ae.call(t, "nobody", "GET", p, "", nil); r.code != 404 {
			t.Errorf("nobody %s: %d", p, r.code)
		}
	}
	if r := ae.call(t, "auditor", "GET", "/deployment-exceptions/9b2c1d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f", "", nil); r.code != 404 {
		t.Errorf("unknown id: %d", r.code)
	}

	// Notices (14, 7, 1 days): six days left sends the 7-day notice once.
	moveDeployment(e, pod, "expires_at = now() + interval '6 days'")
	if n, err := posture.DeploymentExceptionNotices(ctx, pool); err != nil || n != 1 {
		t.Fatalf("notices: %d %v", n, err)
	}
	if n, _ := posture.DeploymentExceptionNotices(ctx, pool); n != 0 {
		t.Fatal("notice sent twice")
	}
	if got := e.adminQuery("SELECT payload ->> 'days_before' FROM posture.notice_outbox WHERE kind = 'deployment_exception.expiring'"); got != "7" {
		t.Fatalf("notice: %s", got)
	}

	// Renewal with dual approval.
	r = ae.call(t, "auditor", "POST", "/deployment-exceptions/"+pod+"/renew", "auto", map[string]any{"justification": "still waiting"})
	if r.code != 403 {
		t.Fatalf("auditor renewal: %d %s", r.code, r.raw)
	}
	r = ae.call(t, "admin", "POST", "/deployment-exceptions/"+pod+"/renew", "auto", map[string]any{"justification": "vendor fix slipped to Q2", "duration": "720h"})
	if r.code != 202 {
		t.Fatalf("renew: %d %s", r.code, r.raw)
	}
	approval, _ := r.body["approval_id"].(string)
	if r := ae.call(t, "admin", "POST", "/deployment-exceptions/"+pod+"/apply", "auto", nil); r.code != 409 {
		t.Fatalf("apply before approval: %d %s", r.code, r.raw)
	}
	appr := approvals.Service{DB: e.appPool()}
	if _, err := appr.Decide(ctx, e.principal("admin"), approval, true, ""); !errors.Is(err, approvals.ErrSelfApproval) {
		t.Fatalf("self-approval: %v", err)
	}
	if _, err := appr.Decide(ctx, e.principal("admin2"), approval, true, ""); err != nil {
		t.Fatal(err)
	}
	r = ae.call(t, "admin", "POST", "/deployment-exceptions/"+pod+"/apply", "auto", map[string]any{"reason": "approved"})
	if r.code != 200 || r.body["renewed_from"] != pod || r.body["owner_id"] != e.principal("admin").UserID ||
		r.body["approved_by"] != e.principal("admin2").UserID || r.body["state"] != "active" {
		t.Fatalf("apply: %d %s", r.code, r.raw)
	}
	renewed := r.body["exception_id"].(string)
	if got := e.adminQuery("SELECT (expires_at - created_at = interval '30 days') FROM posture.deployment_exception WHERE id = '" + renewed + "'"); got != "t" {
		t.Fatalf("renewed for 30 days: %s", got)
	}
	if deploymentState(e, pod) != "renewed" || eventCount(e, "posture.deployment_exception_renewed", "deployment_exception:"+renewed) != "1" {
		t.Fatalf("after renewal: %s", deploymentState(e, pod))
	}
	if r := ae.call(t, "admin", "POST", "/deployment-exceptions/"+pod+"/renew", "auto", map[string]any{"justification": "again"}); r.code != 409 {
		t.Fatalf("renewing a renewed exception: %d", r.code)
	}

	// The scanner reports the finding while the exception stands.
	grantK8sAccess(e)
	scannerReport(t, e, "pod_hardening", "workload/fair-platform/Deployment/iam")

	// Exports carry both open exceptions.
	s, err := posture.LoadExportSnapshot(ctx, pool)
	if err != nil || len(s.DeploymentExceptions) != 2 {
		t.Fatalf("snapshot: %d %v", len(s.DeploymentExceptions), err)
	}
	b, err := posture.ExportPOAM(s)
	if err != nil {
		t.Fatal(err)
	}
	doc, kind, err := oscal.Parse(b)
	if err != nil || kind != oscal.POAM {
		t.Fatalf("POA&M: %v %v", kind, err)
	}
	items := 0
	for _, it := range doc.PlanOfActionAndMilestones.PoamItems {
		if strings.HasPrefix(it.Title, "Deployment exception: ") {
			items++
		}
	}
	if items != 2 {
		t.Fatalf("POA&M deployment items: %d", items)
	}
	ar, err := posture.ExportAssessmentResults(s)
	if err != nil {
		t.Fatal(err)
	}
	if k, err := oscal.Validate(ar); err != nil || k != oscal.AssessmentResults || !strings.Contains(string(ar), "Not satisfied, excepted") {
		t.Fatalf("Assessment Results: %v %v", k, err)
	}

	// Expiry: marked expired, re-check requested, audited.
	moveDeployment(e, renewed, "created_at = now() - interval '31 days', expires_at = now() - interval '1 second'")
	moveDeployment(e, kv, "created_at = now() - interval '91 days', expires_at = now() - interval '1 second'")
	expired, err := posture.ExpireDeploymentExceptions(ctx, pool)
	if err != nil || len(expired) != 2 {
		t.Fatalf("expire: %v %v", expired, err)
	}
	if eventCount(e, "posture.deployment_exception_expired", "deployment_exception:"+renewed) != "1" {
		t.Fatal("no expiry event")
	}
	recheck := func(id string) string {
		d, err := posture.GetDeploymentException(ctx, pool, id)
		if err != nil {
			t.Fatal(err)
		}
		return d.State + ":" + d.Recheck
	}
	// Not yet re-checked by the scanner; the preflight-only check waits for the next preflight.
	if recheck(renewed) != "expired:pending" || recheck(kv) != "expired:unverified" {
		t.Fatalf("recheck: %s %s", recheck(renewed), recheck(kv))
	}
	d := posture.Drift{DB: pool, Audit: audit.NewMemory()}
	scan := func() []string {
		res, err := d.Scan(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return ids(res.Opened)
	}
	scan()
	// The scanner's next run still finds it: the high finding opens, upgrades are blocked.
	scannerReport(t, e, "pod_hardening", "workload/fair-platform/Deployment/iam")
	if recheck(renewed) != "expired:failing" {
		t.Fatalf("recheck after scan: %s", recheck(renewed))
	}
	wantIDs(t, "expired and failing", scan(), "deployment_exception_expired deployment_exception:"+renewed)
	if got := e.adminQuery("SELECT severity FROM posture.drift_finding WHERE check_id = 'deployment_exception_expired' AND status = 'open'"); got != "high" {
		t.Fatalf("finding severity: %s", got)
	}
	blocking := func() string {
		xs, err := posture.ExpiredDeploymentExceptions(ctx, installer(t, e))
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, x := range xs {
			if x.Blocks {
				out = append(out, x.CheckID)
			}
		}
		return strings.Join(out, ",")
	}
	if got := blocking(); got != "pod_hardening,kubernetes_version" && got != "kubernetes_version,pod_hardening" {
		t.Fatalf("blocking: %s", got)
	}
	if s, _ := posture.LoadExportSnapshot(ctx, pool); len(s.DeploymentExceptions) != 2 {
		t.Fatalf("open after expiry: %d", len(s.DeploymentExceptions))
	}
	// Fixed: the scanner no longer reports it; the finding resolves, nothing blocks on it.
	scannerReport(t, e, "pod_hardening")
	if recheck(renewed) != "expired:passed" {
		t.Fatalf("recheck after the fix: %s", recheck(renewed))
	}
	res, err := d.Scan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wantIDs(t, "resolved", ids(res.Resolved), "deployment_exception_expired deployment_exception:"+renewed)
	if got := blocking(); got != "kubernetes_version" {
		t.Fatalf("blocking after the fix: %s", got)
	}
	if r := ae.call(t, "admin", "POST", "/deployment-exceptions/"+renewed+"/renew", "auto", map[string]any{"justification": "x"}); r.code != 409 {
		t.Fatalf("renewing a passed exception: %d", r.code)
	}
	if got := mustAs(e, "app_posture", "SELECT count(*) FROM posture.mac_mismatches()"); got != "0" {
		t.Fatalf("%s MAC mismatches", got)
	}
	// A new override of the expired preflight check supersedes it.
	if later, err := recordOverrides(t, e, "8b2c1d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f",
		overriddenReport([3]string{"kubernetes_version", preflight.SourcePreflight, "cluster"})); err != nil || later[0] == kv {
		t.Fatalf("new override: %v %v", later, err)
	}
	if deploymentState(e, kv) != "superseded" || blocking() != "" {
		t.Fatalf("superseded: %s, blocking %s", deploymentState(e, kv), blocking())
	}
}

// TestSTRIDEF014Overrides (design §7, "E: an override hides an insecure
// deployment"): no override below the hard floor, none in SaaS; only the
// installer (app_migrator) records one; the rows cannot be edited, and a
// tampered row is reported by its MAC; renewal needs a second approver; an
// expired override whose check still fails opens a high finding.
func TestSTRIDEF014Overrides(t *testing.T) {
	ae := apiFixture(t, settings.ProfileEnterpriseBaseline)
	e := ae.e
	ctx := context.Background()
	c := installer(t, e)
	add := func(finding string) string {
		var id string
		err := c.QueryRow(ctx, `SELECT posture.add_deployment_exception('pod_hardening', 'drift', 'workload/x', $1, 'reason', 'Ops Olga',
			gen_random_uuid(), '1.2.3')::text`, finding).Scan(&id)
		if err != nil {
			return pgState(err)
		}
		return id
	}
	// The hard floor: refused, also when the finding does not say.
	if got := add(`{"subject": "workload/x", "hard_floor": true}`); got != "PF036/hard_floor" {
		t.Errorf("hard floor: %s", got)
	}
	if got := add(`{"subject": "workload/x"}`); got != "PF036/finding" {
		t.Errorf("floor unstated: %s", got)
	}
	if got := add(`{"subject": "workload/y", "hard_floor": false}`); got != "PF036/finding" {
		t.Errorf("another subject: %s", got)
	}
	if got := add(`{"subject": "workload/x", "hard_floor": false, "not_assessed": true}`); got != "PF036/not_assessed" {
		t.Errorf("not assessed: %s", got)
	}
	// The preflight itself refuses an override on the floor (internal/preflight
	// TestOverridesAndHardFloor), and a report with one records nothing.
	floor := overriddenReport([3]string{"plaintext_secrets", preflight.SourceDrift, "workload/fair-platform/Deployment/iam"})
	floor.Checks[0].Findings[0].HardFloor = true
	if _, err := recordOverrides(t, e, "6f2c1d3e-4b5a-4c6d-8e7f-0a1b2c3d4e50", floor); err == nil {
		t.Error("an override on the floor was recorded")
	}
	// SaaS: none at all.
	e.mustOwner("SELECT posture.set_deployment_mode('saas')")
	if got := add(`{"subject": "workload/x", "hard_floor": false}`); got != "PF036/saas" {
		t.Errorf("saas: %s", got)
	}
	e.mustOwner("SELECT posture.set_deployment_mode('self-hosted')")
	id := add(`{"subject": "workload/x", "hard_floor": false, "severity": "high", "controls": ["CM-7"]}`)
	if len(id) != 36 {
		t.Fatalf("add: %s", id)
	}
	// Only the installer records; nobody writes the table.
	for _, role := range []string{"app_rw", "app_posture", "app_gateway", "app_audit", "app_notify", "app_integrate"} {
		if got := e.sqlstate(role, "PERFORM posture.add_deployment_exception('pod_hardening', 'drift', 'w', '{}', 'r', 'o', NULL, NULL)"); got != "42501" {
			t.Errorf("%s adds: %s", role, got)
		}
	}
	for _, role := range []string{"app_migrator", "app_posture", "app_rw"} {
		if got := e.sqlstate(role, "UPDATE posture.deployment_exception SET expires_at = expires_at + interval '1 year'"); got != "42501" {
			t.Errorf("%s updates: %s", role, got)
		}
	}
	// Even the owner cannot extend or delete one; the rules hold for every role.
	if got := e.adminState("UPDATE posture.deployment_exception SET expires_at = expires_at + interval '1 year' WHERE id = '" + id + "'"); got != "PF036" {
		t.Errorf("extend: %s", got)
	}
	if got := e.adminState("DELETE FROM posture.deployment_exception WHERE id = '" + id + "'"); got != "PF036" {
		t.Errorf("delete: %s", got)
	}
	if got := e.adminState("UPDATE posture.deployment_exception SET state = 'renewed' WHERE id = '" + id + "'; " +
		"UPDATE posture.deployment_exception SET state = 'active' WHERE id = '" + id + "'"); got != "PF036" {
		t.Errorf("renewed back to active: %s", got)
	}
	// Tampering past the rules (triggers off): the row MAC reports it.
	e.admin(e.db, "SET session_replication_role = replica; UPDATE posture.deployment_exception SET expires_at = expires_at + interval '1 year' WHERE id = '"+id+"'")
	d := posture.Drift{DB: e.posturePool(), Audit: audit.NewMemory()}
	res, err := d.Scan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wantIDs(t, "tampered", ids(res.Opened), "row_mac_mismatch deployment_exception:"+id)
	if res.Opened[0].Severity != "critical" {
		t.Errorf("tamper finding %s", res.Opened[0].Severity)
	}

	// Renewal needs a second approver.
	var other string
	if err := c.QueryRow(ctx, `SELECT posture.add_deployment_exception('network_policy', 'drift', 'namespace/fair-platform',
		'{"subject": "namespace/fair-platform", "hard_floor": false}', 'reason', 'Ops Olga', gen_random_uuid(), '1.2.3')::text`).Scan(&other); err != nil {
		t.Fatal(err)
	}
	ev := posture.Evaluator{DB: e.posturePool(), Audit: audit.NewMemory()}
	rn, err := ev.RequestDeploymentRenewal(ctx, e.principal("admin"), other, "the network team needs a week", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ev.ApplyDeploymentRenewal(ctx, e.principal("admin"), other); !errors.Is(err, posture.ErrNotApproved) {
		t.Fatalf("unapproved apply: %v", err)
	}
	if _, err := (approvals.Service{DB: e.appPool()}).Decide(ctx, e.principal("admin"), rn.ApprovalID, true, ""); !errors.Is(err, approvals.ErrSelfApproval) {
		t.Fatalf("self-approval: %v", err)
	}
	if _, err := (approvals.Service{DB: e.appPool()}).Decide(ctx, e.principal("auditor"), rn.ApprovalID, true, ""); err == nil {
		t.Fatal("approved without settings.approve")
	}
	if _, err := ev.RequestDeploymentRenewal(ctx, e.principal("auditor"), other, "x", 0); !errors.Is(err, posture.ErrNotPermitted) {
		t.Fatalf("auditor renewal: %v", err)
	}

	// Expiry with the check still failing opens the high finding.
	grantK8sAccess(e)
	moveDeployment(e, other, "created_at = now() - interval '91 days', expires_at = now() - interval '1 second'")
	if _, err := posture.ExpireDeploymentExceptions(ctx, e.posturePool()); err != nil {
		t.Fatal(err)
	}
	scannerReport(t, e, "network_policy", "namespace/fair-platform")
	res, err = d.Scan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wantIDs(t, "expired", ids(res.Opened), "deployment_exception_expired deployment_exception:"+other)
	if res.Opened[0].Severity != "high" {
		t.Errorf("expired finding %s", res.Opened[0].Severity)
	}
	if got := e.adminQuery("SELECT count(*) FROM posture.finding_outbox WHERE check_id = 'deployment_exception_expired'"); got != "1" {
		t.Errorf("finding notices: %s", got)
	}
}
