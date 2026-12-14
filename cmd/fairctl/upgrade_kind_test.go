package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	auditsvc "github.com/rformer/fair-app/internal/audit"
	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/preflight"
	"github.com/rformer/fair-app/internal/upgrade"
	"github.com/rformer/fair-app/pkg/audit"
)

// F-014 T-28 (F-014-AC-29 to AC-34; design §3.10): fairctl upgrade and
// rollback on kind. Opt-in: FAIR_TEST_UPGRADE_KIND=1 (needs docker and
// kind); bundled dependencies, Kubernetes Secrets as the key store (the
// backup an upgrade takes reads its keys there, as TestBackupRestore).
//
// Before v0.1.0 no earlier release package is published, so "the previous
// release's package" is the one installKind installs (kindRelease, v0.0.1,
// the images built from this tree), and the later releases are the same
// images re-packaged and signed under other versions with the same release
// key (kindEnv.releaseAs): v0.1.0 (window [v0.0.1], with notes), v0.3.0
// (window [v0.1.0, v0.2.0]: unsupported from v0.0.1) and v0.1.1 (its minor
// line first released after the licence's updates_until). What the test
// exercises is fairctl's checks and steps and the records, not a schema
// change between real releases (F-012 T-08's TestUpgradeFromPreviousReleases
// covers migrations over a previous release's data).
//
// It checks: each refusal (unsupported release with the release to upgrade
// to first, lapsed entitlement, stale backup with -take-backup=false,
// downgrade) changes nothing; the upgrade takes a verified backup, applies
// and leaves every workload ready with the new release recorded and audited
// with both releases; rollback leaves the previous release's images
// running and recorded; the audit trail verifies across both.
func TestUpgradeInstaller(t *testing.T) {
	if os.Getenv("FAIR_TEST_UPGRADE_KIND") != "1" {
		t.Skip("FAIR_TEST_UPGRADE_KIND=1 runs fairctl upgrade and rollback on kind (needs docker and kind)")
	}
	p := paramsFromEnv(t)
	if p.Cluster != clusterKind || p.Deps != depsBundled {
		t.Fatal("TestUpgradeInstaller runs bundled on kind")
	}
	p.Prefix, p.KeyStore = "t28-", "kubernetes-secrets"
	ki := installKind(t, p)
	k, start, dec, vars := ki.Env, ki.Start, ki.DecFile, ki.Vars
	ctx := context.Background()
	restCfg, err := clientcmd.BuildConfigFromFlags("", k.kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		t.Fatal(err)
	}
	db := k.superuser(ctx, ki.Kube)
	defer func() { _ = db.Close(context.WithoutCancel(ctx)) }()

	today := time.Now().UTC().Format(time.DateOnly)
	next, _ := k.releaseAs(kindPackage{Version: "v0.1.0", UpgradeFrom: []string{kindRelease}, MinorFirstReleased: today,
		Notes: "# v0.1.0\n\nThe kind test's later release.\n"}, ki.Digests)
	unsupported, _ := k.releaseAs(kindPackage{Version: "v0.3.0", UpgradeFrom: []string{"v0.1.0", "v0.2.0"}, MinorFirstReleased: today,
		Notes: "# v0.3.0\n"}, ki.Digests)
	lapsed, _ := k.releaseAs(kindPackage{Version: "v0.1.1", UpgradeFrom: []string{kindRelease},
		MinorFirstReleased: time.Now().AddDate(2, 0, 0).UTC().Format(time.DateOnly), Notes: "# v0.1.1\n"}, ki.Digests)
	k.step("later release packages", start)

	upgradeArgs := func(pkg string, more ...string) []string {
		return append([]string{"upgrade", "-package", pkg, "-key", ki.KeyFile, "-decisions", dec, "-kubeconfig", k.kubeconfig}, more...)
	}
	refused := func(what, reason string, args []string, also ...string) {
		t.Helper()
		r := fairctl(t, vars, args...)
		if r.code != exitRefused || !strings.Contains(r.stderr, "("+reason+")") {
			k.diagnose()
			t.Fatalf("%s: exit %d, want refused (%s)\n%s\n%s", what, r.code, reason, r.stdout, r.stderr)
		}
		for _, s := range also {
			if !strings.Contains(r.stderr, s) {
				t.Errorf("%s: the refusal does not say %q: %s", what, s, r.stderr)
			}
		}
	}
	unchanged := func(what string) {
		t.Helper()
		var n int
		var state string
		if err := db.QueryRow(ctx, "SELECT (SELECT count(*) FROM install.release WHERE kind <> 'install'), install.state()").Scan(&n, &state); err != nil {
			t.Fatal(err)
		}
		if n != 0 || state != "open" {
			t.Fatalf("%s changed the installation: %d upgrade records, state %s", what, n, state)
		}
	}

	// --- refused: an unsupported release (before preflight, nothing read) -----------------
	refused("from an unsupported release", upgrade.ReasonUnsupported, upgradeArgs(unsupported), "upgrade to v0.1.0 first")
	unchanged("an unsupported upgrade")

	// The upgrade's preflight (purpose upgrade: the running dependencies
	// assessed as drift). What kind cannot meet becomes an override, as at
	// install; a hard-floor finding fails the test.
	r, plan := upgradeJSON(t, vars, upgradeArgs(next, "-plan", "-output", "json"))
	if plan.Preflight == nil {
		k.diagnose()
		t.Fatalf("upgrade -plan: exit %d %v\n%s\n%s", r.code, err, r.stdout, r.stderr)
	}
	var overrides []preflight.Override
	for _, c := range plan.Preflight.Checks {
		if c.Result == preflight.ResultError {
			t.Errorf("upgrade preflight check %s: %s", c.ID, c.Error)
		}
		for _, f := range c.Findings {
			switch {
			case f.NotAssessed || f.Overridden:
			case f.HardFloor:
				t.Errorf("upgrade preflight: hard-floor finding %s %s: %s", c.ID, f.Subject, f.Detail)
			default:
				overrides = append(overrides, preflight.Override{Check: c.ID, Subject: f.Subject,
					Reason: "kind test cluster (" + c.ID + "): the upgrade test only"})
			}
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	addOverrides(t, dec, overrides)
	if len(overrides) > 0 {
		r, plan = upgradeJSON(t, vars, upgradeArgs(next, "-plan", "-output", "json"))
		if r.code != 0 || !plan.OK {
			t.Fatalf("upgrade -plan with %d overrides: exit %d\n%s\n%s", len(overrides), r.code, r.stdout, r.stderr)
		}
	} else if r.code != 0 {
		t.Fatalf("upgrade -plan: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if rep := plan.Report; rep == nil || !rep.Planned || rep.From != kindRelease || rep.To != "v0.1.0" || len(rep.Notes) != 1 ||
		rep.Interruption == "" || rep.Plan.Pending == nil {
		t.Fatalf("plan %+v", plan.Report)
	}
	unchanged("upgrade -plan")
	k.step("upgrade plan", start)

	// --- refused: lapsed entitlement, stale backup ------------------------------------------
	refused("a lapsed entitlement", upgrade.ReasonEntitlement, upgradeArgs(lapsed))
	unchanged("an upgrade past the entitlement")
	refused("no backup within 24 hours", upgrade.ReasonBackup, upgradeArgs(next, "-take-backup=false"))
	unchanged("an upgrade without a backup")
	k.step("refusals", start)

	// --- the upgrade -------------------------------------------------------------------------
	r, up := upgradeJSON(t, vars, upgradeArgs(next, "-output", "json"))
	k.step("fairctl upgrade", start)
	if r.code != 0 || !up.OK || up.Report == nil {
		k.diagnose()
		t.Fatalf("upgrade: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if !up.Report.BackupTaken || up.Report.Backup == "" || up.Report.ReleaseID == "" {
		t.Errorf("upgrade report %+v", up.Report)
	}
	// the NFR: writes paused at most 15 minutes
	t.Logf("writes paused for %.1f s", up.Report.WritesPaused)
	if up.Report.WritesPaused <= 0 || up.Report.WritesPaused > 15*60 {
		t.Errorf("writes paused for %.1f s (NFR: at most 900)", up.Report.WritesPaused)
	}
	k.ready(ctx, cs)
	running := func() (rel, kind string) {
		t.Helper()
		var st upgrade.Status
		var raw []byte
		if err := db.QueryRow(ctx, "SELECT install.upgrade_status()").Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &st); err != nil || st.Running == nil || st.Installation.State != "open" {
			t.Fatalf("status %s %v", raw, err)
		}
		return st.Running.Release, st.Running.Kind
	}
	if rel, kind := running(); rel != "v0.1.0" || kind != "upgrade" {
		t.Fatalf("running %s (%s) after the upgrade", rel, kind)
	}
	if got := manifestRelease(ctx, t, ki); got != "v0.1.0" {
		t.Errorf("fair-release-manifest names %s after the upgrade", got)
	}
	var backups int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM install.backup WHERE state = 'verified'").Scan(&backups); err != nil || backups == 0 {
		t.Errorf("no verified backup recorded by the upgrade: %d %v", backups, err)
	}
	k.step("upgraded", start)

	// --- refused: a downgrade ----------------------------------------------------------------
	refused("a downgrade", upgrade.ReasonDowngrade, upgradeArgs(ki.Package))

	// --- rollback ----------------------------------------------------------------------------
	r = fairctl(t, vars, "rollback", "-decisions", dec, "-kubeconfig", k.kubeconfig, "-reason", "the upgrade test rolls back", "-output", "json")
	k.step("fairctl rollback", start)
	var rb rollbackOutput
	if err := json.Unmarshal([]byte(r.stdout), &rb); err != nil || r.code != 0 || rb.From != "v0.1.0" || rb.To != kindRelease {
		k.diagnose()
		t.Fatalf("rollback: exit %d %v\n%s\n%s", r.code, err, r.stdout, r.stderr)
	}
	k.ready(ctx, cs)
	if rel, kind := running(); rel != kindRelease || kind != "rollback" {
		t.Fatalf("running %s (%s) after the rollback", rel, kind)
	}
	if got := manifestRelease(ctx, t, ki); got != kindRelease {
		t.Errorf("fair-release-manifest names %s after the rollback", got)
	}
	r = fairctl(t, vars, "rollback", "-decisions", dec, "-kubeconfig", k.kubeconfig, "-reason", "again")
	if r.code != exitRefused {
		t.Errorf("a second rollback: exit %d\n%s", r.code, r.stderr)
	}

	// Events with both releases.
	events := map[string]string{}
	rows, err := db.Query(ctx, `SELECT type, coalesce(attributes->>'from_release', '') || '>' || coalesce(attributes->>'to_release', '')
		FROM (SELECT type, convert_from(body, 'UTF8')::jsonb->'attributes' AS attributes FROM audit.record
		      UNION ALL SELECT body->>'type', body->'attributes' FROM audit.intake) x
		WHERE type IN ('install.upgrade_started', 'install.upgrade_completed', 'install.rolled_back')`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var typ, rels string
		if err := rows.Scan(&typ, &rels); err != nil {
			t.Fatal(err)
		}
		events[typ] = rels
	}
	rows.Close()
	want := map[string]string{"install.upgrade_started": kindRelease + ">v0.1.0", "install.upgrade_completed": kindRelease + ">v0.1.0",
		"install.rolled_back": "v0.1.0>" + kindRelease}
	for typ, rels := range want {
		if events[typ] != rels {
			t.Errorf("%s: %q, want %q", typ, events[typ], rels)
		}
	}

	// --- the trail verifies across the upgrade and the rollback --------------------------------
	waitSequenced(ctx, t, db)
	pc, err := pgxpool.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	pc.ConnConfig = db.Config().Copy()
	pc.MaxConns = 2
	pc.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET ROLE app_audit")
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	v := auditsvc.Verifier{DB: pool, Audit: audit.NewMemory()}
	res, err := v.Full(ctx)
	if err != nil || !res.OK {
		t.Fatalf("the trail does not verify across the upgrade and the rollback: %+v %v", res, err)
	}
	k.step("trail verified", start)
}

// upgradeJSON runs fairctl upgrade -output json. A run whose preflight
// refused only because a check could not finish (result error: a dropped
// port-forward connection on kind) changed nothing and is run again, at
// most three times; each such error is logged.
func upgradeJSON(t *testing.T, vars map[string]string, args []string) (result, upgradeOutput) {
	t.Helper()
	for attempt := 1; ; attempt++ {
		r := fairctl(t, vars, args...)
		var out upgradeOutput
		if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
			t.Fatalf("fairctl %v: exit %d %v\n%s\n%s", args, r.code, err, r.stdout, r.stderr)
		}
		var errs []string
		if out.Preflight != nil {
			for _, c := range out.Preflight.Checks {
				if c.Result == preflight.ResultError {
					errs = append(errs, c.ID+": "+c.Error)
				}
			}
		}
		if len(errs) == 0 || attempt == 3 {
			return r, out
		}
		t.Logf("attempt %d: preflight checks did not finish, running again: %v", attempt, errs)
	}
}

// addOverrides adds preflight overrides to the kind test's decisions file
// (installKind writes "overrides:" then "sizes:").
func addOverrides(t *testing.T, dec string, overrides []preflight.Override) {
	t.Helper()
	if len(overrides) == 0 {
		return
	}
	b, err := os.ReadFile(dec) // #nosec G304 -- the test's decisions
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(b), "overrides: []\n", "overrides:\n", 1)
	var ov strings.Builder
	for _, o := range overrides {
		fmt.Fprintf(&ov, "  - check: %s\n    subject: %q\n    reason: %q\n", o.Check, o.Subject, o.Reason)
	}
	i := strings.Index(s, "sizes:\n")
	if i < 0 {
		t.Fatal("the decisions file has no sizes")
	}
	s = s[:i] + ov.String() + s[i:]
	if err := os.WriteFile(dec, []byte(s), 0o600); err != nil { // #nosec G703 -- the test's decisions file
		t.Fatal(err)
	}
	if _, err := installer.LoadDecisions(dec); err != nil {
		t.Fatalf("decisions with the upgrade's overrides: %v", err)
	}
}

// manifestRelease is the release fair-release-manifest names.
func manifestRelease(ctx context.Context, t *testing.T, ki *installResult) string {
	t.Helper()
	data, ok, err := ki.Kube.GetConfigMap(ctx, credentials.NSPlatform, "fair-release-manifest")
	if err != nil || !ok {
		t.Fatalf("fair-release-manifest: %v %v", ok, err)
	}
	var m struct {
		Release string `json:"release"`
	}
	if err := json.Unmarshal([]byte(data["release-manifest.json"]), &m); err != nil {
		t.Fatal(err)
	}
	return m.Release
}

// waitSequenced waits until the audit service has sequenced the intake.
func waitSequenced(ctx context.Context, t *testing.T, db *pgx.Conn) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Minute)
	for {
		var n int
		if err := db.QueryRow(ctx, "SELECT count(*) FROM audit.intake").Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d events still unsequenced", n)
		}
		time.Sleep(5 * time.Second)
	}
}
