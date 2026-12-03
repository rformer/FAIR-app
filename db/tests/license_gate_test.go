package tests

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/importapi"
	"github.com/rformer/fair-app/internal/install"
	"github.com/rformer/fair-app/internal/installrun"
	"github.com/rformer/fair-app/internal/integrateapi"
	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/internal/license/licensetest"
	"github.com/rformer/fair-app/internal/risk/model/modeltest"
	"github.com/rformer/fair-app/internal/server"
	"github.com/rformer/fair-app/pkg/authz"
)

// gatedEnv is env behind the licence gate, as the risk and integrate
// services serve it (server.UseLicenseGate): a proxy to env's API.
func gatedEnv(t *testing.T, env *riskAPIEnv, cache *install.LicenseCache) *riskAPIEnv {
	t.Helper()
	u, err := url.Parse(env.url)
	if err != nil {
		t.Fatal(err)
	}
	return gatedHandler(t, env, server.LicenseGate(cache.State)(httputil.NewSingleHostReverseProxy(u)))
}

func gatedHandler(t *testing.T, env *riskAPIEnv, h http.Handler) *riskAPIEnv {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	g := *env
	g.url = srv.URL
	return &g
}

// F-014 T-22 (F-014-AC-24, AC-26; design §3.9, §7 D, D-OQ5, OQ9): the
// licence's limited state through the real APIs behind the gate. Limited
// (the licence ended more than 30 days ago, time moved as the owner), the
// risk and integrate services refuse exactly OQ9's creations with 409
// license_limited, creating nothing: scenarios, library entries (starter
// copies too), controls, register risks, simulation runs and
// reproductions, imports (risk files, batches, register files), connector
// runs, report schedules. Everything else continues: reads and lists show
// everything (nothing hidden), new versions of scenarios, library entries
// and controls, treatment updates, roll-ups, acceptance requests and
// decisions, reports, exports, notifications, the posture sweep and the
// audit trail. A new licence lifts the limited state at once.
func TestLicenseLimitedState(t *testing.T) {
	ctx := context.Background()
	a := acceptanceFixture(t) // owen's risk at A1 pinned to r1; approvers appA1, appA, root1, root2
	ra, e := a.ra, a.ra.env
	ra.mustOwner("INSERT INTO iam.app_user (email, display_name) VALUES ('pub@example.test', 'Pub')")
	ra.mustOwner(grant("platform", "user:pub", "Report Publisher", "A"))
	ra.mustOwner(grant("platform", "user:pub", "Risk Analyst", "A"))
	ra.drain()

	// The installation and its licence (fairctl).
	iss := licensetest.New(t)
	c := installer(t, e)
	if _, err := c.Exec(ctx, "SELECT install.record_installation($1, 'acme', 'self-hosted', 'Ops Olga')", testInstallation); err != nil {
		t.Fatal(err)
	}
	year := time.Now().Add(365 * 24 * time.Hour)
	if _, err := installrun.InstallLicenseFile(ctx, c, iss.Verifier(nil), iss.Issue(t, licensetest.License("lic-a", testInstallation, year)), "Ops Olga", ""); err != nil {
		t.Fatal(err)
	}
	pool := ra.appPool()
	cache := install.NewLicenseCache(install.LicenseStateReader(pool), install.LicenseTTL)

	// The APIs behind the gate.
	risk := gatedEnv(t, ra, cache)
	an := gatedEnv(t, a.ae.riskAPIEnv, cache)
	reg := gatedEnv(t, a.rg, cache)
	acc := gatedEnv(t, acceptanceAPI(t, ra), cache)
	rep := gatedEnv(t, reportAPI(t, ra).riskAPIEnv, cache)
	notes := notifyAPI(t, ra) // notify has no gate (design §3.9)
	grants := authz.NewCache(authz.CacheOptions{Loader: authz.DBLoader(pool)})
	imp := gatedHandler(t, ra, server.LicenseGate(cache.State)((&importapi.API{DB: pool, Authz: grants}).Handler(ra.keys, nil)))
	integ := gatedHandler(t, ra, server.LicenseGate(cache.State)((&integrateapi.API{DB: rolePool(t, e, "app_integrate")}).Handler(ra.keys, nil)))
	integ.aud = "integrate"

	// Items made before the licence lapses.
	asset := modeltest.Asset()
	delete(asset, "value")
	asset["value_basis"] = "Replacement cost."
	entry := ra.create(t, "analyst", "asset", ra.bu["A1"], asset)
	control := ra.create(t, "analyst", "control", ra.bu["A1"], modeltest.Control())
	if got := risk.call(t, "POST", "analyst", "/api/v1/scenarios", map[string]any{"bu_id": ra.bu["A1"], "document": scenarioDocNamed(t, risk, a.s1, "Valid licence"), "change_note": "v1"}); got.code != 201 {
		t.Fatalf("valid licence, a scenario: %d %s", got.code, got.raw)
	}
	a.accept(t, a.risk)
	list := func(env *riskAPIEnv, user, path, key string) int {
		t.Helper()
		got := env.call(t, "GET", user, path, nil)
		if got.code != 200 {
			t.Fatalf("%s: %d %s", path, got.code, got.raw)
		}
		return len(got.body[key].([]any))
	}
	scenarios, risks := list(risk, "analyst", "/api/v1/scenarios", "scenarios"), list(reg, "owen", "/api/v1/register/risks", "risks")
	counts := func() string {
		return ra.adminQuery(`SELECT (SELECT count(*) FROM risk.scenario) || '/' || (SELECT count(*) FROM risk.library_entry) || '/' ||
			(SELECT count(*) FROM risk.control) || '/' || (SELECT count(*) FROM register.risk) || '/' || (SELECT count(*) FROM analysis.run) || '/' ||
			(SELECT count(*) FROM report.schedule) || '/' || (SELECT count(*) FROM integration.run)`)
	}

	// The licence ended 31 days ago: limited, once the nudge (or the TTL) is seen.
	moveLicense(e, "not_after = now() - interval '31 days'")
	cache.Forget()
	if s, err := cache.State(ctx); err != nil || s != license.StateLimited {
		t.Fatalf("state: %s %v", s, err)
	}
	if got := sweep(t, e); !strings.Contains(got, "limited") {
		t.Fatalf("the posture sweep: %s", got)
	}
	before := counts()

	// OQ9's creations are refused.
	unknown := "3f2a5b6c-7d8e-4f90-a1b2-c3d4e5f60718"
	for _, c := range []struct {
		env        *riskAPIEnv
		user, path string
		body       any
	}{
		{risk, "analyst", "/api/v1/scenarios", map[string]any{"bu_id": ra.bu["A1"], "document": scenarioDocNamed(t, risk, a.s1, "Limited"), "change_note": "v1"}},
		{risk, "analyst", "/api/v1/library", map[string]any{"bu_id": ra.bu["A1"], "kind": "asset", "document": asset, "change_note": "v1"}},
		{risk, "analyst", "/api/v1/library/starter/anything/copy", map[string]any{"bu_id": ra.bu["A1"], "change_note": "v1"}},
		{risk, "analyst", "/api/v1/controls", map[string]any{"bu_id": ra.bu["A1"], "document": modeltest.Control(), "change_note": "v1"}},
		{risk, "analyst", "/api/v1/risk/imports?bu=" + ra.bu["A1"], map[string]any{}},
		{an, "analyst", "/api/v1/analyses/runs", map[string]any{"scenario_id": a.s1, "version": 1, "iterations": 2000, "seed": "7"}},
		{an, "analyst", "/api/v1/analyses/runs/" + a.r1 + "/reproduce", map[string]any{}},
		{reg, "owen", "/api/v1/register/risks", map[string]any{"bu_id": ra.bu["A1"], "change_note": "x", "document": a.doc("Limited", a.s2, a.r2)}},
		{imp, "owen", "/api/v1/imports/" + unknown + "/batches", map[string]any{}},
		{imp, "owen", "/api/v1/register/imports", map[string]any{}},
		{integ, "analyst", "/api/v1/integrations/" + unknown + "/run", nil},
		{rep, "pub", "/api/v1/reports/schedules", map[string]any{"kind": "register", "bu_id": ra.bu["A"], "formats": []string{"json"}, "frequency": "daily", "hour": 6}},
	} {
		got := c.env.call(t, "POST", c.user, c.path, c.body)
		if got.code != 409 || got.body["error"] != license.ErrorLimited || got.body["detail"] == "" {
			t.Errorf("POST %s: %d %s", c.path, got.code, got.raw)
		}
	}
	if got := counts(); got != before {
		t.Errorf("refused creations created something: %s, then %s", before, got)
	}

	// Everything else continues (D-OQ5, AC-26).
	must := func(name string, got apiResp) apiResp {
		t.Helper()
		if got.code < 200 || got.code > 299 {
			t.Errorf("%s: %d %s", name, got.code, got.raw)
		}
		return got
	}
	// Nothing hidden: the same lists, the same items.
	if n := list(risk, "analyst", "/api/v1/scenarios", "scenarios"); n != scenarios {
		t.Errorf("scenarios listed: %d, before %d", n, scenarios)
	}
	if n := list(reg, "owen", "/api/v1/register/risks", "risks"); n != risks {
		t.Errorf("risks listed: %d, before %d", n, risks)
	}
	must("a run", an.call(t, "GET", "analyst", "/api/v1/analyses/runs/"+a.r1, nil))
	must("a risk", reg.call(t, "GET", "owen", "/api/v1/register/risks/"+a.risk, nil))
	// Acceptances: requested and decided (before the scenario's new version
	// makes the risk's exposure stale).
	req := must("an acceptance request", acc.call(t, "POST", "owen", "/api/v1/acceptances", map[string]any{"risk_id": a.risk, "justification": "Within appetite",
		"conditions": "Review quarterly", "expires_on": time.Now().AddDate(0, 0, 200).Format("2006-01-02")}))
	if id, ok := req.body["id"].(string); !ok {
		t.Error("no acceptance to decide")
	} else if got := must("an acceptance decision", acc.call(t, "POST", "appA1", "/api/v1/acceptances/"+id+"/decisions",
		map[string]any{"decision": "approve", "rationale": "Reviewed"})); got.body["state"] != "active" {
		t.Errorf("the acceptance after its decision: %s", got.raw)
	}
	// New versions of existing items.
	must("a scenario version", risk.call(t, "PUT", "analyst", "/api/v1/scenarios/"+a.s1,
		map[string]any{"document": scenarioDocNamed(t, risk, a.s1, "Claims ransomware, revised"), "expected_version": 1, "change_note": "revised"}))
	asset["value_basis"] = "Replacement cost, revised."
	must("a library version", risk.call(t, "PUT", "analyst", "/api/v1/library/"+entry, map[string]any{"document": asset, "expected_version": 1, "change_note": "revised"}))
	must("a control version", risk.call(t, "PUT", "analyst", "/api/v1/controls/"+control, map[string]any{"document": modeltest.Control(), "expected_version": 1, "change_note": "revised"}))
	must("a treatment update", reg.call(t, "PUT", "owen", "/api/v1/register/risks/"+a.risk+"/treatment", map[string]any{"expected_version": 1, "change_note": "again",
		"document": map[string]any{"schema_version": 1, "decision": "accept", "rationale": "Still within appetite."}}))
	must("a roll-up", reg.call(t, "POST", "owen", "/api/v1/register/rollups", map[string]any{"bu_id": ra.bu["A"]}))
	// Reports and exports.
	must("a report", rep.call(t, "POST", "pub", "/api/v1/reports", map[string]any{"kind": "register", "bu_id": ra.bu["A"], "formats": []string{"json"}, "reason": "Quarterly review"}))
	must("the risk export", risk.call(t, "GET", "analyst", "/api/v1/risk/export?bu="+ra.bu["A"], nil))
	must("a run's data", an.call(t, "GET", "analyst", "/api/v1/analyses/runs/"+a.r1+"/data.csv?view=summary", nil))
	// Notifications (no gate in notify) and other import and integration routes.
	must("notifications", notes.call(t, "GET", "owen", "/api/v1/notifications", nil))
	if got := imp.call(t, "GET", "owen", "/api/v1/proposals", nil); got.body["error"] == license.ErrorLimited {
		t.Errorf("proposals: %d %s", got.code, got.raw)
	}
	if got := integ.call(t, "GET", "analyst", "/api/v1/integrations", nil); got.body["error"] == license.ErrorLimited {
		t.Errorf("integrations: %d %s", got.code, got.raw)
	}
	// The audit trail records the changes and the licence's transition.
	if got := ra.adminQuery("SELECT count(*) FROM audit.intake WHERE body ->> 'type' IN ('scenario.version_saved', 'library.version_saved', 'control.version_saved', 'license.limited_started')"); got == "0" {
		t.Error("the audit trail recorded nothing while limited")
	}
	if got := ra.adminQuery("SELECT count(*) FROM audit.intake WHERE body ->> 'type' = 'license.limited_started'"); got != "1" {
		t.Errorf("license.limited_started: %s", got)
	}

	// A new licence ends the limited state at once (AC-27).
	if _, err := installrun.InstallLicenseFile(ctx, c, iss.Verifier(nil), iss.Issue(t, licensetest.License("lic-b", testInstallation, year)), "Ops Olga", "renewal"); err != nil {
		t.Fatal(err)
	}
	cache.Forget()
	if got := risk.call(t, "POST", "analyst", "/api/v1/controls", map[string]any{"bu_id": ra.bu["A1"], "document": modeltest.Control(), "change_note": "v1"}); got.code != 201 {
		t.Errorf("renewed, a control: %d %s", got.code, got.raw)
	}
}

// scenarioDocNamed is scenario id's version 1 document, renamed.
func scenarioDocNamed(t *testing.T, env *riskAPIEnv, id, name string) map[string]any {
	t.Helper()
	got := env.call(t, "GET", "analyst", "/api/v1/scenarios/"+id+"/versions/1", nil)
	if got.code != 200 {
		t.Fatalf("scenario %s: %d %s", id, got.code, got.raw)
	}
	d := got.body["version"].(map[string]any)["document"].(map[string]any)
	d["name"] = name
	return d
}
