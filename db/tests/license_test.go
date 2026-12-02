package tests

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/install"
	"github.com/rformer/fair-app/internal/installrun"
	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/internal/license/licensetest"
	"github.com/rformer/fair-app/internal/notify"
	"github.com/rformer/fair-app/internal/posture"
	"github.com/rformer/fair-app/internal/postureapi"
	"github.com/rformer/fair-app/pkg/audit"
	"github.com/rformer/fair-app/pkg/authz"
	"github.com/rformer/fair-app/pkg/settings"
)

// moveLicense changes the current licence's end as a test's clock would:
// past the rules, as the owner (replica mode).
func moveLicense(e *env, set string) {
	e.t.Helper()
	e.admin(e.db, "SET session_replication_role = replica; UPDATE install.license SET not_before = now() - interval '400 days', "+set+" WHERE superseded_at IS NULL")
}

// sweep runs the posture service's licence sweep and returns what it did:
// "kind" for each transition recorded, "notice=<kind>" for the notice.
func sweep(t *testing.T, e *env) string {
	t.Helper()
	tr, err := posture.LicenseSweep(context.Background(), e.posturePool())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, x := range tr {
		if x.Notice != "" {
			out = append(out, "notice="+x.Notice)
		} else {
			out = append(out, x.Kind)
		}
	}
	return strings.Join(out, ",")
}

// licenseAPI is the Posture API verifying with the issuer's key.
func licenseAPI(t *testing.T, ae apiEnv, iss *licensetest.Issuer, mem *audit.Memory) apiEnv {
	t.Helper()
	pool := ae.e.posturePool()
	api := &postureapi.API{DB: pool, Authz: authz.NewCache(authz.CacheOptions{Loader: authz.DBLoader(pool)}), Audit: mem, License: iss.Verifier(nil)}
	srv := httptest.NewServer(api.Handler(ae.keys, nil))
	t.Cleanup(srv.Close)
	out := ae
	out.url = srv.URL
	return out
}

func licenseFileMap(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// F-014 T-21 (F-014-AC-22 to AC-28; design §3.9, §5, §6.1, ADR-021): the
// licence end to end. fairctl installs the first licence (verified
// offline, refused with its reason and recorded otherwise; the database
// re-checks the binding); the state is computed on read and equal to Go's
// (license.StateAt); the posture leader's sweep records each transition
// once, with its event, as time moves (as the owner) to 60, 30, 14, 7
// days, the end, grace and limited, and queues one notice per sweep, which
// F-009 collects once and fans out to the holders of license.manage only;
// the Posture API shows the licence (never the signature) to posture.view
// and installs a renewal with license.manage and a reason, which applies at
// once (a cache forgotten by the nudge reads it; the limited state ends);
// the records follow their rules for every role.
func TestLicenseStates(t *testing.T) {
	ae := apiFixture(t, settings.ProfileFedRAMPModerate)
	e := ae.e
	ctx := context.Background()
	iss := licensetest.New(t)
	mem := audit.NewMemory()
	api := licenseAPI(t, ae, iss, mem)
	v := iss.Verifier(nil)
	year := time.Now().Add(365 * 24 * time.Hour)

	// Who reaches what (design §5).
	for _, role := range []string{"app_rw", "app_integrate", "app_posture", "app_migrator"} {
		if got := mustAs(e, role, "SELECT install.license_state()"); got != "none" {
			t.Errorf("%s: state %s before any licence", role, got)
		}
	}
	for _, c := range []struct{ role, stmt string }{
		{"app_gateway", "PERFORM install.license_state()"},
		{"app_rw", "PERFORM install.license_status()"},
		{"app_rw", "PERFORM count(*) FROM install.license"},
		{"app_posture", "PERFORM count(*) FROM install.license_event"},
		{"app_posture", "PERFORM install.install_license('{}', '', '', '', 'x', NULL)"},
		{"app_migrator", "PERFORM install.put_license('{}', '', '', '', 'x')"},
		{"app_rw", "PERFORM install.license_sweep()"},
		{"app_notify", "PERFORM count(*) FROM install.notice_outbox"},
	} {
		if got := e.sqlstate(c.role, c.stmt); got != "42501" {
			t.Errorf("%s %s: %s", c.role, c.stmt, got)
		}
	}

	// Before an installation is recorded: nothing to bind a licence to.
	fileA := iss.Issue(t, licensetest.License("lic-a", testInstallation, year))
	r := api.call(t, "admin", "PUT", "/license", "auto", map[string]any{"license_file": licenseFileMap(t, fileA), "reason": "renewal"})
	if r.code != 409 || r.body["error"] != "not_installed" {
		t.Fatalf("before an installation: %d %s", r.code, r.raw)
	}
	c := installer(t, e)
	if _, err := installrun.InstallLicenseFile(ctx, c, v, fileA, "Ops Olga", ""); !errors.Is(err, install.ErrNotInstalled) {
		t.Fatalf("fairctl before an installation: %v", err)
	}
	if _, err := c.Exec(ctx, "SELECT install.record_installation($1, 'acme', 'self-hosted', 'Ops Olga')", testInstallation); err != nil {
		t.Fatal(err)
	}

	// Refusals (AC-23, AC-28): recorded with the reason, nothing stored.
	other := licensetest.New(t)
	notYet := licensetest.License("lic-later", testInstallation, year)
	notYet.NotBefore = time.Now().Add(48 * time.Hour).UTC().Format(license.TimeLayout)
	for _, x := range []struct {
		file []byte
		want license.Reason
	}{
		{iss.Issue(t, licensetest.License("lic-x", "0b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e", year)), license.ReasonOtherInstallation},
		{iss.Issue(t, licensetest.License("lic-x", testInstallation, year, license.ModeAirGapped)), license.ReasonModeNotPermitted},
		{other.Issue(t, licensetest.License("lic-x", testInstallation, year)), license.ReasonUnknownKey},
		{iss.Issue(t, notYet), license.ReasonNotYetValid},
	} {
		if _, err := installrun.InstallLicenseFile(ctx, c, v, x.file, "Ops Olga", ""); license.ReasonOf(err) != x.want {
			t.Errorf("want %s: %v", x.want, err)
		}
	}
	if got := e.adminQuery("SELECT count(*) || ':' || string_agg(body #>> '{attributes,reason_code}', ',' ORDER BY body ->> 'time') FROM audit.intake " +
		"WHERE body ->> 'type' = 'license.refused' AND body ->> 'actor' = 'operator:Ops Olga'"); got != "4:other_installation,mode_not_permitted,unknown_key,not_yet_valid" {
		t.Errorf("refusals recorded: %s", got)
	}
	if got := e.adminQuery("SELECT count(*) FROM audit.intake WHERE body ->> 'type' = 'license.refused' AND body::text LIKE '%Acme Test%'"); got != "0" {
		t.Error("a refusal carries licence content")
	}
	// The database re-checks the binding (a caller past Go is refused too).
	doc, _ := license.Encode(licensetest.License("lic-x", "0b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e", year))
	var ignored []byte
	err := c.QueryRow(ctx, "SELECT install.install_license($1::jsonb, $2, 'sig', $2, 'Ops Olga', NULL)", string(doc), strings.Repeat("a", 64)).Scan(&ignored)
	if got := pgState(err); got != "PF035/other_installation" {
		t.Errorf("database re-check: %s", got)
	}
	doc, _ = license.Encode(licensetest.License("lic-x", testInstallation, year, license.ModeSaaS))
	err = c.QueryRow(ctx, "SELECT install.install_license($1::jsonb, $2, 'sig', $2, 'Ops Olga', NULL)", string(doc), strings.Repeat("a", 64)).Scan(&ignored)
	if got := pgState(err); got != "PF035/mode_not_permitted" {
		t.Errorf("database re-check of the mode: %s", got)
	}
	if got := e.adminQuery("SELECT count(*) FROM install.license"); got != "0" {
		t.Fatalf("refused licences stored: %s", got)
	}

	// fairctl installs the licence; the same again changes nothing.
	st, err := installrun.InstallLicenseFile(ctx, c, v, fileA, "Ops Olga", "first licence")
	if err != nil || st.Outcome != "installed" || st.State != "valid" {
		t.Fatalf("install: %+v %v", st, err)
	}
	if st, err := installrun.InstallLicenseFile(ctx, c, v, fileA, "Ops Olga", ""); err != nil || st.Outcome != "unchanged" {
		t.Fatalf("again: %+v %v", st, err)
	}
	if got := e.adminQuery("SELECT count(*) || ':' || min(body ->> 'actor') || ':' || min(body ->> 'reason') || ':' || min(body #>> '{attributes,state}') " +
		"FROM audit.intake WHERE body ->> 'type' = 'license.installed' AND body ->> 'target' = 'license:lic-a'"); got != "1:operator:Ops Olga:first licence:valid" {
		t.Fatalf("license.installed: %s", got)
	}
	if got := sweep(t, e); got != "" {
		t.Fatalf("a year left: %s", got)
	}

	// The states, on read, equal to Go's at every boundary.
	notAfter := time.Date(2028, 1, 15, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	for _, at := range []time.Time{notAfter.Add(-61 * day), notAfter.Add(-60*day - time.Second), notAfter.Add(-60 * day), notAfter.Add(-time.Second),
		notAfter, notAfter.Add(time.Second), notAfter.Add(30 * day), notAfter.Add(30*day + time.Second), notAfter.Add(400 * day)} {
		// In a time zone with daylight saving (hours, not calendar days).
		got := e.adminQuery("SET TIME ZONE 'America/New_York'; SELECT install.license_state_at('" + notAfter.Format(time.RFC3339) + "', '" +
			at.Format(time.RFC3339) + "')")
		if want := string(license.StateAt(notAfter, at)); got != want {
			t.Errorf("%s: database %s, Go %s", at, got, want)
		}
	}

	// Time moves: 59 days left, the 60-day notice once.
	moveLicense(e, "not_after = now() + interval '59 days'")
	if got := sweep(t, e); got != "expiring_60,notice=license.expiring:60" {
		t.Fatalf("59 days: %s", got)
	}
	if got := sweep(t, e); got != "" {
		t.Fatalf("again: %s", got)
	}
	if got := mustAs(e, "app_rw", "SELECT install.license_state()"); got != "expiring" {
		t.Fatalf("state: %s", got)
	}
	// Six days left: 30, 14 and 7 crossed together; one notice, at 7.
	moveLicense(e, "not_after = now() + interval '6 days'")
	if got := sweep(t, e); got != "expiring_30,expiring_14,expiring_7,notice=license.expiring:7" {
		t.Fatalf("6 days: %s", got)
	}
	// Ended: expired and grace, with their events; services are nudged.
	moveLicense(e, "not_after = now() - interval '1 hour'")
	nudges := e.adminQuery("SELECT count(*) FROM iam.event_outbox WHERE topic = 'install.license.changed'")
	if got := sweep(t, e); got != "ended,grace,notice=license.grace" {
		t.Fatalf("ended: %s", got)
	}
	if got := mustAs(e, "app_integrate", "SELECT install.license_state()"); got != "grace" {
		t.Fatalf("state: %s", got)
	}
	if got := e.adminQuery("SELECT count(*) FROM iam.event_outbox WHERE topic = 'install.license.changed'"); got == nudges {
		t.Error("no install.license.changed nudge at the end")
	}
	// Past the grace: limited.
	moveLicense(e, "not_after = now() - interval '31 days'")
	if got := sweep(t, e); got != "limited,notice=license.limited" {
		t.Fatalf("limited: %s", got)
	}
	if got := sweep(t, e); got != "" {
		t.Fatalf("limited again: %s", got)
	}
	for typ, want := range map[string]string{"license.expired": "1", "license.grace_started": "1", "license.limited_started": "1"} {
		if got := e.adminQuery("SELECT count(*) || ':' || min(body ->> 'actor') FROM audit.intake WHERE body ->> 'type' = '" + typ + "'"); got != want+":system:posture" {
			t.Errorf("%s: %s", typ, got)
		}
	}

	// F-009: each notice once, to the holders of license.manage only.
	np := notifyPool(t, e)
	col := notify.Collector{DB: np}
	if n, unknown, err := col.Collect(ctx); err != nil || n < 4 || unknown != 0 {
		t.Fatalf("collect: %d %d %v", n, unknown, err)
	}
	if n, _, _ := col.Collect(ctx); n != 0 {
		t.Fatalf("collected again: %d", n)
	}
	if got := e.adminQuery("SELECT string_agg(kind, ',' ORDER BY seq) FROM notify.notice WHERE source = 'install'"); got != "license.expiring,license.expiring,license.grace,license.limited" {
		t.Fatalf("notices: %s", got)
	}
	if got := e.adminQuery("SELECT count(*) FROM install.notice_outbox WHERE delivered_at IS NULL"); got != "0" {
		t.Fatalf("undelivered: %s", got)
	}
	if _, err := np.Exec(ctx, "SELECT notify.fan_out(100)"); err != nil {
		t.Fatal(err)
	}
	if got := e.adminQuery(`SELECT string_agg(DISTINCT u.email, ',' ORDER BY u.email) FROM notify.inbox i JOIN notify.notice n ON n.id = i.notice_id
		JOIN iam.app_user u ON u.id = i.user_id WHERE n.source = 'install'`); got != "admin2@example.test,admin@example.test" {
		t.Fatalf("recipients: %s", got)
	}

	// The Posture API: the licence for posture.view, never the signature.
	r = api.call(t, "auditor", "GET", "/license", "", nil)
	if r.code != 200 || r.body["state"] != "limited" || strings.Contains(r.raw, `"signature"`) || !strings.Contains(r.raw, `"kind":"limited"`) {
		t.Fatalf("GET: %d %s", r.code, r.raw)
	}
	if r := api.call(t, "nobody", "GET", "/license", "", nil); r.code != 404 {
		t.Errorf("nobody: %d", r.code)
	}
	// The gate's cache (T-22) holds the limited state.
	cache := install.NewLicenseCache(install.LicenseStateReader(e.appPool()), time.Hour)
	if s, err := cache.State(ctx); err != nil || s != license.StateLimited {
		t.Fatalf("cache: %s %v", s, err)
	}

	// A renewal through the API: license.manage, a reason.
	fileB := iss.Issue(t, licensetest.License("lic-b", testInstallation, year.Add(365*24*time.Hour)))
	body := map[string]any{"license_file": licenseFileMap(t, fileB), "reason": "annual renewal"}
	// Without license.manage anywhere: 404 (F-001 AC-25).
	if r := api.call(t, "auditor", "PUT", "/license", "auto", body); r.code != 404 {
		t.Fatalf("auditor: %d %s", r.code, r.raw)
	}
	if r := api.call(t, "admin", "PUT", "/license", "auto", map[string]any{"license_file": licenseFileMap(t, fileB)}); r.code != 400 {
		t.Fatalf("no reason: %d %s", r.code, r.raw)
	}
	if r := api.call(t, "admin", "PUT", "/license", "", body); r.code == 200 {
		t.Fatal("PUT without an Idempotency-Key")
	}
	altered := licenseFileMap(t, fileB)
	altered["license"].(map[string]any)["not_after"] = "2099-01-01T00:00:00Z"
	r = api.call(t, "admin", "PUT", "/license", "auto", map[string]any{"license_file": altered, "reason": "renewal"})
	if r.code != 422 || r.body["reason"] != "signature" {
		t.Fatalf("altered: %d %s", r.code, r.raw)
	}
	if evs := mem.Events(); len(evs) != 1 || evs[0].Type != "license.refused" || evs[0].Actor != e.principal("admin").UserID {
		t.Fatalf("refusal event: %+v", evs)
	}
	r = api.call(t, "admin", "PUT", "/license", "auto", body)
	if r.code != 200 || r.body["outcome"] != "replaced" || r.body["status"].(map[string]any)["state"] != "valid" {
		t.Fatalf("renewal: %d %s", r.code, r.raw)
	}
	if r := api.call(t, "admin", "PUT", "/license", "auto", body); r.code != 200 || r.body["outcome"] != "unchanged" {
		t.Fatalf("renewal again: %d %s", r.code, r.raw)
	}
	admin := e.principal("admin").UserID
	if got := e.adminQuery("SELECT count(*) || ':' || min(body ->> 'actor') || ':' || min(body ->> 'reason') || ':' || min(body #>> '{attributes,previous_license_id}') " +
		"FROM audit.intake WHERE body ->> 'type' = 'license.replaced'"); got != "1:"+admin+":annual renewal:lic-a" {
		t.Fatalf("license.replaced: %s", got)
	}
	if got := e.adminQuery("SELECT count(*) || ':' || min(body #>> '{attributes,new_license_id}') FROM audit.intake WHERE body ->> 'type' = 'license.limited_ended' " +
		"AND body ->> 'target' = 'license:lic-a'"); got != "1:lic-b" {
		t.Fatalf("license.limited_ended: %s", got)
	}
	// Applied at once: the nudge makes the cache read it (AC-27).
	cache.Forget()
	if s, err := cache.State(ctx); err != nil || s != license.StateValid {
		t.Fatalf("after the renewal: %s %v", s, err)
	}
	if got := e.adminQuery("SELECT string_agg(license_id || ':' || (superseded_at IS NOT NULL), ',' ORDER BY installed_at) FROM install.license"); got != "lic-a:true,lic-b:false" {
		t.Fatalf("records: %s", got)
	}
	if got := sweep(t, e); got != "" {
		t.Fatalf("the new licence: %s", got)
	}

	// The rules (PF035), for every role.
	for stmt, want := range map[string]string{
		"UPDATE install.license SET license_id = 'x'":                                      "PF035",
		"UPDATE install.license SET superseded_at = now() WHERE superseded_at IS NOT NULL": "PF035",
		"DELETE FROM install.license":                                                      "PF035",
		"UPDATE install.license_event SET at = now()":                                      "PF035",
		"DELETE FROM install.license_event":                                                "PF035",
		"TRUNCATE install.license_event":                                                   "PF035",
		"UPDATE install.license SET superseded_at = NULL":                                  "PF035",
	} {
		if got := e.adminState(stmt); got != want {
			t.Errorf("%s: %s, want %s", stmt, got, want)
		}
	}
	if got := e.adminState("INSERT INTO install.license (license_id, installation_id, customer_id, modes, not_before, not_after, updates_until, document, " +
		"digest, signature, key_id, installed_by) SELECT 'lic-c', installation_id, customer_id, modes, not_before, not_after, updates_until, document, digest, " +
		"signature, key_id, installed_by FROM install.license WHERE superseded_at IS NULL"); got != "23505" {
		t.Errorf("a second current licence: %s", got)
	}
}
