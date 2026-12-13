package tests

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/installdb"
	inst "github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/internal/license/licensetest"
)

// F-014 T-34b (OQ16; design §3.18): a SaaS instance's installation record
// and licence, as the fleet's iam-migrate Job runs them after the
// migrations. A refused licence on a fresh database records nothing but its
// refusal; the first run records the installation once (mode saas, the
// instance's installation, the licence, MAC key and the decisions' seed)
// and opens it; a rerun, of the same release or the next, changes nothing;
// a renewal is installed and applied; a shorter licence, another
// installation's, one for another mode are refused and audited; a Job of
// another instance is refused before anything is written.
func TestSaaSInstallRecord(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	c := installer(t, e)
	iss := licensetest.New(t)
	v := iss.Verifier(nil)
	pre, err := os.ReadFile(filepath.Join(e.root, "deploy", "fleet", "instances", "example", "preflight.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := inst.ParseDecisions(pre)
	if err != nil {
		t.Fatal(err)
	}
	id, err := license.SaaSInstallationID("canary-1")
	if err != nil {
		t.Fatal(err)
	}
	other, err := license.SaaSInstallationID("canary-2")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	issue := func(lid, installation string, notAfter time.Time, modes ...string) []byte {
		if len(modes) == 0 {
			modes = []string{license.ModeSaaS}
		}
		return iss.Issue(t, licensetest.License(lid, installation, notAfter, modes...))
	}
	job := func(instance string, file []byte, release string) *installdb.SaaS {
		return &installdb.SaaS{Instance: instance, Decisions: d, License: file, Verifier: v,
			Release: installdb.Release{Release: release, ManifestDigest: strings.Repeat("a", 64)}}
	}
	count := func(typ string) string {
		return e.adminQuery("SELECT count(*) FROM audit.intake WHERE body ->> 'type' = '" + typ + "'")
	}
	refusals := func() string {
		return e.adminQuery("SELECT coalesce(string_agg(body #>> '{attributes,reason_code}', ',' ORDER BY body ->> 'time'), '') FROM audit.intake " +
			"WHERE body ->> 'type' = 'license.refused' AND body ->> 'actor' = 'operator:FAIR fleet pipeline'")
	}

	// A fresh database and another installation's licence: refused and
	// recorded, nothing installed.
	if _, err := job("canary-1", issue("saas-canary-2-a", other, now.AddDate(1, 0, 0)), "v1.2.3").Run(ctx, c); license.ReasonOf(err) != license.ReasonOtherInstallation {
		t.Fatalf("another installation's licence on a fresh database: %v", err)
	}
	if got := e.adminQuery("SELECT count(*) FROM install.installation") + ":" + e.adminQuery("SELECT count(*) FROM install.license"); got != "0:0" {
		t.Fatalf("a refused first run recorded %s", got)
	}

	// The first run records the installation once.
	fileA := issue("saas-canary-1-a", id, now.AddDate(1, 0, 0))
	res, err := job("canary-1", fileA, "v1.2.3").Run(ctx, c)
	if err != nil || !res.Recorded || res.InstallationID != id || res.License.Outcome != "installed" || res.License.State != "valid" {
		t.Fatalf("first run: %+v %v", res, err)
	}
	want := map[string]string{
		"SELECT count(*) || ':' || min(state) || ':' || min(mode) || ':' || min(installation_id::text) || ':' || min(customer_id) FROM install.installation": "1:open:saas:" + id + ":acme",
		"SELECT count(*) || ':' || min(kind) || ':' || min(outcome) || ':' || min(release) || ':' || min(operator) FROM install.release":                     "1:install:succeeded:v1.2.3:FAIR fleet pipeline",
		"SELECT count(*) || ':' || min(license_id) || ':' || min(installed_by) FROM install.license WHERE superseded_at IS NULL":                             "1:saas-canary-1-a:operator:FAIR fleet pipeline",
		"SELECT install.license_state()":                                        "valid",
		"SELECT count(*) || ':' || min(profile_id) FROM posture.active_profile": "1:fedramp-moderate",
		"SELECT count(*) FROM posture.mac_key":                                  "1",
		"SELECT deployment_mode FROM posture.state":                             "saas",
		"SELECT count(*) || ':' || min(payload ->> 'state') FROM iam.event_outbox WHERE topic = 'iam.install.state_changed'": "1:open",
		"SELECT count(*) FROM install.decision": "0",
	}
	check := func(when string) {
		t.Helper()
		for q, w := range want {
			if got := e.adminQuery(q); got != w {
				t.Errorf("%s: %s: %s, want %s", when, q, got, w)
			}
		}
	}
	check("first run")
	if got := e.adminQuery("SELECT count(*) || ':' || min(body ->> 'actor') || ':' || min(body #>> '{attributes,instance}') || ':' || " +
		"min(body #>> '{attributes,installation_id}') || ':' || min(body #>> '{attributes,release}') FROM audit.intake WHERE body ->> 'type' = 'install.saas_recorded'"); got !=
		"1:operator:FAIR fleet pipeline:canary-1:"+id+":v1.2.3" {
		t.Errorf("install.saas_recorded: %s", got)
	}
	events := map[string]string{"install.saas_recorded": "1", "license.installed": "1", "posture.seeded": "1", "license.replaced": "0"}
	checkEvents := func(when string) {
		t.Helper()
		for typ, w := range events {
			if got := count(typ); got != w {
				t.Errorf("%s: %s: %s events, want %s", when, typ, got, w)
			}
		}
	}
	checkEvents("first run")

	// Reruns: the same release, then the next, change nothing.
	for _, rel := range []string{"v1.2.3", "v1.3.0"} {
		res, err := job("canary-1", fileA, rel).Run(ctx, c)
		if err != nil || res.Recorded || res.License.Outcome != "unchanged" {
			t.Fatalf("rerun %s: %+v %v", rel, res, err)
		}
		check("rerun " + rel)
		checkEvents("rerun " + rel)
	}

	// A renewal is installed and applied at once.
	fileB := issue("saas-canary-1-b", id, now.AddDate(2, 0, 0))
	res, err = job("canary-1", fileB, "v1.3.0").Run(ctx, c)
	if err != nil || res.Recorded || res.License.Outcome != "replaced" || res.License.PreviousLicenseID != "saas-canary-1-a" {
		t.Fatalf("renewal: %+v %v", res, err)
	}
	want["SELECT count(*) || ':' || min(license_id) || ':' || min(installed_by) FROM install.license WHERE superseded_at IS NULL"] = "1:saas-canary-1-b:operator:FAIR fleet pipeline"
	events["license.replaced"] = "1"
	check("renewal")
	checkEvents("renewal")
	if got := e.adminQuery("SELECT count(*) FROM iam.event_outbox WHERE topic = 'install.license.changed'"); got != "2" {
		t.Errorf("licence changes queued: %s", got)
	}

	// Refused, each audited with its reason, nothing stored: a shorter
	// licence, another installation's, one not permitting saas.
	for _, x := range []struct {
		file []byte
		want license.Reason
	}{
		{issue("saas-canary-1-c", id, now.AddDate(1, 6, 0)), license.ReasonShorter},
		{issue("saas-canary-2-b", other, now.AddDate(3, 0, 0)), license.ReasonOtherInstallation},
		{issue("saas-canary-1-d", id, now.AddDate(3, 0, 0), license.ModeSelfHosted), license.ReasonModeNotPermitted},
	} {
		if _, err := job("canary-1", x.file, "v1.3.0").Run(ctx, c); license.ReasonOf(err) != x.want {
			t.Errorf("want %s: %v", x.want, err)
		}
	}
	if got := refusals(); got != "other_installation,shorter,other_installation,mode_not_permitted" {
		t.Errorf("refusals recorded: %s", got)
	}
	if got := e.adminQuery("SELECT count(*) FROM audit.intake WHERE body ->> 'type' = 'license.refused' AND body::text LIKE '%Acme Test%'"); got != "0" {
		t.Error("a refusal carries licence content")
	}
	check("refusals")
	checkEvents("refusals")
	if got := e.adminQuery("SELECT count(*) FROM install.license"); got != "2" {
		t.Errorf("licences stored: %s", got)
	}

	// Another instance's Job (its own valid licence) on this database: no
	// record, no licence.
	_, err = job("canary-2", issue("saas-canary-2-c", other, now.AddDate(3, 0, 0)), "v1.3.0").Run(ctx, c)
	if !errors.Is(err, installdb.ErrSaaSInstallation) {
		t.Fatalf("another instance's Job: %v", err)
	}
	check("another instance")
	checkEvents("another instance")
}
