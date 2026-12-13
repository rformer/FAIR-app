package fleetctl

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/internal/license/licensetest"
)

func passedReport(p Pin) PreflightReport {
	return PreflightReport{Format: PreflightReportFormat, Release: p.Tag, Purpose: "check", Mode: "saas", Result: "passed",
		Checks: []PreflightCheck{{ID: "node_fips", Result: "passed"}}}
}

// refusedReport is a run refusing for p: node_fips failing on one node (on
// the hard floor), postgres_tls unable to run, and a finding about what the
// release creates (not assessed, never named).
func refusedReport(p Pin) PreflightReport {
	r := passedReport(p)
	r.Result = "refused"
	r.Checks = []PreflightCheck{
		{ID: "node_fips", Result: "failed", Findings: []PreflightFinding{
			{Subject: "node/ip-10-40-1-7", Severity: "critical", HardFloor: true, Remediation: "Run the node on a FIPS-enabled AMI."},
			{Subject: "node/ip-10-40-1-8", Severity: "critical", NotAssessed: true},
		}},
		{ID: "postgres_tls", Result: "error", Error: "dial tcp: i/o timeout"},
		{ID: "admission_policy", Result: "passed"},
	}
	return r
}

// pinRing pins every instance of ring to p in m.
func pinRing(t *testing.T, m fstest.MapFS, p Pin, ids ...string) {
	t.Helper()
	for _, id := range ids {
		in, _ := load(t, m).Instance(id)
		kz, err := WritePin([]byte(in.kustomization), p)
		if err != nil {
			t.Fatal(err)
		}
		m["instances/"+id+"/kustomization.yaml"] = &fstest.MapFile{Data: kz}
	}
}

// TestPromotePreflight (F-014 T-34, OQ4): each instance of the ring
// promoted passes fairctl preflight -mode saas for the release before its
// branch is planned. A failing preflight stops the promotion at that
// instance with the finding named; nothing is planned and later instances
// are not asked. Overrides are refused, in the decisions (before anything
// runs) or in the report.
func TestPromotePreflight(t *testing.T) {
	ctx := context.Background()
	m := fixture(t)
	pinRing(t, m, v02, "vendor-1")
	healthyVendor := func() *fake {
		src := newFake()
		src.on("vendor-1", v02, now.Add(-30*time.Hour))
		return src
	}

	// Passing: both canary instances were preflighted for v0.2.0.
	src := healthyVendor()
	plan, err := load(t, m).Promote(ctx, src, now, v02, "canary")
	if err != nil || len(plan.Changes) != 2 {
		t.Fatalf("%+v %v", plan, err)
	}
	if got := strings.Join(src.preflighted(), ","); got != "canary-1,canary-2" {
		t.Errorf("preflighted %s", got)
	}
	if !strings.Contains(plan.Changes[0].Message, "fairctl preflight -mode saas") {
		t.Errorf("message:\n%s", plan.Changes[0].Message)
	}

	// A failing preflight stops at canary-1 with its findings named.
	src = healthyVendor()
	src.pre["canary-1"] = refusedReport(v02)
	plan, err = load(t, m).Promote(ctx, src, now, v02, "canary")
	stopGate(t, err, "canary-1", "preflight")
	for _, want := range []string{"check node_fips failed for node/ip-10-40-1-7 (critical, hard floor): Run the node on a FIPS-enabled AMI.",
		"check postgres_tls could not run: dial tcp: i/o timeout"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%v\nlacks %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "ip-10-40-1-8") || strings.Contains(err.Error(), "admission_policy") {
		t.Errorf("names what did not fail: %v", err)
	}
	if len(plan.Changes) != 0 || src.asked("canary-2") {
		t.Errorf("went on after canary-1: %+v %v", plan, src.calls)
	}

	cases := map[string]struct {
		set    func(src *fake, m fstest.MapFS)
		detail string
	}{
		"overrides in the report": {func(src *fake, _ fstest.MapFS) {
			r := passedReport(v02)
			r.Overrides = []PreflightOverride{{Check: "node_fips", Subject: "node/a", Refusal: "SaaS allows no override"}}
			src.pre["canary-1"] = r
		}, "overrides refused: SaaS allows no override (OQ4): node_fips:node/a"},
		"passed with overrides": {func(src *fake, _ fstest.MapFS) {
			r := refusedReport(v02)
			r.Result = "passed_with_overrides"
			src.pre["canary-1"] = r
		}, "refused (passed_with_overrides)"},
		"overrides in the decisions": {func(_ *fake, m fstest.MapFS) {
			b := strings.Replace(string(m["instances/canary-1/preflight.yaml"].Data), "overrides: []",
				"overrides:\n  - check: node_fips\n    subject: node/a\n    reason: the nodes are replaced next week", 1)
			m["instances/canary-1/preflight.yaml"] = &fstest.MapFile{Data: []byte(b)}
		}, "overrides refused: SaaS allows no override (OQ4): node_fips:node/a"},
		"self-hosted decisions": {func(_ *fake, m fstest.MapFS) {
			b := strings.Replace(string(m["instances/canary-1/preflight.yaml"].Data), "mode: saas", "mode: self-hosted", 1)
			m["instances/canary-1/preflight.yaml"] = &fstest.MapFile{Data: []byte(b)}
		}, "mode is \"self-hosted\""},
		"no decisions": {func(_ *fake, m fstest.MapFS) {
			delete(m, "instances/canary-1/preflight.yaml")
		}, "preflight.yaml is missing"},
		"invalid decisions": {func(_ *fake, m fstest.MapFS) {
			b := strings.Replace(string(m["instances/canary-1/preflight.yaml"].Data), "currency: USD", "currency: usd", 1)
			m["instances/canary-1/preflight.yaml"] = &fstest.MapFile{Data: []byte(b)}
		}, "currency"},
		"another release's package": {func(src *fake, _ fstest.MapFS) {
			src.pre["canary-1"] = passedReport(v01)
		}, "for release \"v0.1.0\", not v0.2.0"},
		"another mode": {func(src *fake, _ fstest.MapFS) {
			r := passedReport(v02)
			r.Mode = "self-hosted"
			src.pre["canary-1"] = r
		}, "mode \"self-hosted\""},
		"fairctl fails": {func(src *fake, _ fstest.MapFS) {
			src.preErr["canary-1"] = errors.New("unreachable: the cluster did not answer")
		}, "unreachable"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			mm := fstest.MapFS{}
			for k, v := range m {
				mm[k] = v
			}
			src := healthyVendor()
			c.set(src, mm)
			plan, err := load(t, mm).Promote(ctx, src, now, v02, "canary")
			stopGate(t, err, "canary-1", "preflight")
			if !strings.Contains(err.Error(), c.detail) {
				t.Errorf("%v\nlacks %q", err, c.detail)
			}
			if len(plan.Changes) != 0 || src.asked("canary-2") {
				t.Errorf("went on: %+v %v", plan, src.calls)
			}
			if strings.HasPrefix(name, "overrides in the decisions") || name == "no decisions" || name == "self-hosted decisions" || name == "invalid decisions" {
				if len(src.preflighted()) != 0 {
					t.Errorf("fairctl ran: %v", src.calls)
				}
			}
		})
	}
}

// TestMergeCheckPreflight: merge-check repeats the instance's SaaS
// preflight before a promotion merges.
func TestMergeCheckPreflight(t *testing.T) {
	ctx := context.Background()
	m := fixture(t)
	pinRing(t, m, v02, "vendor-1")
	base := load(t, m)
	src := newFake()
	src.on("vendor-1", v02, now.Add(-30*time.Hour))
	plan, err := base.Promote(ctx, src, now, v02, "canary")
	if err != nil {
		t.Fatal(err)
	}
	head := fstest.MapFS{}
	for k, v := range m {
		head[k] = v
	}
	merge(head, Plan{Changes: plan.Changes[:1]})
	src.pre["canary-1"] = refusedReport(v02)
	_, err = MergeCheck(ctx, src, now, base, load(t, head))
	stopGate(t, err, "canary-1", "preflight")
	delete(src.pre, "canary-1")
	if msg, err := MergeCheck(ctx, src, now, base, load(t, head)); err != nil || !strings.Contains(msg, "may merge now") {
		t.Errorf("%s %v", msg, err)
	}
}

// saasLicense issues a licence for instance from a throwaway key, which
// LicenseVerifier trusts for the test.
func saasLicense(t *testing.T, iss *licensetest.Issuer, instance, id string, notAfter time.Time) []byte {
	t.Helper()
	inst, err := license.SaaSInstallationID(instance)
	if err != nil {
		t.Fatal(err)
	}
	l := licensetest.License(id, inst, notAfter, license.ModeSaaS)
	l.IssuedAt = now.Add(-48 * time.Hour).Format(license.TimeLayout)
	l.NotBefore = l.IssuedAt
	return iss.Issue(t, l)
}

func trustIssuer(t *testing.T) *licensetest.Issuer {
	t.Helper()
	iss := licensetest.New(t)
	old := LicenseVerifier
	LicenseVerifier = func() (*license.Verifier, error) { return iss.Verifier(nil), nil }
	t.Cleanup(func() { LicenseVerifier = old })
	return iss
}

// addInstance copies canary-2 as a new instance id, pinned to p.
func addInstance(t *testing.T, m fstest.MapFS, id string, p Pin, lic []byte) {
	t.Helper()
	for _, n := range []string{"kustomization.yaml", "rollout.yaml", "preflight.yaml"} {
		m["instances/"+id+"/"+n] = &fstest.MapFile{Data: m["instances/canary-2/"+n].Data}
	}
	pinRing(t, m, p, id)
	if lic != nil {
		m["instances/"+id+"/license.json"] = &fstest.MapFile{Data: lic}
	}
}

// TestOnboarding (F-014 T-34, OQ4 and OQ16): the branch adding an instance
// merges only with the instance's licence verifying (mode saas, its
// installation) and its SaaS preflight passing on its release.
func TestOnboarding(t *testing.T) {
	ctx := context.Background()
	iss := trustIssuer(t)
	base := load(t, fixture(t))
	head := func(lic []byte) *Fleet {
		m := fixture(t)
		addInstance(t, m, "acme", v01, lic)
		return load(t, m)
	}
	good := saasLicense(t, iss, "acme", "saas-acme-1", now.AddDate(1, 0, 0))

	src := newFake()
	msg, err := MergeCheck(ctx, src, now, base, head(good))
	if err != nil || !strings.Contains(msg, "acme: onboarding on v0.1.0") {
		t.Fatalf("%s %v", msg, err)
	}
	if got := strings.Join(src.preflighted(), ","); got != "acme" {
		t.Errorf("preflighted %q", got)
	}

	src.pre["acme"] = refusedReport(v01)
	_, err = MergeCheck(ctx, src, now, base, head(good))
	stopGate(t, err, "acme", "preflight")

	for name, lic := range map[string][]byte{
		"no licence":         nil,
		"another instance's": saasLicense(t, iss, "other", "saas-other-1", now.AddDate(1, 0, 0)),
		"ended":              saasLicense(t, iss, "acme", "saas-acme-0", now.Add(-time.Hour)),
		"untrusted key":      saasLicense(t, licensetest.New(t), "acme", "saas-acme-2", now.AddDate(1, 0, 0)),
	} {
		src := newFake()
		_, err := MergeCheck(ctx, src, now, base, head(lic))
		stopGate(t, err, "acme", "license")
		if len(src.preflighted()) != 0 {
			t.Errorf("%s: preflight ran", name)
		}
	}

	// Two instances at once, or with a pin change: refused.
	m := fixture(t)
	addInstance(t, m, "acme", v01, good)
	addInstance(t, m, "beta", v01, saasLicense(t, iss, "beta", "saas-beta-1", now.AddDate(1, 0, 0)))
	if _, err := MergeCheck(ctx, newFake(), now, base, load(t, m)); err == nil {
		t.Error("two instances onboarded in one branch")
	}
}

// TestLicenseBranches (F-014 T-34, OQ16): a new licence reaches an
// instance as one branch changing only its license.json, checked again by
// merge-check; renewals never shorten the term.
func TestLicenseBranches(t *testing.T) {
	ctx := context.Background()
	iss := trustIssuer(t)
	m := fixture(t)
	first := saasLicense(t, iss, "canary-1", "saas-canary-1-a", now.AddDate(0, 1, 0))
	m["instances/canary-1/license.json"] = &fstest.MapFile{Data: first}
	base := load(t, m)

	renewal := saasLicense(t, iss, "canary-1", "saas-canary-1-b", now.AddDate(1, 0, 0))
	plan, err := base.LicenseChange("canary-1", renewal, now)
	if err != nil || len(plan.Changes) != 1 {
		t.Fatalf("%+v %v", plan, err)
	}
	c := plan.Changes[0]
	if c.Branch != "fleet/license/saas-canary-1-b/canary-1" || len(c.Files) != 1 || string(c.Files["instances/canary-1/license.json"]) != string(renewal) ||
		!strings.Contains(c.Message, "Fleet-License: saas-canary-1-b") {
		t.Fatalf("change %+v", c)
	}
	head := fstest.MapFS{}
	for k, v := range m {
		head[k] = v
	}
	merge(head, plan)
	if msg, err := MergeCheck(ctx, newFake(), now, base, load(t, head)); err != nil || !strings.Contains(msg, "the licence may merge now") {
		t.Errorf("merge-check: %s %v", msg, err)
	}
	// A licence for another instance, the same licence, a shorter term.
	for name, f := range map[string][]byte{
		"other instance": saasLicense(t, iss, "canary-2", "saas-canary-2-a", now.AddDate(1, 0, 0)),
		"same":           first,
		"shorter":        saasLicense(t, iss, "canary-1", "saas-canary-1-c", now.AddDate(0, 0, 7)),
	} {
		if _, err := base.LicenseChange("canary-1", f, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := base.LicenseChange("nope", renewal, now); err == nil {
		t.Error("an unknown instance licensed")
	}
	// merge-check refuses a licence that does not verify for the instance.
	bad := fstest.MapFS{}
	for k, v := range m {
		bad[k] = v
	}
	bad["instances/canary-1/license.json"] = &fstest.MapFile{Data: saasLicense(t, iss, "canary-2", "saas-canary-2-b", now.AddDate(1, 0, 0))}
	_, err = MergeCheck(ctx, newFake(), now, base, load(t, bad))
	stopGate(t, err, "canary-1", "license")
}

// TestRenewals: the renewal job issues when the terms end later than the
// licence and alerts when a licence ends with no longer term.
func TestRenewals(t *testing.T) {
	iss := trustIssuer(t)
	m := fixture(t)
	m["instances/vendor-1/license.json"] = &fstest.MapFile{Data: saasLicense(t, iss, "vendor-1", "saas-vendor-1-a", now.AddDate(2, 0, 0))}
	m["instances/canary-1/license.json"] = &fstest.MapFile{Data: saasLicense(t, iss, "canary-1", "saas-canary-1-a", now.AddDate(0, 0, 20))}
	m["instances/canary-2/license.json"] = &fstest.MapFile{Data: saasLicense(t, iss, "canary-2", "saas-canary-2-a", now.AddDate(0, 0, 20))}
	m["instances/general-1/license.json"] = &fstest.MapFile{Data: saasLicense(t, iss, "canary-2", "saas-canary-2-x", now.AddDate(1, 0, 0))}
	terms := func(id string, end time.Time) *license.Terms {
		return &license.Terms{Format: license.TermsFormat, Instance: id, Customer: license.Customer{ID: "c", Name: "C"},
			NotAfter: end.Format(license.TimeLayout), UpdatesUntil: end.Format(license.DateLayout)}
	}
	rows, err := load(t, m).Renewals(now, 60*24*time.Hour, map[string]*license.Terms{
		"canary-1":  terms("canary-1", now.AddDate(1, 0, 20)), // extended: issue
		"canary-2":  terms("canary-2", now.AddDate(0, 0, 20)), // not extended: alert
		"general-2": terms("general-2", now.AddDate(1, 0, 0)), // no licence yet: issue
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][2]string{
		"vendor-1":  {LicenseValid, ""},
		"canary-1":  {LicenseEnding, RenewIssue},
		"canary-2":  {LicenseEnding, RenewAlert},
		"general-1": {LicenseInvalid, RenewAlert},
		"general-2": {LicenseMissing, RenewIssue},
	}
	for _, r := range rows {
		if w := want[r.Instance]; r.State != w[0] || r.Action != w[1] {
			t.Errorf("%s: %s %s, want %v (%s)", r.Instance, r.State, r.Action, w, r.Detail)
		}
	}
	if _, err := load(t, m).Renewals(now, time.Hour, map[string]*license.Terms{"vendor-1": terms("canary-1", now)}); err == nil {
		t.Error("another instance's terms accepted")
	}
}

func TestParsePreflightOutput(t *testing.T) {
	r, err := ParsePreflightOutput([]byte(`{"command":"preflight","report":{"format":"fair.preflight-report.v1","release":"v0.2.0","mode":"saas","result":"passed","checks":[],"overrides":[]}}`), nil, "")
	if err != nil || r.Result != "passed" || r.Release != "v0.2.0" {
		t.Errorf("%+v %v", r, err)
	}
	if _, err := ParsePreflightOutput([]byte(`{"command":"preflight","ok":false,"exit_code":4,"error":{"code":"unreachable","message":"the cluster is unreachable"}}`), errors.New("exit status 4"), ""); err == nil ||
		!strings.Contains(err.Error(), "unreachable: the cluster is unreachable") {
		t.Errorf("error document: %v", err)
	}
	if _, err := ParsePreflightOutput([]byte("panic"), errors.New("exit status 2"), "boom"); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("no document: %v", err)
	}
}

// TestLivePreflight runs Live.Preflight with a stand-in fairctl: the
// decisions and licence come from the fleet in a private directory, the
// kubeconfig names the instance's API server with the runner's token file,
// and the report is read from the JSON document.
func TestLivePreflight(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script stands in for fairctl")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	rec := filepath.Join(dir, "rec")
	fake := filepath.Join(dir, "fairctl")
	script := `#!/bin/sh
echo "$@" > "` + rec + `"
d=""; k=""
while [ $# -gt 0 ]; do case "$1" in -decisions) d="$2"; shift;; -kubeconfig) k="$2"; shift;; esac; shift; done
cat "$k" >> "` + rec + `"
[ -f "$(dirname "$d")/license.json" ] && echo LICENSE >> "` + rec + `"
grep -q "mode: saas" "$d" || exit 2
echo '{"command":"preflight","run_id":"r","digest":"d","report":{"format":"fair.preflight-report.v1","release":"v0.2.0","purpose":"check","mode":"saas","result":"refused","checks":[{"id":"node_fips","result":"failed","findings":[{"subject":"node/n1","severity":"critical","hard_floor":true}]}],"overrides":[]}}'
exit 1
`
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil { // #nosec G306 -- an executable test script
		t.Fatal(err)
	}
	m := fixture(t)
	m["instances/canary-1/license.json"] = &fstest.MapFile{Data: []byte(`{"license":{}}`)}
	in, _ := load(t, m).Instance("canary-1")
	l := Live{Credentials: filepath.Join(dir, "creds"), Fairctl: fake, Package: "/pkg/fair-v0.2.0-airgap", ReleaseKey: "/keys/cosign.pub"}
	r, err := l.Preflight(context.Background(), in, v02)
	if err != nil {
		t.Fatal(err)
	}
	if r.Result != "refused" || len(r.Checks) != 1 {
		t.Errorf("report %+v", r)
	}
	err = PreflightGate(context.Background(), fixedReport{r}, in, v02)
	stopGate(t, err, "canary-1", "preflight")
	b, _ := os.ReadFile(rec) // #nosec G304 -- the test's temporary file
	got := string(b)
	for _, want := range []string{"preflight -mode saas -output json -decisions ", "-package /pkg/fair-v0.2.0-airgap -key /keys/cosign.pub",
		"server: \"https://canary-1.k8s.example.test\"", filepath.Join(dir, "creds", "canary-1", "preflight-token"),
		filepath.Join(dir, "creds", "canary-1", "ca.crt"), "LICENSE"} {
		if !strings.Contains(got, want) {
			t.Errorf("fairctl saw\n%s\nwithout %q", got, want)
		}
	}
	if _, err := (Live{}).Preflight(context.Background(), in, v02); err == nil {
		t.Error("ran without fairctl, package and key")
	}
}

// fixedReport is a source whose preflight returns one report.
type fixedReport struct{ r PreflightReport }

func (f fixedReport) Flux(context.Context, Instance) (Flux, error) { return Flux{}, nil }
func (f fixedReport) Ready(context.Context, Instance) error        { return nil }
func (f fixedReport) Alerts(context.Context, Instance, time.Duration) ([]string, error) {
	return nil, nil
}
func (f fixedReport) Preflight(context.Context, Instance, Pin) (PreflightReport, error) {
	return f.r, nil
}

// TestExamplePreflight: the template instance's decisions are a valid SaaS
// preflight's.
func TestExamplePreflight(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "fleet", "instances", "example", "preflight.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckPreflightDecisions(b); err != nil {
		t.Fatal(err)
	}
}
