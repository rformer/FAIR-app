package tests

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/authn/saml/samltest"
	inst "github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/installrun"
	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/internal/license/licensetest"
	"github.com/rformer/fair-app/internal/posture"
	"github.com/rformer/fair-app/internal/preflight"
	"github.com/rformer/fair-app/pkg/settings"
)

// installDecisions writes the documented example decisions changed for a
// database test: a SAML IdP with its metadata file, node FIPS attested, a
// storage class attested, break-glass with one holder, this release's
// scanner permission manifest.
func installDecisions(t *testing.T, e *env) *inst.Decisions {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.root, "docs", "formats", "fair-install-decisions-v1.md"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)## Example\\s*```yaml\\n(.*?)```").FindSubmatch(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")))
	if m == nil {
		t.Fatal("no example decisions")
	}
	digest, err := posture.CurrentAccessDigest()
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.NewReplacer(
		"idp:\n  kind: oidc\n  name: Corporate SSO\n  issuer: https://login.example.com/\n  client_id: fair-platform\n  client_secret_file: secrets/oidc-client-secret\n",
		"idp:\n  kind: saml\n  name: Corporate SSO\n  metadata_file: idp-metadata.xml\n",
		"manifest_sha256: 3f5b9c8a6e0d1f2a4b7c9e0d1f2a3b4c5d6e7f8091a2b3c4d5e6f7a8b9c0d1e2", "manifest_sha256: "+digest,
		"node_fips:\n  evidence: probe\n", "node_fips:\n  evidence: attest\n  reason: The nodes run the platform team's FIPS-enabled image\n",
		"break_glass:\n  enabled: false\n", "break_glass:\n  enabled: true\n  reason: disaster recovery per runbook 7\n  holders: [bg1@example.com]\n",
	).Replace(string(m[1]))
	if !strings.Contains(doc, "kind: saml") || !strings.Contains(doc, "evidence: attest") || !strings.Contains(doc, "enabled: true") {
		t.Fatalf("the example decisions changed shape:\n%s", doc)
	}
	dir := t.TempDir()
	key, err := samltest.NewKey("login.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "idp-metadata.xml"), samlMetadata("https://login.example.com/entity", key), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "decisions.yaml")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil { // #nosec G703 -- a test file in t.TempDir()
		t.Fatal(err)
	}
	d, err := inst.LoadDecisions(p)
	if err != nil {
		t.Fatalf("decisions: %v", err)
	}
	return d
}

// fakeProvisioning stands in for steps 4 to 7 (T-18b): each step creates
// its resources once (a resumed step finds them) and removes them.
type fakeProvisioning struct {
	mu        sync.Mutex
	resources map[string]bool
	generated map[string]int // how often each was created
	removed   []inst.Step
	labels    map[string]string // node FIPS and storage-class attestations
}

func newFakeProvisioning() *fakeProvisioning {
	return &fakeProvisioning{resources: map[string]bool{}, generated: map[string]int{}, labels: map[string]string{}}
}

type fakeStep struct {
	f     *fakeProvisioning
	step  inst.Step
	items []string
}

func (s fakeStep) Run(_ context.Context, r *installrun.Run) error {
	s.f.mu.Lock()
	for _, it := range s.items {
		if !s.f.resources[it] {
			s.f.resources[it] = true
			s.f.generated[it]++
		}
	}
	s.f.mu.Unlock()
	return r.RecordProvisioned(s.step, s.items)
}

// fakeDatabaseStep is step 5: the roles (a fake), then its migrations and
// records (F-014 T-18d). The database is migrated already, so the
// release's migrations find nothing to apply, as for a resumed install.
type fakeDatabaseStep struct{ fakeStep }

func (s fakeDatabaseStep) Run(ctx context.Context, r *installrun.Run) error {
	if err := s.fakeStep.Run(ctx, r); err != nil {
		return err
	}
	return installrun.Bootstrap(ctx, r)
}

func (s fakeStep) Remove(context.Context, *installrun.Run) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	for _, it := range s.items {
		delete(s.f.resources, it)
	}
	s.f.removed = append(s.f.removed, s.step)
	return nil
}

func (f *fakeProvisioning) AttestNodeFIPS(_ context.Context, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.labels["nodes"] = reason
	return nil
}

func (f *fakeProvisioning) AttestStorageClass(_ context.Context, class, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.labels["class/"+class] = reason
	return nil
}

// fakeConfigMaps is the cluster's fair-install ConfigMap.
type fakeConfigMaps struct {
	mu   sync.Mutex
	data map[string]string
}

func (c *fakeConfigMaps) GetConfigMap(context.Context, string, string) (map[string]string, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.data, c.data != nil, nil
}

func (c *fakeConfigMaps) ApplyConfigMap(_ context.Context, _, _ string, _, data map[string]string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = data
	return nil
}

func (c *fakeConfigMaps) DeleteConfigMap(context.Context, string, string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = nil
	return nil
}

// fakeLicense is the install's licence: one test licence for every run
// of the test binary (the same digest on every resume), verified with its
// throwaway key.
type fakeLicense struct{ v *license.Verified }

func (f fakeLicense) License(context.Context) (installrun.License, error) {
	return installrun.License{InstallationID: testInstallation, CustomerID: "acme", Verified: f.v}, nil
}

var (
	installLicenseOnce sync.Once
	installLicense     fakeLicense
)

func testInstallLicense(t *testing.T) fakeLicense {
	t.Helper()
	installLicenseOnce.Do(func() {
		iss := licensetest.New(t)
		file := iss.Issue(t, licensetest.License("lic-install-1", testInstallation, time.Now().Add(400*24*time.Hour)))
		v, err := iss.Verifier(nil).Verify(file, license.Expect{Mode: license.ModeSelfHosted})
		if err != nil {
			t.Fatal(err)
		}
		installLicense = fakeLicense{v}
	})
	return installLicense
}

// installSteps are the bodies of steps 1 to 7 over fakes: a verified
// release, the decisions, a preflight run with one override applied, and
// the provisioning.
func installSteps(f *fakeProvisioning) installrun.Steps {
	return installrun.Standard(installrun.Steps{
		inst.StepVerify: installrun.StepFunc(func(_ context.Context, r *installrun.Run) error {
			return r.RecordRelease(installrun.Release{Release: "1.2.3", ManifestDigest: strings.Repeat("a", 64), PackageDigest: strings.Repeat("b", 64)})
		}),
		inst.StepDecisions: installrun.StepFunc(func(_ context.Context, r *installrun.Run) error {
			return r.RecordDecisionsFile(strings.Repeat("c", 64))
		}),
		inst.StepPreflight: installrun.StepFunc(func(_ context.Context, r *installrun.Run) error {
			rep := overriddenReport([3]string{"pod_hardening", preflight.SourceDrift, "workload/fair-platform/Deployment/iam"})
			rep.Purpose, rep.Profile = preflight.PurposeInstall, settings.ProfileFedRAMPModerate
			_, err := r.RecordPreflight(rep)
			return err
		}),
		inst.StepCredentials: fakeStep{f, inst.StepCredentials, []string{"keystore/iam/jwt", "keystore/database/app_rw"}},
		inst.StepDatabase:    fakeDatabaseStep{fakeStep{f, inst.StepDatabase, []string{"role/app_rw"}}},
		inst.StepProvision:   fakeStep{f, inst.StepProvision, []string{"bucket/fair-audit", "stream/FAIR_IAM"}},
		inst.StepChart:       fakeStep{f, inst.StepChart, []string{"helm/fair-platform"}},
	})
}

// newInstallRun is a fairctl process: the run read back from the log.
func newInstallRun(t *testing.T, e *env, dir string, d *inst.Decisions, f *fakeProvisioning, cm *fakeConfigMaps) (*installrun.Run, func()) {
	t.Helper()
	logFile := filepath.Join(dir, inst.LogFile)
	entries, err := installrun.ReadLog(logFile)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := installrun.ReadFacts(entries)
	if err != nil {
		t.Fatal(err)
	}
	lg, err := inst.OpenLog(logFile)
	if err != nil {
		t.Fatal(err)
	}
	db := installrun.DatabaseFunc(func(ctx context.Context) (*pgx.Conn, error) { return pgx.ConnectConfig(ctx, migratorConfig(t, e)) })
	r := &installrun.Run{Decisions: d, Recorder: inst.NewRecorder(lg, cm, inst.ProgressOf(entries)), Facts: facts, DB: db,
		License: testInstallLicense(t), Cluster: f, BreakGlassDir: filepath.Join(dir, "codes"), ReportDir: dir}
	return r, func() { _ = lg.Close() }
}

// F-014 T-18a (F-014-AC-09, AC-12, AC-13; design §3.4, D-OQ8, D-OQ13):
// fairctl install interrupted at every point (after each step's body, and
// after each committed part of step 8) and resumed each time, over fakes
// for steps 1 to 7 and a real database for 8 to 10: nothing is generated,
// seeded or recorded twice; every decision and attestation is recorded and
// audited once; the install report is written and recorded once; the
// installation opens and the state change is queued for NATS. install
// remove then refuses the open installation.
func TestInstallResume(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	d := installDecisions(t, e)
	f := newFakeProvisioning()
	cm := &fakeConfigMaps{}
	dir := t.TempDir()
	steps := installSteps(f)

	points := append([]string{"verify", "decisions", "preflight", "credentials"}, installrun.BootstrapParts()...)
	points = append(append(append(points, "database", "provision", "chart"), installrun.RecordParts()...), "record", "events", "report")
	var codes string
	for i, pt := range points {
		r, done := newInstallRun(t, e, dir, d, f, cm)
		r.Interrupt = func(p string) error {
			if p == pt {
				return installrun.ErrInterrupted
			}
			return nil
		}
		err := installrun.Install(ctx, steps, r, i > 0)
		done()
		if !errors.Is(err, installrun.ErrInterrupted) {
			t.Fatalf("interrupted at %s: %v", pt, err)
		}
		if pt == installrun.PartBreakGlass {
			codes = readDir(t, r.BreakGlassDir)
		}
		// A new install over the log is refused: resume or remove.
		if i == 0 {
			r2, done2 := newInstallRun(t, e, dir, d, f, cm)
			if err := installrun.Install(ctx, steps, r2, false); !errors.Is(err, installrun.ErrStarted) {
				t.Fatalf("a new install over a started one: %v", err)
			}
			done2()
		}
	}
	r, done := newInstallRun(t, e, dir, d, f, cm)
	if err := installrun.Install(ctx, steps, r, true); err != nil {
		t.Fatalf("the last resume: %v", err)
	}
	done()
	// Done: resuming again does nothing.
	r, done = newInstallRun(t, e, dir, d, f, cm)
	if err := installrun.Install(ctx, steps, r, true); err != nil {
		t.Fatalf("resume a finished install: %v", err)
	}
	done()

	// Steps 4 to 7: everything created once.
	for it, n := range f.generated {
		if n != 1 {
			t.Errorf("%s created %d times", it, n)
		}
	}
	if len(f.generated) != 6 || f.labels["nodes"] == "" || f.labels["class/gp3-encrypted"] == "" {
		t.Errorf("provisioned %v, attested %v", f.generated, f.labels)
	}
	for _, s := range inst.Steps() {
		if cm.data[string(s)] != string(inst.StateDone) {
			t.Errorf("ConfigMap: %s is %s", s, cm.data[string(s)])
		}
	}
	// The enrollment code was written once, before its commit.
	if got := readDir(t, r.BreakGlassDir); got != codes || !strings.Contains(got, "1-bg1@example.com.code:fbg_") {
		t.Errorf("enrollment codes rewritten or missing: %q, then %q", codes, got)
	}

	// The database: each record once.
	nDecisions := len(installrun.Decisions(d))
	nPreflight := len(r.Facts.Preflight)
	for what, want := range map[string]string{
		"SELECT count(*) || ':' || min(state) || ':' || min(mode) FROM install.installation":                     "1:open:self-hosted",
		"SELECT count(*) || ':' || min(kind) || ':' || min(outcome) || ':' || min(release) FROM install.release": "1:install:succeeded:1.2.3",
		"SELECT count(*) FROM install.report":                                                                                   "1",
		"SELECT count(*) || ':' || min(license_id) || ':' || min(installed_by) FROM install.license":                            "1:lic-install-1:operator:Jane Admin",
		"SELECT install.license_state()":                                                                                        "valid",
		"SELECT count(*) FROM install.decision":                                                                                 strconv.Itoa(nDecisions),
		"SELECT count(*) FROM install.decision WHERE attested":                                                                  "3",
		"SELECT count(*) FROM install.preflight":                                                                                strconv.Itoa(nPreflight),
		"SELECT count(*) || ':' || min(profile_id) FROM posture.active_profile":                                                 "1:fedramp-moderate",
		"SELECT count(*) FROM posture.mac_key":                                                                                  "1",
		"SELECT deployment_mode FROM posture.state":                                                                             "self-hosted",
		"SELECT count(*) || ':' || min(currency) FROM risk.instance":                                                            "1:USD",
		"SELECT count(*) || ':' || bool_and(enabled) FROM iam.idp":                                                              "1:true",
		"SELECT count(*) FROM iam.app_user u WHERE iam.is_root_grantor(u.id) AND u.source = 'jit'":                              "1",
		"SELECT count(*) FROM iam.app_user WHERE source = 'breakglass'":                                                         "1",
		"SELECT state FROM posture.k8s_access":                                                                                  "granted",
		"SELECT count(*) || ':' || min(operator) || ':' || min(check_id) FROM posture.deployment_exception":                     "1:Jane Admin:pod_hardening",
		"SELECT count(*) || ':' || min(payload ->> 'state') FROM iam.event_outbox WHERE topic = 'iam.install.state_changed'":    "1:open",
		"SELECT (report ->> 'format') || ':' || (report ->> 'installation_id') FROM install.report":                             "fair.install-report.v1:" + testInstallation,
		"SELECT count(*) FROM install.report WHERE text LIKE '%attestation node_fips: The nodes run%(attested, not verified)%'": "1",
	} {
		if got := e.adminQuery(what); got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
	}
	if nPreflight < 2 {
		t.Errorf("the preflight interrupted after its body ran again: %d runs", nPreflight)
	}
	// The trail: each event once.
	resumes := strconv.Itoa(len(points))
	for typ, want := range map[string]string{
		"install.completed": "1", "idp.bootstrapped": "1", "user.admin_bootstrapped": "1", "posture.seeded": "1", "risk.currency_set": "1",
		"posture.k8s_access_granted": "1", "breakglass.enabled": "1", "posture.deployment_exception_created": "1", "license.installed": "1",
		"install.decision_recorded": strconv.Itoa(nDecisions), "install.attested": "3", "install.resumed": resumes,
		"install.preflight_run": strconv.Itoa(nPreflight), "install.preflight_override": strconv.Itoa(nPreflight),
	} {
		if got := e.adminQuery("SELECT count(*) FROM audit.intake WHERE body ->> 'type' = '" + typ + "'"); got != want {
			t.Errorf("%s: %s events, want %s", typ, got, want)
		}
	}
	if got := e.adminQuery("SELECT count(DISTINCT body ->> 'actor') || ':' || min(body ->> 'actor') FROM audit.intake WHERE body ->> 'type' LIKE 'install.%'"); got != "1:operator:Jane Admin" {
		t.Errorf("install events' actors: %s", got)
	}
	// The report files are the recorded report.
	b, err := os.ReadFile(filepath.Join(dir, installrun.ReportText)) // #nosec G304 -- the report the test wrote
	if err != nil {
		t.Fatal(err)
	}
	if got := e.adminQuery("SELECT text FROM install.report"); got != strings.TrimRight(string(b), "\n") {
		t.Errorf("the report text differs from the file:\n%s\n---\n%s", got, b)
	}

	// install remove refuses the open installation.
	r, done = newInstallRun(t, e, dir, d, f, cm)
	defer done()
	if _, err := installrun.Remove(ctx, steps, r); !errors.Is(err, installrun.ErrOpen) {
		t.Fatalf("remove an open installation: %v", err)
	}
	if len(f.removed) != 0 || cm.data == nil {
		t.Errorf("removed %v from an open installation", f.removed)
	}
}

// TestInstallRemove: an unfinished install that reached the database is
// removed only while it is installing: its release record ends removed,
// what its steps created is removed in reverse order, every step is
// pending again and the ConfigMap is deleted; a new install then starts
// over without re-recording what the database keeps.
func TestInstallRemove(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	d := installDecisions(t, e)
	f := newFakeProvisioning()
	cm := &fakeConfigMaps{}
	dir := t.TempDir()
	steps := installSteps(f)
	r, done := newInstallRun(t, e, dir, d, f, cm)
	r.Interrupt = func(p string) error {
		if p == "record" {
			return installrun.ErrInterrupted
		}
		return nil
	}
	if err := installrun.Install(ctx, steps, r, false); !errors.Is(err, installrun.ErrInterrupted) {
		t.Fatal(err)
	}
	done()
	r, done = newInstallRun(t, e, dir, d, f, cm)
	removed, err := installrun.Remove(ctx, steps, r)
	done()
	if err != nil || len(removed) != 8 {
		t.Fatalf("remove: %v %v", removed, err)
	}
	want := []inst.Step{inst.StepChart, inst.StepProvision, inst.StepDatabase, inst.StepCredentials}
	if len(f.removed) != len(want) || len(f.resources) != 0 || cm.data != nil {
		t.Fatalf("removed %v (want %v), left %v, ConfigMap %v", f.removed, want, f.resources, cm.data)
	}
	for i := range want {
		if f.removed[i] != want[i] {
			t.Errorf("removal order %v, want %v", f.removed, want)
		}
	}
	if got := e.adminQuery("SELECT outcome FROM install.release"); got != "removed" {
		t.Errorf("release record: %s", got)
	}
	if got := e.adminQuery("SELECT count(*) FROM audit.intake WHERE body ->> 'type' = 'install.removed'"); got != "1" {
		t.Errorf("install.removed: %s", got)
	}
	// Started over: a new release record; nothing recorded twice.
	r, done = newInstallRun(t, e, dir, d, f, cm)
	defer done()
	if r.Facts.Release != nil || r.Recorder.Progress[inst.StepVerify] != inst.StatePending {
		t.Fatalf("after remove: facts %+v, progress %v", r.Facts, r.Recorder.Progress)
	}
	if err := installrun.Install(ctx, steps, r, false); err != nil {
		t.Fatalf("install after remove: %v", err)
	}
	for what, want := range map[string]string{
		"SELECT string_agg(coalesce(outcome, '-'), ',' ORDER BY started_at) FROM install.release": "removed,succeeded",
		"SELECT count(*) FROM install.decision":                                                   strconv.Itoa(len(installrun.Decisions(d))),
		"SELECT count(*) FROM iam.idp":                                                            "1",
		"SELECT count(*) FROM posture.mac_key":                                                    "1",
		"SELECT count(*) FROM posture.deployment_exception":                                       "1",
		"SELECT count(*) FROM audit.intake WHERE body ->> 'type' = 'posture.seeded'":              "1",
		"SELECT state FROM install.installation":                                                  "open",
	} {
		if got := e.adminQuery(what); got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
	}
}

// readDir lists a directory's files as name:first code line.
func readDir(t *testing.T, dir string) string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, en := range ents {
		b, err := os.ReadFile(filepath.Join(dir, en.Name())) // #nosec G304 -- a test directory
		if err != nil {
			t.Fatal(err)
		}
		code := ""
		for _, l := range strings.Split(string(b), "\n") {
			if c, ok := strings.CutPrefix(l, "code: "); ok {
				code = c
			}
		}
		if info, err := en.Info(); err == nil && info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
			t.Errorf("%s is open to others: %v", en.Name(), info.Mode())
		}
		out = append(out, en.Name()+":"+code)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}
