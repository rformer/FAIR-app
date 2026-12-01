package installrun

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/preflight"
)

// exampleDecisions loads the documented example decisions file.
func exampleDecisions(t *testing.T, r *strings.Replacer) *installer.Decisions {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "formats", "fair-install-decisions-v1.md"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)## Example\\s*```yaml\\n(.*?)```").FindSubmatch(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")))
	if m == nil {
		t.Fatal("no example decisions")
	}
	doc := string(m[1])
	if r != nil {
		doc = r.Replace(doc)
	}
	d, err := installer.ParseDecisions([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// fakeCM is the fair-install ConfigMap.
type fakeCM struct{ data map[string]string }

func (c *fakeCM) GetConfigMap(context.Context, string, string) (map[string]string, bool, error) {
	return c.data, c.data != nil, nil
}

func (c *fakeCM) ApplyConfigMap(_ context.Context, _, _ string, _, data map[string]string) error {
	c.data = data
	return nil
}

func (c *fakeCM) DeleteConfigMap(context.Context, string, string) error { c.data = nil; return nil }

// counting is a step that counts its runs and removals.
type counting struct {
	runs, removes *map[installer.Step]int
	step          installer.Step
	fail          *error
}

func (c counting) Run(context.Context, *Run) error {
	(*c.runs)[c.step]++
	if c.fail != nil && *c.fail != nil {
		err := *c.fail
		*c.fail = nil
		return err
	}
	return nil
}

func (c counting) Remove(context.Context, *Run) error { (*c.removes)[c.step]++; return nil }

// process opens the log as a new fairctl process does.
func process(t *testing.T, path string, d *installer.Decisions, cm *fakeCM) (*Run, func()) {
	t.Helper()
	entries, err := ReadLog(path)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := ReadFacts(entries)
	if err != nil {
		t.Fatal(err)
	}
	lg, err := installer.OpenLog(path)
	if err != nil {
		t.Fatal(err)
	}
	return &Run{Decisions: d, Recorder: installer.NewRecorder(lg, cm, installer.ProgressOf(entries)), Facts: facts}, func() { _ = lg.Close() }
}

// F-014 T-18a (AC-12; design §3.4): the steps run in order, each recorded
// running then done or failed in the log and the ConfigMap; a step without
// a body stops the install, resumable; an interruption leaves its step
// running; resume starts at the first step not done and never runs a done
// step again; a new install over a started one is refused; a resumed
// install with another decisions file is refused; install remove removes
// what the steps that ran created, in reverse order, refuses an open
// installation, and starts the log over.
func TestInstallSteps(t *testing.T) {
	ctx := context.Background()
	d := exampleDecisions(t, nil)
	path := filepath.Join(t.TempDir(), installer.LogFile)
	cm := &fakeCM{}
	runs, removes := map[installer.Step]int{}, map[installer.Step]int{}
	var fail error
	steps := Steps{}
	for _, s := range installer.Steps() {
		steps[s] = counting{runs: &runs, removes: &removes, step: s, fail: &fail}
	}
	steps[installer.StepDecisions] = StepFunc(func(_ context.Context, r *Run) error {
		runs[installer.StepDecisions]++
		return r.RecordDecisionsFile(strings.Repeat("a", 64))
	})
	withoutChart := Steps{}
	for k, v := range steps {
		if k != installer.StepChart {
			withoutChart[k] = v
		}
	}

	// A step not in this build: stops there, failed, resumable.
	r, done := process(t, path, d, cm)
	err := Install(ctx, withoutChart, r, false)
	done()
	var se *StepError
	if !errors.As(err, &se) || se.Step != installer.StepChart || !errors.Is(err, ErrNotAvailable) {
		t.Fatalf("without the chart step: %v", err)
	}
	if cm.data["provision"] != "done" || cm.data["chart"] != "failed" || cm.data["record"] != "pending" {
		t.Fatalf("ConfigMap %v", cm.data)
	}
	// A new install over it: refused.
	r, done = process(t, path, d, cm)
	if err := Install(ctx, steps, r, false); !errors.Is(err, ErrStarted) {
		t.Fatalf("new over started: %v", err)
	}
	done()
	// Another decisions file on resume: refused at its step... the
	// decisions step is done, so the run carries the recorded digest.
	r, done = process(t, path, d, cm)
	if err := r.RecordDecisionsFile(strings.Repeat("b", 64)); !errors.Is(err, ErrDecisionsChanged) {
		t.Fatalf("another decisions file: %v", err)
	}
	done()
	// A failure, then an interruption, then the rest.
	fail = errors.New("chart timed out")
	r, done = process(t, path, d, cm)
	if err := Install(ctx, steps, r, true); err == nil || !strings.Contains(err.Error(), "chart timed out") {
		t.Fatalf("failed step: %v", err)
	}
	done()
	r, done = process(t, path, d, cm)
	r.Interrupt = func(p string) error {
		if p == "events" {
			return ErrInterrupted
		}
		return nil
	}
	if err := Install(ctx, steps, r, true); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("interrupted: %v", err)
	}
	done()
	if cm.data["events"] != "running" || cm.data["record"] != "done" {
		t.Fatalf("after the interruption: %v", cm.data)
	}
	r, done = process(t, path, d, cm)
	if err := Install(ctx, steps, r, true); err != nil {
		t.Fatalf("resume: %v", err)
	}
	done()
	for s, n := range runs {
		want := 1
		switch s {
		case installer.StepChart:
			want = 2 // failed once (the slot-less run never ran a body)
		case installer.StepEvents:
			want = 2 // interrupted after its body
		}
		if n != want {
			t.Errorf("%s ran %d times, want %d", s, n, want)
		}
	}
	entries, err := ReadLog(path)
	if err != nil {
		t.Fatal(err)
	}
	var resumed []string
	for _, e := range installer.EventsOf(entries) {
		if e.Type == "install.resumed" {
			resumed = append(resumed, e.Attributes["from_step"])
		}
	}
	if !slices.Equal(resumed, []string{"chart", "chart", "events"}) {
		t.Errorf("resumed from %v", resumed)
	}

	// Remove refuses an installation whose report is done.
	r, done = process(t, path, d, cm)
	if _, err := Remove(ctx, steps, r); !errors.Is(err, ErrOpen) {
		t.Fatalf("remove an open installation: %v", err)
	}
	done()

	// An unfinished install: removed in reverse order, only the steps that ran.
	path2 := filepath.Join(t.TempDir(), installer.LogFile)
	cm2 := &fakeCM{}
	clear(runs)
	r, done = process(t, path2, d, cm2)
	if err := Install(ctx, withoutChart, r, false); !errors.Is(err, ErrNotAvailable) {
		t.Fatal(err)
	}
	done()
	r, done = process(t, path2, d, cm2)
	removed, err := Remove(ctx, steps, r)
	done()
	if err != nil || len(removed) != 7 || removed[6] != installer.StepChart || cm2.data != nil {
		t.Fatalf("removed %v: %v; ConfigMap %v", removed, err, cm2.data)
	}
	if removes[installer.StepChart] != 1 || removes[installer.StepCredentials] != 1 || removes[installer.StepRecord] != 0 {
		t.Errorf("removals %v", removes)
	}
	r, done = process(t, path2, d, cm2)
	defer done()
	if r.Facts.Decisions != nil || r.Recorder.Progress[installer.StepVerify] != installer.StatePending {
		t.Fatalf("after remove: %+v %v", r.Facts, r.Recorder.Progress)
	}
	if got, err := Remove(ctx, steps, r); err != nil || got != nil {
		t.Fatalf("remove again: %v %v", got, err)
	}
	if err := Install(ctx, steps, r, false); err != nil {
		t.Fatalf("a new install after remove: %v", err)
	}
}

// F-014 T-18a (AC-09, AC-13; design §3.4): the install report gives the
// release, every decision and attestation (attested, not verified), every
// preflight run with its failures and not-assessed findings, the overrides
// with their deployment exceptions, what was provisioned and the steps'
// timings; it matches fair-install-report-v1.schema.json, holds no
// secret-looking value and no escape sequence, and building it again gives
// the same bytes (a resumed report step records nothing new).
func TestInstallReport(t *testing.T) {
	d := exampleDecisions(t, strings.NewReplacer("node_fips:\n  evidence: probe\n",
		"node_fips:\n  evidence: attest\n  reason: The nodes run the FIPS-enabled image\n"))
	path := filepath.Join(t.TempDir(), installer.LogFile)
	r, done := process(t, path, d, &fakeCM{})
	defer done()
	for _, s := range installer.Steps() {
		if err := r.Recorder.Set(context.Background(), s, installer.StateRunning); err != nil {
			t.Fatal(err)
		}
		if s == installer.StepReport {
			break
		}
		if err := r.Recorder.Set(context.Background(), s, installer.StateDone); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.RecordRelease(Release{Release: "v1.2.3", ManifestDigest: strings.Repeat("a", 64), PackageDigest: strings.Repeat("b", 64)}); err != nil {
		t.Fatal(err)
	}
	refused := &preflight.Report{Format: preflight.Format, Release: "v1.2.3", Purpose: preflight.PurposeInstall, Mode: "self-hosted",
		Started: "2026-12-01T10:00:00Z", Finished: "2026-12-01T10:01:00Z", Result: preflight.Refused,
		Checks: []preflight.CheckResult{{ID: "postgres_roles", Title: "roles", Source: preflight.SourcePreflight, Result: preflight.ResultFailed,
			Findings: []preflight.Finding{{Subject: "role/app_rw", Severity: "critical", Detail: json.RawMessage(`{"bypassrls":true}`), HardFloor: true}}}},
		Overrides: []preflight.OverrideResult{}}
	passed := &preflight.Report{Format: preflight.Format, Release: "v1.2.3", Purpose: preflight.PurposeInstall, Mode: "self-hosted",
		Started: "2026-12-01T10:05:00Z", Finished: "2026-12-01T10:06:00Z", Result: preflight.PassedWithOverrides,
		Checks: []preflight.CheckResult{
			{ID: "pod_hardening", Title: "pods", Source: preflight.SourceDrift, Result: preflight.ResultOverridden,
				Findings: []preflight.Finding{{Subject: "workload/fair-platform/Deployment/iam", Severity: "high", Detail: json.RawMessage(`{}`), Overridden: true}}},
			{ID: "tls_endpoints", Title: "tls", Source: preflight.SourceDrift, Result: preflight.ResultNotAssessed,
				Findings: []preflight.Finding{{Subject: "endpoint/gateway", Severity: "high", Detail: json.RawMessage(`{}`), NotAssessed: true,
					NotAssessedReason: "the release creates it"}}}},
		Overrides: []preflight.OverrideResult{{Override: preflight.Override{Check: "pod_hardening", Subject: "workload/fair-platform/Deployment/iam",
			Reason: "vendor fix scheduled"}, Applied: true}, {Override: preflight.Override{Check: "postgres_roles", Subject: "role/app_rw",
			Reason: "please"}, Refusal: "hard floor"}}}
	for _, rep := range []*preflight.Report{refused, passed} {
		if _, err := r.RecordPreflight(rep); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.RecordProvisioned(installer.StepProvision, []string{"bucket/fair-audit", "stream/FAIR_IAM"}); err != nil {
		t.Fatal(err)
	}
	if err := r.RecordProvisioned(installer.StepCredentials, []string{"Bearer abcdefghijklmnopqrstuvwxyz0123"}); err == nil {
		t.Error("a secret-looking provisioned item was recorded")
	}
	inst := Installation{InstallationID: "8f1d2c3b-4a5e-4f60-9a7b-0c1d2e3f4a5b", CustomerID: "acme", ReleaseID: "11111111-2222-4333-8444-555555555555"}
	if err := r.AddFact(FactInstallation, inst); err != nil {
		t.Fatal(err)
	}
	exID := "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	if err := r.AddFact(FactExceptions, []Exception{{Check: "pod_hardening", Subject: "workload/fair-platform/Deployment/iam",
		Reason: "vendor fix scheduled", ID: exID}}); err != nil {
		t.Fatal(err)
	}
	// The same fact again is not written twice.
	before, _ := ReadLog(path)
	if err := r.AddFact(FactInstallation, inst); err != nil {
		t.Fatal(err)
	}
	if after, _ := ReadLog(path); len(after) != len(before) {
		t.Error("an unchanged fact was written again")
	}

	entries, err := ReadLog(path)
	if err != nil {
		t.Fatal(err)
	}
	// What a new process reads back equals what this one holds.
	if facts, err := ReadFacts(entries); err != nil || len(facts.Preflight) != 2 || facts.Installation.ReleaseID != inst.ReleaseID {
		t.Fatalf("facts read back: %+v %v", facts, err)
	}
	rep, err := BuildReport(r, entries)
	if err != nil {
		t.Fatal(err)
	}
	js, err := rep.JSON()
	if err != nil {
		t.Fatal(err)
	}
	again, _ := BuildReport(r, entries)
	js2, _ := again.JSON()
	if !bytes.Equal(js, js2) || rep.Text() != again.Text() {
		t.Error("the report is not the same when built again")
	}
	c := jsonschema.NewCompiler()
	sb, err := os.ReadFile(filepath.Join("..", "..", "docs", "formats", "fair-install-report-v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	sd, err := jsonschema.UnmarshalJSON(bytes.NewReader(sb))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AddResource("fair-install-report-v1.schema.json", sd); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("fair-install-report-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	inst2, err := jsonschema.UnmarshalJSON(bytes.NewReader(js))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(inst2); err != nil {
		t.Fatalf("schema: %v\n%s", err, js)
	}
	if installer.LooksSecret(string(js)) || installer.LooksSecret(rep.Text()) {
		t.Error("the report looks secret")
	}

	// Every decision, the attestations as attested, not verified.
	var keys []string
	for _, dc := range rep.Decisions {
		keys = append(keys, dc.Key)
		if dc.Attested != (dc.Status == AttestedNotVerified) {
			t.Errorf("%s: attested %v, status %s", dc.Key, dc.Attested, dc.Status)
		}
	}
	var want []string
	for _, dc := range Decisions(d) {
		want = append(want, dc.Key)
	}
	if !slices.Equal(keys, want) || !slices.Contains(keys, "currency") || !slices.Contains(keys, "attestation.storage_encryption.gp3-encrypted") {
		t.Errorf("decisions %v, want %v", keys, want)
	}
	var attested []string
	for _, a := range rep.Attestations {
		attested = append(attested, a.Key)
	}
	if !slices.Equal(attested, []string{"attestation.pod_security", "attestation.storage_encryption.gp3-encrypted", "node_fips"}) {
		t.Errorf("attestations %v", attested)
	}
	text := rep.Text()
	for _, w := range []string{
		"release: v1.2.3", "installation: " + inst.InstallationID + " (customer acme)", "mode: self-hosted", "profile: fedramp-moderate",
		"operator: Jane Admin", "attestation node_fips: The nodes run the FIPS-enabled image (attested, not verified)",
		"attestation attestation.pod_security: Restricted pod security", "(attested, not verified)",
		"failed: postgres_roles role/app_rw [critical] (hard floor)", "failed: pod_hardening workload/fair-platform/Deployment/iam [high] (overridden)",
		"not assessed: tls_endpoints endpoint/gateway [high]: the release creates it",
		"override pod_hardening workload/fair-platform/Deployment/iam: applied (vendor fix scheduled); deployment exception " + exID,
		"override postgres_roles role/app_rw: not applied: hard floor", "provisioned by provision: bucket/fair-audit, stream/FAIR_IAM",
		"step verify: ", "step report: started ",
	} {
		if !strings.Contains(text, w) {
			t.Errorf("the text lacks %q:\n%s", w, text)
		}
	}
	if strings.ContainsFunc(text, func(c rune) bool { return c < 0x20 && c != '\n' }) {
		t.Error("a control character in the text report")
	}
	if len(rep.Preflight) != 2 || len(rep.Overrides) != 2 || rep.Overrides[0].DeploymentException != exID || len(rep.Steps) != 10 ||
		rep.Steps[9].Finished != "" || rep.Started == "" || rep.Finished == "" {
		t.Errorf("report %+v", rep)
	}

	// Without the installation recorded there is no report.
	r.Facts.Installation = nil
	if _, err := BuildReport(r, entries); err == nil {
		t.Error("a report without the installation")
	}
}
