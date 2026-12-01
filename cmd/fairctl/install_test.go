package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/installrun"
)

// fakeProvision stands in for steps 4 to 7 (T-18b) with removable steps.
type fakeProvision struct {
	ran, removed []installer.Step
}

func (f *fakeProvision) steps() installrun.Steps {
	s := installrun.Steps{}
	for _, st := range []installer.Step{installer.StepCredentials, installer.StepDatabase, installer.StepProvision, installer.StepChart} {
		s[st] = fakeProvisionStep{f, st}
	}
	return s
}

type fakeProvisionStep struct {
	f    *fakeProvision
	step installer.Step
}

func (s fakeProvisionStep) Run(_ context.Context, r *installrun.Run) error {
	s.f.ran = append(s.f.ran, s.step)
	return r.RecordProvisioned(s.step, []string{"fake/" + string(s.step)})
}

func (s fakeProvisionStep) Remove(context.Context, *installrun.Run) error {
	s.f.removed = append(s.f.removed, s.step)
	return nil
}

type fakeConfigMaps struct{ data map[string]string }

func (c *fakeConfigMaps) GetConfigMap(context.Context, string, string) (map[string]string, bool, error) {
	return c.data, c.data != nil, nil
}

func (c *fakeConfigMaps) ApplyConfigMap(_ context.Context, _, _ string, _, data map[string]string) error {
	c.data = data
	return nil
}

func (c *fakeConfigMaps) DeleteConfigMap(context.Context, string, string) error {
	c.data = nil
	return nil
}

func logState(t *testing.T, path string) (installer.Progress, installrun.Facts, []string) {
	t.Helper()
	entries, err := installrun.ReadLog(path)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := installrun.ReadFacts(entries)
	if err != nil {
		t.Fatal(err)
	}
	var events []string
	for _, e := range installer.EventsOf(entries) {
		events = append(events, e.Type)
	}
	return installer.ProgressOf(entries), facts, events
}

func count(xs []string, x string) int {
	n := 0
	for _, s := range xs {
		if s == x {
			n++
		}
	}
	return n
}

// F-014 T-18a (AC-12, AC-54; design §3.4): fairctl install runs verify,
// decisions and preflight for real (the package, the cluster read only),
// records each step in the log, and stops resumable at the first step this
// build lacks (exit 2, naming the steps done); -resume continues there
// without running a done step again; a new install over a started one, and
// a resume with another decisions file, are refused; with the provisioning
// (fakes here) it goes on to step 8, which needs the database; install
// remove then removes what the steps created in reverse order and starts
// the log over. Output is plain text or one JSON document.
func TestInstallCommand(t *testing.T) {
	pkg, key := chartPackage(t)
	decisions := openBaoDecisions(t)
	c := newCluster(t)
	logFile := filepath.Join(t.TempDir(), "fair-install.log")
	// The runner over a read-only cluster: without the provisioning first
	// (the real one, T-18b, writes; the kind install is T-18c's).
	withProvisioning := provision
	provision = func(*env, *installer.Decisions, kubeFlags) (Provisioning, error) { return Provisioning{}, nil }
	t.Cleanup(func() { provision = withProvisioning })
	args := []string{"install", "-kubeconfig", c.kubeconfig, "-decisions", decisions, "-package", pkg, "-key", key, "-log", logFile}

	r := fairctl(t, nil, args...)
	noEscapes(t, r)
	if r.code != exitUsage || !strings.Contains(r.stderr, "step credentials: not yet available in this build") ||
		!strings.Contains(r.stderr, "steps done: verify, decisions, preflight") || !strings.Contains(r.stdout, "result: passed") ||
		!strings.Contains(r.stdout, "step preflight: done") {
		t.Fatalf("exit %d\n%s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	p, facts, events := logState(t, logFile)
	if p[installer.StepPreflight] != installer.StateDone || p[installer.StepCredentials] != installer.StateFailed ||
		facts.Release == nil || facts.Release.Release != "v1.2.3" || len(facts.Release.ManifestDigest) != 64 || len(facts.Preflight) != 1 ||
		facts.Preflight[0].Purpose != "install" || facts.Decisions == nil || count(events, "install.preflight_run") != 1 {
		t.Fatalf("log: %v %+v %v", p, facts, events)
	}

	// Not again without -resume.
	if r := fairctl(t, nil, args...); r.code != exitUsage || !strings.Contains(r.stderr, "resume it (-resume)") {
		t.Fatalf("a new install over a started one: %d %s", r.code, r.stderr)
	}
	// Resumed: the done steps do not run again.
	errSchema := compileSchema(t, "fairctl-error.schema.json")
	j := fairctl(t, nil, append(args, "-resume", "-output", "json")...)
	noEscapes(t, j)
	m := validateAgainst(t, errSchema, "fairctl-error.schema.json", j.stdout)
	if j.code != exitUsage || m["error"].(map[string]any)["code"] != "not_available" || j.stderr != "" {
		t.Fatalf("resume: %d %s %s", j.code, j.stdout, j.stderr)
	}
	if _, facts, events := logState(t, logFile); len(facts.Preflight) != 1 || count(events, "install.resumed") != 1 {
		t.Fatalf("resume ran a done step: %+v %v", facts, events)
	}
	// Another decisions file: refused.
	other := openBaoDecisions(t, "operator: Jane Admin", "operator: Jim Admin")
	if r := fairctl(t, nil, "install", "-kubeconfig", c.kubeconfig, "-decisions", other, "-package", pkg, "-key", key, "-log", logFile,
		"-resume"); r.code != exitUsage || !strings.Contains(r.stderr, "not the one the install began with") {
		t.Fatalf("another decisions file: %d %s", r.code, r.stderr)
	}

	// With the provisioning: steps 4 to 7 run, step 8 needs the database.
	fp := &fakeProvision{}
	cm := &fakeConfigMaps{}
	old := provision
	provision = func(*env, *installer.Decisions, kubeFlags) (Provisioning, error) {
		return Provisioning{Steps: fp.steps(), ConfigMaps: cm}, nil
	}
	t.Cleanup(func() { provision = old })
	r = fairctl(t, nil, append(args, "-resume")...)
	if r.code != exitUsage || !strings.Contains(r.stderr, "step record: the database connection (provisioning): not yet available") ||
		len(fp.ran) != 4 || cm.data["chart"] != "done" || cm.data["record"] != "failed" {
		t.Fatalf("with the provisioning: %d %s %v %v", r.code, r.stderr, fp.ran, cm.data)
	}

	// install remove: in reverse order, then every step pending.
	rr := fairctl(t, nil, "install", "remove", "-log", logFile, "-decisions", decisions)
	noEscapes(t, rr)
	if rr.code != exitOK || !strings.Contains(rr.stdout, "removed: verify, decisions, preflight, credentials, database, provision, chart, record") ||
		strings.Join(stepNames(fp.removed), ",") != "chart,provision,database,credentials" || cm.data != nil {
		t.Fatalf("remove: %d %s %s %v %v", rr.code, rr.stdout, rr.stderr, fp.removed, cm.data)
	}
	p, facts, events = logState(t, logFile)
	if p[installer.StepVerify] != installer.StatePending || facts.Release != nil || count(events, "install.removed") != 1 {
		t.Fatalf("after remove: %v %+v %v", p, facts, events)
	}
	rj := fairctl(t, nil, "install", "remove", "-log", logFile, "-output", "json")
	validateAgainst(t, compileSchema(t, "fairctl-install-remove.schema.json"), "fairctl-install-remove.schema.json", rj.stdout)
	if rj.code != exitOK || !strings.Contains(rj.stdout, `"removed": []`) {
		t.Fatalf("remove again: %d %s", rj.code, rj.stdout)
	}

	// Usage.
	for _, c := range []struct {
		args []string
		msg  string
	}{
		{[]string{"install", "-package", pkg, "-decisions", decisions}, "-key is required"},
		{[]string{"install", "-package", pkg, "-interactive"}, "not yet available"},
		{append(append([]string{}, args...), "-override", "no-reason"), "want CHECK:SUBJECT=REASON"},
		{[]string{"install", "remove", "-log", filepath.Join(t.TempDir(), "none.log")}, "nothing to remove"},
	} {
		r := fairctl(t, nil, c.args...)
		noEscapes(t, r)
		if r.code != exitUsage || !strings.Contains(r.stderr, c.msg) {
			t.Errorf("%v: %d %s", c.args, r.code, r.stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(logFile), installrun.ReportJSON)); err == nil {
		t.Error("a report was written by an unfinished install")
	}
}

func stepNames(s []installer.Step) []string {
	out := make([]string, len(s))
	for i, x := range s {
		out[i] = string(x)
	}
	return out
}
