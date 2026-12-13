package compliance

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func statementsYAML(t *testing.T, feature, status string) string {
	t.Helper()
	s := &Statements{Feature: feature, Title: "x", Status: status}
	c := Control{ID: "cm-2", Responsibility: map[string]string{"saas": Provider, "self-hosted": Provider, "air-gapped": Provider}, Statement: "s"}
	c.Evidence.Code = []string{"internal/compliance"}
	c.Evidence.Tests = []string{"internal/compliance:TestLoadDirRefusesDrafts"}
	s.Controls = []Control{c}
	b, err := yaml.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// F-014 T-29 (AC-44): a release refuses a draft statements file, and a
// file named for another feature; outside a release a draft loads.
func TestLoadDirRefusesDrafts(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "F-001.yaml"), statementsYAML(t, "F-001", "approved"))
	writeFile(t, filepath.Join(dir, "F-002.yaml"), statementsYAML(t, "F-002", "draft"))
	if all, err := LoadDir(dir, root, false); err != nil || len(all) != 2 {
		t.Fatalf("outside a release: %d, %v", len(all), err)
	}
	_, err := LoadDir(dir, root, true)
	if err == nil || !strings.Contains(err.Error(), "F-002.yaml: status \"draft\"") || strings.Contains(err.Error(), "F-001.yaml") {
		t.Fatalf("a release took a draft: %v", err)
	}
	writeFile(t, filepath.Join(dir, "F-002.yaml"), statementsYAML(t, "F-003", "approved"))
	if _, err := LoadDir(dir, root, true); err == nil || !strings.Contains(err.Error(), `states feature "F-003"`) {
		t.Fatalf("a misnamed file: %v", err)
	}
	writeFile(t, filepath.Join(dir, "F-002.yaml"), "feature: F-002\nnope: 1\n")
	if _, err := LoadDir(dir, root, true); err == nil {
		t.Fatal("an unknown field was accepted")
	}
	if _, err := LoadDir(t.TempDir(), root, true); err == nil {
		t.Fatal("no statements were accepted")
	}
}

// The repository's statements are all signed off and pass the gate.
func TestRepositoryStatementsReleasable(t *testing.T) {
	all, err := LoadDir(filepath.Join(root, StatementsDir), root, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) < 14 {
		t.Fatalf("%d statements files", len(all))
	}
}

func feature(t *testing.T, base, dir, status string, tasks ...string) {
	t.Helper()
	writeFile(t, filepath.Join(base, "specs", "features", dir, "requirements.md"),
		"# "+dir+" — Requirements\nStatus: "+status+" | Owner: x | Last updated: 2026-11-01\n\n## Summary\n")
	md := "# Tasks\nStatus: **Approved**\n\n| ID | Task | Covers | Verification | Size | Status |\n|---|---|---|---|---|---|\n"
	for i, s := range tasks {
		md += "| T-0" + string(rune('1'+i)) + " | a task | AC-01 | a test | S | " + s + " |\n"
	}
	writeFile(t, filepath.Join(base, "specs", "features", dir, "tasks.md"), md)
}

// F-014 T-29 (AC-44, design §3.13): a feature needs statements once its
// requirements are approved (or later) and a task of it is Done; the
// status comes from the requirements' status line, bold or not, and a task
// is Done when its status cell begins with "Done".
func TestMissingStatements(t *testing.T) {
	base := t.TempDir()
	feature(t, base, "F-001-has-file", "**Approved** (Robert Former, 2026-10-24)", "Done (2026-10-25)", "Not started")
	writeFile(t, filepath.Join(base, StatementsDir, "F-001.yaml"), statementsYAML(t, "F-001", "approved"))
	feature(t, base, "F-002-missing", "Approved", "Done", "In progress")
	feature(t, base, "F-003-not-started", "Approved", "Not started", "In progress (T-14 open)")
	feature(t, base, "F-004-in-review", "In Review", "Done")
	feature(t, base, "F-005-in-progress", "**In Progress**", "Done (Phase 0 zip, 2026-10-24)")
	feature(t, base, "F-006-done", "Done", "Done")
	writeFile(t, filepath.Join(base, StatementsDir, "F-006.yaml"), statementsYAML(t, "F-006", "approved"))
	feature(t, base, "F-007-superseded", "Superseded", "Done")
	fs, err := Features(base)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Feature{}
	for _, f := range fs {
		got[f.ID] = f
	}
	if f := got["F-001"]; f.Status != "Approved" || !f.Approved || f.Implemented != 1 {
		t.Fatalf("F-001 %+v", f)
	}
	if f := got["F-005"]; f.Status != "In Progress" || !f.Approved || f.Implemented != 1 {
		t.Fatalf("F-005 %+v", f)
	}
	if f := got["F-003"]; f.Implemented != 0 {
		t.Fatalf("F-003 %+v", f)
	}
	if got["F-004"].Approved || got["F-007"].Approved {
		t.Fatalf("not approved: %+v %+v", got["F-004"], got["F-007"])
	}
	missing, err := MissingStatements(base)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"F-002", "F-005"}; !slices.Equal(missing, want) {
		t.Fatalf("missing %v, want %v", missing, want)
	}
}

// The repository: every approved feature with Done tasks has statements,
// except F-014, whose statements are its task T-36 (until then a release
// is refused, as AC-44 requires). When T-36 lands, F-014 leaves this list.
func TestRepositoryMissingStatements(t *testing.T) {
	fs, err := Features(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) < 15 {
		t.Fatalf("%d features", len(fs))
	}
	for _, f := range fs {
		if !f.Approved || f.Implemented == 0 {
			t.Errorf("%s: status %q, %d tasks done", f.ID, f.Status, f.Implemented)
		}
	}
	missing, err := MissingStatements(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range missing {
		if m != "F-014" {
			t.Errorf("%s has implemented tasks and no statements", m)
		}
	}
}
