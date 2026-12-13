package installruns

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const platforms = `{
  "format": "fair.platforms.v1",
  "kubernetes": {"minimum": "1.29", "tested": ["1.34", "1.35", "1.36"]},
  "distributions": [
    {"name": "kubernetes", "verification": "ci", "configurations": ["bundled"]},
    {"name": "eks", "verification": "recorded", "configurations": ["bundled", "brought"]},
    {"name": "gke", "verification": "recorded", "configurations": ["bundled"]}
  ]
}`

func record(release, dist string, edit func(string) string) string {
	s := `---
format: fair.install-run.v1
release: ` + release + `
distribution: ` + dist + `
distribution_version: "1.35 (platform version 4)"
kubernetes: "1.35"
date: 2027-01-10
operator: Ada Operator
reviewer: Rob Reviewer
package_sha256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
configurations:
  - { name: bundled, result: passed }
  - { name: brought, result: passed }
steps:
  verify: passed
  preflight: passed
  install: passed
  smoke: passed
  upgrade: passed
  backup: not_available
  restore: not_available
  ac38: not_available
  uninstall: passed
timings:
  preflight_seconds: 140
  install_seconds: 1900
result: passed
---
# Notes
`
	if edit != nil {
		s = edit(s)
	}
	return s
}

func setup(t *testing.T, files map[string]string) (dir, pl string) {
	t.Helper()
	dir = t.TempDir()
	pl = filepath.Join(dir, "platforms.json")
	if err := os.WriteFile(pl, []byte(platforms), 0o600); err != nil {
		t.Fatal(err)
	}
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, pl
}

func TestRequiresRecordedRuns(t *testing.T) {
	for r, want := range map[string]bool{"1.2.0": true, "v1.2.0": true, "v2.0.0": true, "1.2.1": false, "v1.2.0-rc.1": false, "v0.0.0-test": false} {
		got, err := RequiresRecordedRuns(r)
		if err != nil || got != want {
			t.Errorf("%s: %v %v", r, got, err)
		}
	}
	if _, err := RequiresRecordedRuns("main"); err == nil {
		t.Error("a non-version accepted")
	}
}

// F-014 T-33 (design §3.17): the gate refuses a .0 release without a
// passed record of every distribution verified by recorded runs, and
// accepts it with them; other releases need none.
func TestReleaseCheckRefusesMissingRuns(t *testing.T) {
	good := map[string]string{"1.2.0-eks.md": record("1.2.0", "eks", nil), "1.2.0-gke.md": record("v1.2.0", "gke", nil)}
	dir, pl := setup(t, good)
	if d, err := ReleaseCheck(dir, pl, "v1.2.0"); err != nil || !strings.Contains(d, "eks, gke") {
		t.Fatalf("%q %v", d, err)
	}
	dir, pl = setup(t, nil)
	if _, err := ReleaseCheck(dir, pl, "v1.2.1"); err != nil {
		t.Fatalf("a patch release: %v", err)
	}
	if _, err := ReleaseCheck(dir, pl, "v0.0.0-test"); err != nil {
		t.Fatalf("the dry run: %v", err)
	}
	if _, err := ReleaseCheck(dir, pl, "v1.2.0"); err == nil || !strings.Contains(err.Error(), "eks: no recorded run (1.2.0-eks.md)") {
		t.Fatalf("no records: %v", err)
	}
	// A record of another release does not count.
	dir, pl = setup(t, map[string]string{"1.1.0-eks.md": record("1.1.0", "eks", nil), "1.2.0-gke.md": good["1.2.0-gke.md"]})
	if _, err := ReleaseCheck(dir, pl, "1.2.0"); err == nil || !strings.Contains(err.Error(), "eks: no recorded run") {
		t.Fatalf("another release's record: %v", err)
	}

	bad := map[string]struct {
		edit func(string) string
		want string
	}{
		"failed":          {func(s string) string { return strings.Replace(s, "result: passed\n---", "result: failed\n---", 1) }, `result is "failed"`},
		"wrong release":   {func(s string) string { return strings.Replace(s, "release: 1.2.0", "release: 1.1.0", 1) }, "release is"},
		"untested minor":  {func(s string) string { return strings.Replace(s, `kubernetes: "1.35"`, `kubernetes: "1.30"`, 1) }, "not one of the release's tested minors"},
		"brought not run": {func(s string) string { return strings.Replace(s, "  - { name: brought, result: passed }\n", "", 1) }, "configuration brought not run"},
		"install skipped": {func(s string) string { return strings.Replace(s, "install: passed", "install: not_available", 1) }, "step install: not_available"},
		"step missing":    {func(s string) string { return strings.Replace(s, "  uninstall: passed\n", "", 1) }, "step uninstall not recorded"},
		"self-reviewed":   {func(s string) string { return strings.Replace(s, "Rob Reviewer", "ada operator", 1) }, "the reviewer is the operator"},
		"over the NFR":    {func(s string) string { return strings.Replace(s, "install_seconds: 1900", "install_seconds: 3700", 1) }, "install took 3700 s"},
		"no package":      {func(s string) string { return strings.Replace(s, "package_sha256: 0123", "package_sha256: x123", 1) }, "package_sha256"},
		"unknown field": {func(s string) string {
			return strings.Replace(s, "result: passed\n---", "result: passed\nextra: 1\n---", 1)
		}, "field extra not found"},
		"no front matter":  {func(s string) string { return strings.TrimPrefix(s, "---\n") }, "no front matter"},
		"other format":     {func(s string) string { return strings.Replace(s, "fair.install-run.v1", "fair.install-run.v0", 1) }, "format is"},
		"wrong distribute": {func(s string) string { return strings.Replace(s, "distribution: eks", "distribution: aks", 1) }, "distribution is"},
	}
	for name, c := range bad {
		t.Run(name, func(t *testing.T) {
			dir, pl := setup(t, map[string]string{"1.2.0-eks.md": record("1.2.0", "eks", c.edit), "1.2.0-gke.md": good["1.2.0-gke.md"]})
			_, err := ReleaseCheck(dir, pl, "v1.2.0")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
		})
	}
}

// The template and the index in docs/operations/install-runs are valid:
// the template parses as a record (with its placeholders filled), and the
// repository's platforms.json names the distributions the index lists.
func TestRepositoryRecords(t *testing.T) {
	root := filepath.Join("..", "..")
	dir := filepath.Join(root, "docs", "operations", "install-runs")
	b, err := os.ReadFile(filepath.Join(dir, "TEMPLATE.md")) // #nosec G304 -- the repository's own files
	if err != nil {
		t.Fatal(err)
	}
	filled := strings.NewReplacer("<release>", "1.2.0", "<distribution>", "eks").Replace(string(b))
	if _, err := Parse([]byte(filled)); err != nil {
		t.Fatalf("TEMPLATE.md: %v", err)
	}
	idx, err := os.ReadFile(filepath.Join(dir, "README.md")) // #nosec G304 -- the repository's own files
	if err != nil {
		t.Fatal(err)
	}
	pb, err := os.ReadFile(filepath.Join(root, "deploy", "platforms.json")) // #nosec G304 -- the repository's own files
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"okd", "eks", "aks", "gke"} {
		if !strings.Contains(string(pb), `"name": "`+d+`"`) || !strings.Contains(string(idx), "`"+d+"`") {
			t.Errorf("distribution %s: in platforms.json and the index", d)
		}
	}
	// Every record in the directory is valid for its own release.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		n := e.Name()
		if n == "README.md" || n == "TEMPLATE.md" {
			continue
		}
		b, _ := os.ReadFile(filepath.Join(dir, n)) // #nosec G304 -- the repository's own files
		if _, err := Parse(b); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
}
