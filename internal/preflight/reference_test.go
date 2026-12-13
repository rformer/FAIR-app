package preflight

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

// TestPreflightChecksDocumented (F-014 T-31; AC-52; design §3.15): the
// committed preflight checks reference is Reference's output, every check
// of the registry has an entry under its anchor and every entry is a
// check. FAIR_UPDATE_GOLDEN=1 rewrites the file.
func TestPreflightChecksDocumented(t *testing.T) {
	file := filepath.Join("..", "..", filepath.FromSlash(ReferenceFile))
	want := Reference()
	if os.Getenv("FAIR_UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(file, want, 0o644); err != nil { // #nosec G306 -- documentation
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(file) // #nosec G304 -- the repository's file
	if err != nil {
		t.Fatal(err)
	}
	got = bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(got, want) {
		t.Errorf("%s is not the registry's reference: run FAIR_UPDATE_GOLDEN=1 go test -run TestPreflightChecksDocumented ./internal/preflight/", ReferenceFile)
	}
	var entries []string
	for _, m := range regexp.MustCompile("(?m)^### `([a-z0-9_]+)`$").FindAllSubmatch(got, -1) {
		entries = append(entries, string(m[1]))
	}
	var ids []string
	for _, c := range Checks() {
		ids = append(ids, c.ID)
		if c.Anchor != c.ID {
			t.Errorf("%s: anchor %q is not its identifier (the reference's headings give the identifier)", c.ID, c.Anchor)
		}
		if !slices.Contains(entries, c.ID) {
			t.Errorf("%s has no entry in %s", c.ID, ReferenceFile)
		}
		if c.Title == "" || c.Remediation == "" || len(c.Controls) == 0 {
			t.Errorf("%s: an entry needs a title, controls and a remediation", c.ID)
		}
	}
	for _, e := range entries {
		if !slices.Contains(ids, e) {
			t.Errorf("%s documents %s, which is not a check", ReferenceFile, e)
		}
	}
}

// TestReferenceRulesMatchChecks: the reference's hard floor and "before
// install" texts exist for exactly the checks whose findings can be on the
// floor or not assessed.
func TestReferenceRulesMatchChecks(t *testing.T) {
	ids := map[string]bool{}
	for _, c := range Checks() {
		ids[c.ID] = true
		if (c.floor != nil) != (c.FloorRule != "") {
			t.Errorf("%s: floor function %v, reference rule %q", c.ID, c.floor != nil, c.FloorRule)
		}
		if (c.pending != nil) != (c.BeforeInstall != "") {
			t.Errorf("%s: pending function %v, reference rule %q", c.ID, c.pending != nil, c.BeforeInstall)
		}
	}
	for id := range floorRules {
		if !ids[id] {
			t.Errorf("floorRules names %s, not a check", id)
		}
	}
	for id := range beforeInstallRules {
		if !ids[id] {
			t.Errorf("beforeInstallRules names %s, not a check", id)
		}
	}
}
