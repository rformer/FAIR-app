package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// F-014 T-33 (design §3.17): the release gate's recorded-runs row takes the
// release from the manifest and refuses a .0 release without its recorded
// runs; other releases, and a gate run naming no release, pass it.
func TestInstallRunsCheck(t *testing.T) {
	wd, _ := os.Getwd()
	if err := os.Chdir(filepath.Join("..", "..")); err != nil { // deploy/platforms.json
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	manifest := filepath.Join(t.TempDir(), "release-manifest.json")
	runs := t.TempDir()
	for release, ok := range map[string]bool{"1.3.0": false, "v1.3.0": false, "1.3.2": true, "v0.0.0-test": true, "v1.4.0-rc.1": true} {
		if err := os.WriteFile(manifest, []byte(`{"release": "`+release+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		c := installRunsCheck(gateInputs{manifest: manifest, installRuns: runs})
		if c.OK != ok {
			t.Errorf("%s: %+v", release, c)
		}
		if !ok && !strings.Contains(c.Detail, "eks: no recorded run") {
			t.Errorf("%s: %s", release, c.Detail)
		}
	}
	if c := installRunsCheck(gateInputs{release: "v2.0.0", installRuns: runs}); c.OK {
		t.Errorf("-release v2.0.0: %+v", c)
	}
	if c := installRunsCheck(gateInputs{installRuns: runs}); !c.OK || !strings.Contains(c.Detail, "skipped") {
		t.Errorf("no release: %+v", c)
	}
}
