package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/install"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/installrun"
	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/internal/license/licensetest"
)

// testInstallation is the installation the test licences are issued for.
const testInstallation = "5a7c1e2d-3b4f-4a6e-9c8d-0e1f2a3b4c5d"

var (
	issuerOnce sync.Once
	issuer     *licensetest.Issuer
)

// testIssuer is the throwaway licence key of this package's tests; fairctl
// verifies with it (licenseKeys) instead of the release's keys.
func testIssuer(t *testing.T) *licensetest.Issuer {
	t.Helper()
	issuerOnce.Do(func() {
		issuer = licensetest.New(t)
		licenseKeys = func() (license.Keys, error) { return issuer.Keys, nil }
	})
	return issuer
}

// writeTestLicense writes a licence for every mode into the decisions
// file's directory at the example's license_file path.
func writeTestLicense(t *testing.T, dir string, modes ...string) {
	t.Helper()
	if len(modes) == 0 {
		modes = license.Modes
	}
	testIssuer(t).Write(t, dir, filepath.FromSlash("licence/fair-license.json"),
		licensetest.License("lic-test-1", testInstallation, time.Now().Add(365*24*time.Hour), modes...))
}

// F-014 T-21 (AC-22, AC-23; design §3.4, §3.9): the install's licence is
// verified in the decisions step, before anything is created: a licence
// for another mode, or one this release's keys do not verify, stops the
// install there, logs license.refused (with its reason, never the file)
// and exits 1; the license commands parse their command line and need the
// decisions file.
func TestInstallLicenseRefused(t *testing.T) {
	pkg, key := chartPackage(t)
	decisions := openBaoDecisions(t)
	writeTestLicense(t, filepath.Dir(decisions), license.ModeAirGapped)
	withProvisioning := provision
	provision = func(*env, *installer.Decisions, kubeFlags) (Provisioning, error) { return Provisioning{}, nil }
	t.Cleanup(func() { provision = withProvisioning })
	c := newCluster(t)
	logFile := filepath.Join(t.TempDir(), "fair-install.log")
	r := fairctl(t, nil, "install", "-kubeconfig", c.kubeconfig, "-decisions", decisions, "-package", pkg, "-key", key, "-log", logFile)
	noEscapes(t, r)
	if r.code != exitRefused || !strings.Contains(r.stderr, "mode_not_permitted") || !strings.Contains(r.stderr, "steps done: verify") {
		t.Fatalf("exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	p, _, events := logState(t, logFile)
	if p[installer.StepDecisions] != installer.StateFailed || count(events, "license.refused") != 1 {
		t.Fatalf("log: %v %v", p, events)
	}
	b, _ := os.ReadFile(logFile) // #nosec G304 -- the test's log
	if strings.Contains(string(b), "Acme Test Customer") || strings.Contains(string(b), "signature") {
		t.Fatal("the install log carries licence content")
	}
}

// The JSON document of the licence commands matches its schema, with and
// without a licence.
func TestLicenseOutputSchema(t *testing.T) {
	s := compileSchema(t, "fairctl-license.schema.json")
	n := 25
	now := time.Now().UTC()
	st := install.Status{State: "expiring", License: &install.Current{LicenseID: "lic-1", Customer: json.RawMessage(`{"id":"acme","name":"Acme"}`),
		InstallationID: testInstallation, Modes: []string{"self-hosted"}, NotBefore: now, NotAfter: now, UpdatesUntil: "2028-01-01",
		NamedUsers: &n, GraceEnds: now, DaysLeft: 12, KeyID: strings.Repeat("a", 64), Digest: strings.Repeat("b", 64), InstalledAt: now,
		InstalledBy: "operator:Jane", Events: []install.Event{{Kind: "expiring_60", At: now}}}, History: []install.History{}}
	for _, doc := range []licenseOutput{{Command: "license install", OK: true, Outcome: "replaced", Status: &st},
		{Command: "license show", OK: true, Status: &install.Status{State: "none", History: []install.History{}}}} {
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		validateAgainst(t, s, "fairctl-license.schema.json", string(b))
	}
}

func TestLicenseCommands(t *testing.T) {
	decisions := decisionsFile(t, nil)
	for _, c := range []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"license", "install"}, exitUsage, "-decisions is required"},
		{[]string{"license", "install", "-decisions", decisions}, exitUsage, "usage: fairctl license install"},
		{[]string{"license", "show", "-decisions", decisions, "extra"}, exitUsage, "usage: fairctl license show"},
	} {
		r := fairctl(t, nil, c.args...)
		noEscapes(t, r)
		if r.code != c.code || !strings.Contains(r.stderr, c.msg) {
			t.Errorf("%v: %d %s", c.args, r.code, r.stderr)
		}
	}
	// Unreachable database: exit 4.
	old := licenseDB
	licenseDB = func(*installer.Decisions, kubeFlags) (installrun.Database, func(context.Context) error, error) {
		return nil, nil, errors.New("no cluster")
	}
	t.Cleanup(func() { licenseDB = old })
	errSchema := compileSchema(t, "fairctl-error.schema.json")
	r := fairctl(t, nil, "license", "show", "-decisions", decisions, "-output", "json")
	m := validateAgainst(t, errSchema, "fairctl-error.schema.json", r.stdout)
	if r.code != installer.ExitUnreachable || m["error"].(map[string]any)["code"] != installer.CodeUnreachable {
		t.Fatalf("%d %s", r.code, r.stdout)
	}
}
