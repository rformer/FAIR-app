package license_test

import (
	"crypto/ecdsa"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/license"
)

// TestSaaSInstallationID: one UUID per instance, stable, version 8.
func TestSaaSInstallationID(t *testing.T) {
	a, err := license.SaaSInstallationID("example")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := license.SaaSInstallationID("example")
	c, _ := license.SaaSInstallationID("example2")
	if a != b || a == c {
		t.Errorf("ids %s %s %s", a, b, c)
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(a) {
		t.Errorf("%s is not a version-8 UUID", a)
	}
	for _, bad := range []string{"", "Example", "ex", "-example", "an-instance-name-too-long"} {
		if _, err := license.SaaSInstallationID(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestSaaSTerms: the example terms give a saas licence for the instance's
// installation until the term's end; it verifies only for that instance
// and mode.
func TestSaaSTerms(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "infra", "instances", "examples", "example.license.json"))
	if err != nil {
		t.Fatal(err)
	}
	terms, err := license.ParseTerms(b)
	if err != nil {
		t.Fatal(err)
	}
	at := terms.NotAfterTime().AddDate(0, -6, 0)
	l, err := terms.License(at)
	if err != nil {
		t.Fatal(err)
	}
	inst, _ := license.SaaSInstallationID("example")
	if l.InstallationID != inst || len(l.Modes) != 1 || l.Modes[0] != license.ModeSaaS || l.NotAfter != terms.NotAfter ||
		l.NotBefore != at.Format(license.TimeLayout) || !strings.HasPrefix(l.LicenseID, "saas-example-") {
		t.Fatalf("licence %+v", l)
	}
	key := newKey(t)
	file := issue(t, key, l)
	v := &license.Verifier{Keys: keyring(t, map[*ecdsa.PrivateKey]time.Time{key: at.AddDate(1, 0, 0)}), Now: func() time.Time { return at.Add(time.Hour) }}
	if _, err := v.VerifySaaS(file, "example"); err != nil {
		t.Fatal(err)
	}
	_, err = v.VerifySaaS(file, "other")
	wantRefused(t, err, license.ReasonOtherInstallation)
	_, err = v.Verify(file, license.Expect{InstallationID: inst, Mode: license.ModeSelfHosted})
	wantRefused(t, err, license.ReasonModeNotPermitted)

	// A term that has ended issues nothing.
	if _, err := terms.License(terms.NotAfterTime()); err == nil {
		t.Error("a licence issued at the term's end")
	}
	for name, bad := range map[string]string{
		"format":   strings.Replace(string(b), license.TermsFormat, "fair.saas-license-terms.v0", 1),
		"unknown":  strings.Replace(string(b), `"instance"`, `"flavour": "x", "instance"`, 1),
		"instance": strings.Replace(string(b), `"example"`, `"Example"`, 1),
		"date":     strings.Replace(string(b), terms.UpdatesUntil, "31/12/2027", 1),
	} {
		if _, err := license.ParseTerms([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
