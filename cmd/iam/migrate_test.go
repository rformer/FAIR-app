package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/internal/license/licensetest"
)

// TestSaaSFromEnv: iam migrate reads the SaaS installation step's inputs
// only in mode saas (F-014 T-34b), and a missing or malformed one fails
// before anything runs.
func TestSaaSFromEnv(t *testing.T) {
	iss := licensetest.New(t)
	verifier := func() (*license.Verifier, error) { return iss.Verifier(nil), nil }
	dir := t.TempDir()
	inst, err := license.SaaSInstallationID("canary-1")
	if err != nil {
		t.Fatal(err)
	}
	lic := iss.Write(t, dir, "license.json", licensetest.License("saas-canary-1-a", inst, time.Now().AddDate(1, 0, 0), license.ModeSaaS))
	pre, err := os.ReadFile(filepath.Join("..", "..", "deploy", "fleet", "instances", "example", "preflight.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	decisions := filepath.Join(dir, "decisions.yaml")
	if err := os.WriteFile(decisions, pre, 0o600); err != nil { // #nosec G703 -- a test file in t.TempDir()
		t.Fatal(err)
	}
	full := map[string]string{"FAIR_DEPLOYMENT_MODE": "saas", "FAIR_INSTANCE": "canary-1", "FAIR_SAAS_LICENSE_FILE": lic,
		"FAIR_SAAS_DECISIONS_FILE": decisions, "FAIR_RELEASE": "v1.2.3", "FAIR_RELEASE_MANIFEST_SHA256": strings.Repeat("a", 64)}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range full {
			m[a] = b
		}
		m[k] = v
		return m
	}

	// Other modes: nothing to do, whatever else is set.
	for _, mode := range []string{"", "self-hosted", "air-gapped"} {
		if s, err := saasFromEnv(env(with("FAIR_DEPLOYMENT_MODE", mode)), verifier); s != nil || err != nil {
			t.Errorf("mode %q: %v %v", mode, s, err)
		}
	}
	s, err := saasFromEnv(env(full), verifier)
	if err != nil || s == nil {
		t.Fatalf("mode saas: %v", err)
	}
	if s.Instance != "canary-1" || s.Decisions.Mode != "saas" || s.Decisions.Profile == "" || s.Release.Release != "v1.2.3" ||
		s.Release.ManifestDigest != strings.Repeat("a", 64) || len(s.License) == 0 || s.Verifier == nil {
		t.Errorf("inputs: %+v", s)
	}
	for k, v := range map[string]string{
		"FAIR_INSTANCE": "", "FAIR_SAAS_LICENSE_FILE": "", "FAIR_SAAS_DECISIONS_FILE": "", "FAIR_RELEASE": " ", "FAIR_RELEASE_MANIFEST_SHA256": "",
	} {
		if _, err := saasFromEnv(env(with(k, v)), verifier); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("without %s: %v", k, err)
		}
	}
	for k, v := range map[string]string{
		"FAIR_RELEASE_MANIFEST_SHA256": "ABC", "FAIR_SAAS_LICENSE_FILE": filepath.Join(dir, "missing.json"),
		"FAIR_SAAS_DECISIONS_FILE": lic, // not decisions
	} {
		if _, err := saasFromEnv(env(with(k, v)), verifier); err == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
}
