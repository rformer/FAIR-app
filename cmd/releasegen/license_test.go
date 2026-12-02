package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/license"
)

// A test licence issued the vendor's way (F-014 T-20): license build, then
// `releasegen sign -any` with a throwaway test key (the KMS licence key in
// production), then license file; it verifies against a keys file the
// test key was added to with license key, and only for its installation
// and modes.
func TestLicenseIssueWithSignAny(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalECPrivateKey(key)
	priv := filepath.Join(dir, "license-test.key")
	if err := os.WriteFile(priv, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	pder, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pub := filepath.Join(dir, "license-test.pub")
	if err := os.WriteFile(pub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pder}), 0o600); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(dir, "keys.json")
	if err := os.WriteFile(keys, []byte("{\"format\": \"fair.license-keys.v1\", \"keys\": []}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const inst = "6f1c2a4e-8b3d-4c2a-9e1f-0a1b2c3d4e5f"
	lic := filepath.Join(dir, "license.json")
	file := filepath.Join(dir, "acme.license")
	issued := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)

	steps := [][]string{
		{"license", "build", "-license-id", "lic-test-1", "-customer-id", "acme", "-customer-name", "Acme",
			"-installation", inst, "-modes", "self-hosted,air-gapped",
			"-issued-at", issued.Format(license.TimeLayout),
			"-not-before", issued.Format(license.TimeLayout),
			"-not-after", issued.AddDate(1, 0, 0).Format(license.TimeLayout),
			"-updates-until", issued.AddDate(1, 0, 0).Format(license.DateLayout), "-named-users", "50", "-out", lic},
		{"sign", "-any", "-key", priv, "-in", lic},
		{"license", "file", "-in", lic, "-pub", pub, "-out", file},
		{"license", "key", "-pub", pub, "-issued-until", issued.AddDate(2, 0, 0).Format(license.TimeLayout), "-keys", keys},
		{"license", "verify", "-in", file, "-mode", "air-gapped", "-installation", inst, "-keys", keys},
		{"license", "verify", "-in", file, "-mode", "self-hosted", "-keys", keys},
	}
	for _, s := range steps {
		if err := run(s); err != nil {
			t.Fatalf("releasegen %s: %v", strings.Join(s, " "), err)
		}
	}
	// The same key cannot be shipped twice.
	if err := run([]string{"license", "key", "-pub", pub, "-issued-until", "2030-01-01T00:00:00Z", "-keys", keys}); err == nil {
		t.Error("the same licence key added twice")
	}
	for _, c := range []struct {
		args   []string
		reason license.Reason
	}{
		{[]string{"-mode", "saas", "-installation", inst}, license.ReasonModeNotPermitted},
		{[]string{"-mode", "self-hosted", "-installation", "0d9e8f7a-6b5c-4d3e-8f2a-1b2c3d4e5f60"}, license.ReasonOtherInstallation},
	} {
		err := run(append([]string{"license", "verify", "-in", file, "-keys", keys}, c.args...))
		if license.ReasonOf(err) != c.reason {
			t.Errorf("%v: %v; want %s", c.args, err, c.reason)
		}
	}
	// The build's keys do not hold the test key.
	if err := run([]string{"license", "verify", "-in", file, "-mode", "self-hosted"}); license.ReasonOf(err) != license.ReasonUnknownKey {
		t.Errorf("with the embedded keys: %v", err)
	}
	// license file refuses a signature by another key.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	oder, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
	opub := filepath.Join(dir, "other.pub")
	_ = os.WriteFile(opub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: oder}), 0o600)
	if err := run([]string{"license", "file", "-in", lic, "-pub", opub, "-out", filepath.Join(dir, "x")}); err == nil {
		t.Error("license file accepted another key's public half")
	}
	// license build refuses an invalid licence.
	if err := run([]string{"license", "build", "-license-id", "x", "-customer-id", "acme", "-customer-name", "Acme",
		"-installation", inst, "-modes", "cloud", "-not-before", "2027-01-01T00:00:00Z", "-not-after", "2028-01-01T00:00:00Z",
		"-updates-until", "2028-01-01", "-out", filepath.Join(dir, "y")}); err == nil {
		t.Error("license build accepted an unknown mode")
	}
}
