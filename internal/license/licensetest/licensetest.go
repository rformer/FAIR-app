// Package licensetest issues test licences with throwaway keys (F-014
// T-21): the release ships no test key, so tests that install a licence
// make a key, give its verifier the key, and sign their own licences.
package licensetest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/internal/profilepkg"
)

// Issuer is a throwaway licence key and the keys a verifier needs for it.
type Issuer struct {
	Key  *ecdsa.PrivateKey
	Keys license.Keys
}

// New makes an issuer whose key verifies licences issued until 2100.
func New(t testing.TB) *Issuer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e, err := license.Entry(&k.PublicKey, time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := license.AddKey([]byte(`{"format": "fair.license-keys.v1", "keys": []}`), e)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := license.ParseKeys(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &Issuer{Key: k, Keys: keys}
}

// Verifier verifies with the issuer's key (now nil: the clock).
func (i *Issuer) Verifier(now func() time.Time) *license.Verifier {
	return &license.Verifier{Keys: i.Keys, Now: now}
}

// License is a licence for installation in modes, valid from a day before
// now until notAfter.
func License(id, installation string, notAfter time.Time, modes ...string) *license.License {
	if len(modes) == 0 {
		modes = []string{license.ModeSelfHosted}
	}
	nb := time.Now().UTC().Add(-24 * time.Hour).Truncate(time.Second)
	if !notAfter.After(nb) {
		nb = notAfter.Add(-365 * 24 * time.Hour)
	}
	return &license.License{
		Format:         license.Format,
		LicenseID:      id,
		Customer:       license.Customer{ID: "acme", Name: "Acme Test Customer"},
		InstallationID: installation,
		Modes:          modes,
		IssuedAt:       nb.Format(license.TimeLayout),
		NotBefore:      nb.Format(license.TimeLayout),
		NotAfter:       notAfter.UTC().Truncate(time.Second).Format(license.TimeLayout),
		UpdatesUntil:   notAfter.UTC().Format(license.DateLayout),
	}
}

// Issue signs l and returns the licence file.
func (i *Issuer) Issue(t testing.TB, l *license.License) []byte {
	t.Helper()
	b, err := license.Issue(l, func(c []byte) ([]byte, error) { return profilepkg.Sign(i.Key, c) }, &i.Key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Write issues l into dir/name (mode 0600) and returns the path.
func (i *Issuer) Write(t testing.TB, dir, name string, l *license.License) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, i.Issue(t, l), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
