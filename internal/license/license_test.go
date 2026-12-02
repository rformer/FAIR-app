package license_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/internal/profilepkg"
)

const (
	install1 = "6f1c2a4e-8b3d-4c2a-9e1f-0a1b2c3d4e5f"
	install2 = "0d9e8f7a-6b5c-4d3e-8f2a-1b2c3d4e5f60"
)

var now = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// keyring ships keys with their "issued until" instants.
func keyring(t *testing.T, ks map[*ecdsa.PrivateKey]time.Time) license.Keys {
	t.Helper()
	doc := []byte(`{"format": "fair.license-keys.v1", "keys": []}`)
	for k, until := range ks {
		e, err := license.Entry(&k.PublicKey, until)
		if err != nil {
			t.Fatal(err)
		}
		if doc, err = license.AddKey(doc, e); err != nil {
			t.Fatal(err)
		}
	}
	out, err := license.ParseKeys(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sample() *license.License {
	n := 250
	return &license.License{
		Format:         license.Format,
		LicenseID:      "lic-2027-0001",
		Customer:       license.Customer{ID: "acme", Name: "Acme Insurance Holdings"},
		InstallationID: install1,
		Modes:          []string{license.ModeSelfHosted, license.ModeAirGapped},
		IssuedAt:       "2027-01-10T09:00:00Z",
		NotBefore:      "2027-01-15T00:00:00Z",
		NotAfter:       "2028-01-15T00:00:00Z",
		UpdatesUntil:   "2028-01-15",
		NamedUsers:     &n,
	}
}

func issue(t *testing.T, key *ecdsa.PrivateKey, l *license.License) []byte {
	t.Helper()
	b, err := license.Issue(l, func(c []byte) ([]byte, error) { return profilepkg.Sign(key, c) }, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func verifier(keys license.Keys) *license.Verifier {
	return &license.Verifier{Keys: keys, Now: func() time.Time { return now }}
}

var selfHosted = license.Expect{InstallationID: install1, Mode: license.ModeSelfHosted}

func wantRefused(t *testing.T, err error, r license.Reason) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted; want refused (%s)", r)
	}
	if got := license.ReasonOf(err); got != r {
		t.Fatalf("refused with %q (%v); want %q", got, err, r)
	}
	// Never the customer's name, the signature or the file.
	if strings.Contains(err.Error(), "Acme Insurance") || strings.Contains(err.Error(), "BEGIN") {
		t.Errorf("refusal carries licence content: %v", err)
	}
}

// edit changes a licence file's JSON without re-signing it.
func edit(t *testing.T, file []byte, f func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(file, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyAccepts(t *testing.T) {
	key := newKey(t)
	v := verifier(keyring(t, map[*ecdsa.PrivateKey]time.Time{key: now.AddDate(2, 0, 0)}))
	file := issue(t, key, sample())

	got, err := v.Verify(file, selfHosted)
	if err != nil {
		t.Fatal(err)
	}
	if got.License.LicenseID != "lic-2027-0001" || got.License.InstallationID != install1 || *got.License.NamedUsers != 250 {
		t.Errorf("verified licence %+v", got.License)
	}
	id, _ := license.KeyID(&key.PublicKey)
	if got.KeyID != id || len(got.Digest) != 64 {
		t.Errorf("key id %s digest %s", got.KeyID, got.Digest)
	}
	// Air-gapped too (both modes are permitted).
	if _, err := v.Verify(file, license.Expect{InstallationID: install1, Mode: license.ModeAirGapped}); err != nil {
		t.Error(err)
	}
	// The first licence brings the installation identifier (OQ6).
	if _, err := v.Verify(file, license.Expect{Mode: license.ModeSelfHosted}); err != nil {
		t.Error(err)
	}
	// Formatting of the file does not matter; its content does.
	var m map[string]json.RawMessage
	_ = json.Unmarshal(file, &m)
	compact, _ := json.Marshal(m)
	if _, err := v.Verify(compact, selfHosted); err != nil {
		t.Errorf("compact file: %v", err)
	}
}

func TestVerifyRefusesAltered(t *testing.T) {
	key := newKey(t)
	v := verifier(keyring(t, map[*ecdsa.PrivateKey]time.Time{key: now.AddDate(2, 0, 0)}))
	file := issue(t, key, sample())
	for name, f := range map[string]func(l map[string]any){
		"not_after":       func(l map[string]any) { l["not_after"] = "2099-01-15T00:00:00Z" },
		"modes":           func(l map[string]any) { l["modes"] = []string{"saas", "self-hosted", "air-gapped"} },
		"installation_id": func(l map[string]any) { l["installation_id"] = install2 },
		"named_users":     func(l map[string]any) { delete(l, "named_users") },
		"customer":        func(l map[string]any) { l["customer"].(map[string]any)["id"] = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			altered := edit(t, file, func(m map[string]any) { f(m["license"].(map[string]any)) })
			_, err := v.Verify(altered, license.Expect{Mode: license.ModeSelfHosted})
			wantRefused(t, err, license.ReasonSignature)
		})
	}
	// An unknown field in the licence is refused before anything else.
	extra := edit(t, file, func(m map[string]any) { m["license"].(map[string]any)["edition"] = "enterprise" })
	_, err := v.Verify(extra, selfHosted)
	wantRefused(t, err, license.ReasonMalformed)
}

func TestVerifyRefusesUnsigned(t *testing.T) {
	key := newKey(t)
	v := verifier(keyring(t, map[*ecdsa.PrivateKey]time.Time{key: now.AddDate(2, 0, 0)}))
	file := issue(t, key, sample())
	for name, f := range map[string]func(m map[string]any){
		"no signature":    func(m map[string]any) { delete(m, "signature") },
		"empty signature": func(m map[string]any) { m["signature"] = "" },
		"no key id":       func(m map[string]any) { delete(m, "key_id") },
	} {
		t.Run(name, func(t *testing.T) {
			_, err := v.Verify(edit(t, file, f), selfHosted)
			wantRefused(t, err, license.ReasonUnsigned)
		})
	}
	// The bare licence (what `releasegen license build` writes) is no
	// licence file.
	c, _ := license.Encode(sample())
	_, err := v.Verify(c, selfHosted)
	wantRefused(t, err, license.ReasonMalformed)
	// A signature that is not base64 DER is a failed signature.
	_, err = v.Verify(edit(t, file, func(m map[string]any) { m["signature"] = "not base64!" }), selfHosted)
	wantRefused(t, err, license.ReasonSignature)
}

func TestVerifyRefusesOtherKey(t *testing.T) {
	shipped, other := newKey(t), newKey(t)
	v := verifier(keyring(t, map[*ecdsa.PrivateKey]time.Time{shipped: now.AddDate(2, 0, 0)}))

	// Signed by a key the release does not ship.
	_, err := v.Verify(issue(t, other, sample()), selfHosted)
	wantRefused(t, err, license.ReasonUnknownKey)

	// Signed by another key but naming the shipped key's id.
	shippedID, _ := license.KeyID(&shipped.PublicKey)
	forged := edit(t, issue(t, other, sample()), func(m map[string]any) { m["key_id"] = shippedID })
	_, err = v.Verify(forged, selfHosted)
	wantRefused(t, err, license.ReasonSignature)

	// No keys at all: nothing is accepted.
	_, err = verifier(license.Keys{}).Verify(issue(t, shipped, sample()), selfHosted)
	wantRefused(t, err, license.ReasonUnknownKey)
}

func TestVerifyRefusesOtherInstallation(t *testing.T) {
	key := newKey(t)
	v := verifier(keyring(t, map[*ecdsa.PrivateKey]time.Time{key: now.AddDate(2, 0, 0)}))
	_, err := v.Verify(issue(t, key, sample()), license.Expect{InstallationID: install2, Mode: license.ModeSelfHosted})
	wantRefused(t, err, license.ReasonOtherInstallation)
}

func TestVerifyRefusesOtherMode(t *testing.T) {
	key := newKey(t)
	v := verifier(keyring(t, map[*ecdsa.PrivateKey]time.Time{key: now.AddDate(2, 0, 0)}))
	_, err := v.Verify(issue(t, key, sample()), license.Expect{InstallationID: install1, Mode: license.ModeSaaS})
	wantRefused(t, err, license.ReasonModeNotPermitted)
	// An unknown mode is the caller's error, not a refusal.
	if _, err := v.Verify(issue(t, key, sample()), license.Expect{Mode: "cloud"}); err == nil || license.ReasonOf(err) != "" {
		t.Errorf("unknown mode: %v", err)
	}
}

func TestVerifyRefusesNotYetValid(t *testing.T) {
	key := newKey(t)
	v := verifier(keyring(t, map[*ecdsa.PrivateKey]time.Time{key: now.AddDate(2, 0, 0)}))
	l := sample()
	l.NotBefore = "2027-03-01T12:00:01Z" // one second after now
	_, err := v.Verify(issue(t, key, l), selfHosted)
	wantRefused(t, err, license.ReasonNotYetValid)
	l.NotBefore = "2027-03-01T12:00:00Z" // exactly now
	if _, err := v.Verify(issue(t, key, l), selfHosted); err != nil {
		t.Errorf("not_before reached: %v", err)
	}
}

// An ended licence verifies; its Term says it ended (T-21's states).
func TestVerifyEndedLicenceAndTerm(t *testing.T) {
	key := newKey(t)
	v := verifier(keyring(t, map[*ecdsa.PrivateKey]time.Time{key: now.AddDate(2, 0, 0)}))
	l := sample()
	l.NotAfter = "2027-02-01T00:00:00Z"
	got, err := v.Verify(issue(t, key, l), selfHosted)
	if err != nil {
		t.Fatal(err)
	}
	tm := got.Term(now)
	if !tm.Started || !tm.Ended || tm.Remaining != 0 || tm.SinceEnd != now.Sub(time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("ended term %+v", tm)
	}
	got, _ = v.Verify(issue(t, key, sample()), selfHosted)
	tm = got.Term(now)
	if !tm.Started || tm.Ended || tm.Remaining != time.Date(2028, 1, 15, 0, 0, 0, 0, time.UTC).Sub(now) {
		t.Errorf("running term %+v", tm)
	}
	if u := got.License.UpdatesUntilDate(); !u.Equal(time.Date(2028, 1, 15, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("updates until %v", u)
	}
}

// Rotation (OQ7): a new key is added before it signs; the old key stays
// for the licences it issued before its cutoff and verifies nothing later.
func TestVerifyRotatedKey(t *testing.T) {
	old, next := newKey(t), newKey(t)
	cutoff := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	v := verifier(keyring(t, map[*ecdsa.PrivateKey]time.Time{old: cutoff, next: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}))

	before := sample() // issued 2027-01-10, before the cutoff
	if _, err := v.Verify(issue(t, old, before), selfHosted); err != nil {
		t.Errorf("old key, issued before its cutoff: %v", err)
	}
	after := sample()
	after.LicenseID = "lic-2027-0002"
	after.IssuedAt = "2027-02-01T00:00:01Z"
	_, err := v.Verify(issue(t, old, after), selfHosted)
	wantRefused(t, err, license.ReasonKeyNotValid)
	if _, err := v.Verify(issue(t, next, after), selfHosted); err != nil {
		t.Errorf("new key: %v", err)
	}
	// At the cutoff itself the old key is still valid.
	at := sample()
	at.IssuedAt = "2027-02-01T00:00:00Z"
	if _, err := v.Verify(issue(t, old, at), selfHosted); err != nil {
		t.Errorf("issued at the cutoff: %v", err)
	}
}

func TestLicenseValidate(t *testing.T) {
	for name, f := range map[string]func(l *license.License){
		"format":          func(l *license.License) { l.Format = "fair.license.v0" },
		"license_id":      func(l *license.License) { l.LicenseID = "" },
		"customer id":     func(l *license.License) { l.Customer.ID = "a b" },
		"customer name":   func(l *license.License) { l.Customer.Name = "" },
		"installation":    func(l *license.License) { l.InstallationID = "6F1C2A4E-8B3D-4C2A-9E1F-0A1B2C3D4E5F" },
		"no modes":        func(l *license.License) { l.Modes = nil },
		"unknown mode":    func(l *license.License) { l.Modes = []string{"cloud"} },
		"mode twice":      func(l *license.License) { l.Modes = []string{"saas", "saas"} },
		"time zone":       func(l *license.License) { l.NotBefore = "2027-01-15T00:00:00+01:00" },
		"fractional":      func(l *license.License) { l.IssuedAt = "2027-01-10T09:00:00.5Z" },
		"date":            func(l *license.License) { l.UpdatesUntil = "2028-01-15T00:00:00Z" },
		"empty term":      func(l *license.License) { l.NotAfter = l.NotBefore },
		"issued after":    func(l *license.License) { l.IssuedAt = "2028-02-01T00:00:00Z" },
		"zero named":      func(l *license.License) { n := 0; l.NamedUsers = &n },
		"impossible date": func(l *license.License) { l.UpdatesUntil = "2028-02-30" },
	} {
		t.Run(name, func(t *testing.T) {
			l := sample()
			f(l)
			if err := l.Validate(); err == nil {
				t.Error("accepted")
			}
		})
	}
	if err := sample().Validate(); err != nil {
		t.Error(err)
	}
}

// A signed licence that is not well-formed is refused as invalid.
func TestVerifyRefusesInvalid(t *testing.T) {
	key := newKey(t)
	v := verifier(keyring(t, map[*ecdsa.PrivateKey]time.Time{key: now.AddDate(2, 0, 0)}))
	l := sample()
	l.Modes = []string{"cloud"}
	c, _ := license.Encode(l)
	sig, _ := profilepkg.Sign(key, c)
	id, _ := license.KeyID(&key.PublicKey)
	f, _ := json.Marshal(map[string]any{"license": json.RawMessage(c), "signature": strings.TrimSpace(string(sig)), "key_id": id})
	_, err := v.Verify(f, selfHosted)
	wantRefused(t, err, license.ReasonInvalid)
	// Assemble refuses to make such a file.
	if _, err := license.Assemble(c, sig, &key.PublicKey); err == nil {
		t.Error("Assemble made a file of an invalid licence")
	}
}

func TestDecodeCanonical(t *testing.T) {
	c, err := license.Encode(sample())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := license.Decode(c); err != nil {
		t.Fatal(err)
	}
	if _, err := license.Decode([]byte(strings.ReplaceAll(string(c), "  ", " "))); err == nil {
		t.Error("non-canonical bytes decoded")
	}
	// Assemble checks the signature with the key it names.
	key, other := newKey(t), newKey(t)
	sig, _ := profilepkg.Sign(key, c)
	if _, err := license.Assemble(c, sig, &other.PublicKey); err == nil {
		t.Error("assembled with another key's public half")
	}
}

func TestParseKeys(t *testing.T) {
	k := newKey(t)
	e, err := license.Entry(&k.PublicKey, now)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := license.AddKey([]byte(`{"format": "fair.license-keys.v1", "keys": []}`), e)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := license.AddKey(doc, e); err == nil {
		t.Error("the same key added twice")
	}
	bad := e
	bad.KeyID = strings.Repeat("0", 64)
	for name, d := range map[string]license.KeysDoc{
		"wrong id":      {Format: license.KeysFormat, Keys: []license.KeyEntry{bad}},
		"no cutoff":     {Format: license.KeysFormat, Keys: []license.KeyEntry{{KeyID: e.KeyID, PublicKey: e.PublicKey}}},
		"format":        {Format: "fair.license-keys.v0"},
		"not a key":     {Format: license.KeysFormat, Keys: []license.KeyEntry{{KeyID: e.KeyID, IssuedUntil: e.IssuedUntil, PublicKey: "x"}}},
		"duplicate key": {Format: license.KeysFormat, Keys: []license.KeyEntry{e, e}},
	} {
		b, _ := json.Marshal(d)
		if _, err := license.ParseKeys(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// The embedded keys parse, and the compiled-in file is the repository's.
func TestEmbeddedKeys(t *testing.T) {
	keys, err := license.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	_, here, _, _ := runtime.Caller(0)
	b, err := os.ReadFile(filepath.Join(filepath.Dir(here), "keys", "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	from, err := license.ParseKeys(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(from) != len(keys) {
		t.Errorf("embedded %d keys, file %d", len(keys), len(from))
	}
	if _, err := license.NewVerifier(); err != nil {
		t.Error(err)
	}
}

// The licence's canonical bytes are profilepkg.Encode's (ADR-021), and
// a profilepkg signature over them verifies.
func TestEncodeMatchesProfilepkg(t *testing.T) {
	l := sample()
	l.Customer.Name = "Acme <Holdings> & \"Partners\" \u00e9"
	ours, err := license.Encode(l)
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := profilepkg.Encode(l)
	if err != nil {
		t.Fatal(err)
	}
	if string(ours) != string(theirs) {
		t.Errorf("license.Encode differs from profilepkg.Encode:\n%s\n%s", ours, theirs)
	}
	l.NamedUsers = nil
	ours, _ = license.Encode(l)
	theirs, _ = profilepkg.Encode(l)
	if string(ours) != string(theirs) || strings.Contains(string(ours), "named_users") {
		t.Errorf("without named_users:\n%s\n%s", ours, theirs)
	}
}
