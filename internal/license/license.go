// Package license is the platform's licence (F-014 T-20, design §3.9,
// ADR-021): the `fair.license-file.v1` format, the licence public keys
// embedded in the release, and offline verification.
//
// A licence file is one JSON object:
//
//	{"license": {...}, "signature": "<base64 ASN.1 DER>", "key_id": "<hex SHA-256 of the key's SPKI>"}
//
// The signature covers the licence's canonical bytes (profilepkg.Encode of
// License) exactly as profilepkg.Sign makes it, so `releasegen sign -any`
// signs a licence with a PEM key or with the licence key in AWS KMS
// (internal/kmssign) and nothing new is linked for licences. The package
// uses the standard library and internal/releaseverify alone (no network
// client, no database; TestLicenseNoNetwork), so the encoding is its own,
// kept equal to profilepkg.Encode by TestEncodeMatchesProfilepkg. The package
// uses the standard library and internal/releaseverify alone (no network
// client, no database; TestLicenseNoNetwork), so the encoding is its own,
// kept equal to profilepkg.Encode by TestEncodeMatchesProfilepkg.
//
// Verification (Verifier.Verify) runs in every deployment mode, offline:
// the key named by key_id is one of the release's licence keys and was
// valid for licences issued at the licence's issued_at; the signature
// verifies; the licence is well-formed; it names the installation (once
// one is recorded) and permits the current deployment mode; not_before is
// reached. Nothing here calls the vendor (F-014-AC-22). What the licence's
// dates mean for the installation (expiring, grace, limited) is T-21's;
// Verified.Term gives it the input.
//
// Prose says "licence"; identifiers say license (D-OQ11).
package license

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"time"

	"github.com/rformer/fair-app/internal/releaseverify"
)

// Format is the licence's format, carried in the signed licence.
const Format = "fair.license-file.v1"

// Deployment modes a licence may permit (ADR-005).
const (
	ModeSaaS       = "saas"
	ModeSelfHosted = "self-hosted"
	ModeAirGapped  = "air-gapped"
)

// Modes are the deployment modes, in their canonical order.
var Modes = []string{ModeSaaS, ModeSelfHosted, ModeAirGapped}

// TimeLayout is the one form of a licence's instants: UTC, whole seconds.
const TimeLayout = "2006-01-02T15:04:05Z"

// DateLayout is the form of updates_until (a calendar date, UTC).
const DateLayout = "2006-01-02"

// Customer names the licensee.
type Customer struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// License is the signed licence (design §3.9). Its canonical bytes are
// Encode's; the signature covers them.
type License struct {
	Format         string   `json:"format"`
	LicenseID      string   `json:"license_id"`
	Customer       Customer `json:"customer"`
	InstallationID string   `json:"installation_id"`
	Modes          []string `json:"modes"`
	IssuedAt       string   `json:"issued_at"`
	NotBefore      string   `json:"not_before"`
	NotAfter       string   `json:"not_after"`
	// UpdatesUntil ends the update entitlement (OQ8): fairctl upgrade
	// refuses a minor line first released after it, never a patch of a
	// covered minor line.
	UpdatesUntil string `json:"updates_until"`
	// NamedUsers is shown and reported, never enforced (OQ8).
	NamedUsers *int `json:"named_users,omitempty"`
}

// File is a licence file.
type File struct {
	License   json.RawMessage `json:"license"`
	Signature string          `json:"signature"`
	KeyID     string          `json:"key_id"`
}

var (
	// customerID is install.installation.customer_id's rule (migration 0170).
	customerID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	// licenseID follows the customer id's rule.
	licenseID = customerID
	// installationID is a UUID in its canonical lower-case form
	// (install.installation.installation_id; a SaaS instance's id).
	installationID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	keyIDPattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// MaxFileSize bounds a licence file (a licence is well under 2 KiB).
const MaxFileSize = 64 << 10

// Validate checks the licence's form: the format, identifiers, modes and
// dates. It does not check a signature or the installation.
func (l *License) Validate() error {
	switch {
	case l.Format != Format:
		return fmt.Errorf("format is %q, not %s", l.Format, Format)
	case !licenseID.MatchString(l.LicenseID):
		return errors.New("license_id: letters, digits, '.', '_' and '-', at most 128")
	case !customerID.MatchString(l.Customer.ID):
		return errors.New("customer.id: letters, digits, '.', '_' and '-', at most 128")
	case l.Customer.Name == "" || len(l.Customer.Name) > 256:
		return errors.New("customer.name: 1 to 256 bytes")
	case !installationID.MatchString(l.InstallationID):
		return errors.New("installation_id: a lower-case UUID")
	case len(l.Modes) == 0:
		return errors.New("modes: at least one deployment mode")
	case l.NamedUsers != nil && *l.NamedUsers < 1:
		return errors.New("named_users: positive when present")
	}
	seen := map[string]bool{}
	for _, m := range l.Modes {
		if !slices.Contains(Modes, m) {
			return fmt.Errorf("modes: %q is not a deployment mode (%v)", m, Modes)
		}
		if seen[m] {
			return fmt.Errorf("modes: %q twice", m)
		}
		seen[m] = true
	}
	issued, err := parseTime("issued_at", l.IssuedAt)
	if err != nil {
		return err
	}
	nb, err := parseTime("not_before", l.NotBefore)
	if err != nil {
		return err
	}
	na, err := parseTime("not_after", l.NotAfter)
	if err != nil {
		return err
	}
	if _, err := parseDate("updates_until", l.UpdatesUntil); err != nil {
		return err
	}
	if !na.After(nb) {
		return errors.New("not_after must be after not_before")
	}
	if issued.After(na) {
		return errors.New("issued_at must not be after not_after")
	}
	return nil
}

// Permits reports whether the licence permits a deployment mode.
func (l *License) Permits(mode string) bool { return slices.Contains(l.Modes, mode) }

// IssuedTime is issued_at (zero if malformed).
func (l *License) IssuedTime() time.Time { t, _ := parseTime("", l.IssuedAt); return t }

// NotBeforeTime is not_before (zero if malformed).
func (l *License) NotBeforeTime() time.Time { t, _ := parseTime("", l.NotBefore); return t }

// NotAfterTime is not_after (zero if malformed).
func (l *License) NotAfterTime() time.Time { t, _ := parseTime("", l.NotAfter); return t }

// UpdatesUntilDate is the last day of the update entitlement (UTC midnight).
func (l *License) UpdatesUntilDate() time.Time { t, _ := parseDate("", l.UpdatesUntil); return t }

// Encode is the licence's canonical bytes: what is signed.
func Encode(l *License) ([]byte, error) { return encode(l) }

// Decode reads canonical licence bytes (as `releasegen license build`
// writes them and `releasegen sign -any` signs them): strict, valid and in
// canonical form.
func Decode(b []byte) (*License, error) {
	var l License
	if err := decodeStrict(b, &l); err != nil {
		return nil, fmt.Errorf("license: %w", err)
	}
	if err := l.Validate(); err != nil {
		return nil, fmt.Errorf("license: %w", err)
	}
	c, err := Encode(&l)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(c, b) {
		return nil, errors.New("license: not in canonical form")
	}
	return &l, nil
}

// KeyID is a public key's identifier: the hex SHA-256 of its SPKI (DER).
func KeyID(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	d := sha256.Sum256(der)
	return hex.EncodeToString(d[:]), nil
}

// Assemble builds a licence file from canonical licence bytes and their
// detached signature (profilepkg.Sign's format), checking the signature
// with pub first: an issuer never hands out a file that does not verify.
func Assemble(canonical, sig []byte, pub *ecdsa.PublicKey) ([]byte, error) {
	if _, err := Decode(canonical); err != nil {
		return nil, err
	}
	if err := releaseverify.VerifySignature(pub, canonical, sig); err != nil {
		return nil, fmt.Errorf("license: %w", err)
	}
	id, err := KeyID(pub)
	if err != nil {
		return nil, err
	}
	f := File{License: json.RawMessage(bytes.TrimSpace(canonical)), Signature: string(bytes.TrimSpace(sig)), KeyID: id}
	return encode(&f)
}

// Issue signs a licence with sign (profilepkg.Sign with a key, or a
// kmssign.Signer) and assembles the file. Tests issue test licences with
// it; the vendor uses `releasegen license build`, `releasegen sign -any`
// and `releasegen license file`, which do the same in three steps.
func Issue(l *License, sign func([]byte) ([]byte, error), pub *ecdsa.PublicKey) ([]byte, error) {
	if err := l.Validate(); err != nil {
		return nil, fmt.Errorf("license: %w", err)
	}
	c, err := Encode(l)
	if err != nil {
		return nil, err
	}
	sig, err := sign(c)
	if err != nil {
		return nil, err
	}
	return Assemble(c, sig, pub)
}

func parseTime(field, s string) (time.Time, error) {
	t, err := time.Parse(TimeLayout, s)
	if err != nil || t.Format(TimeLayout) != s {
		return time.Time{}, fmt.Errorf("%s: an instant in UTC as %s", field, TimeLayout)
	}
	return t, nil
}

func parseDate(field, s string) (time.Time, error) {
	t, err := time.Parse(DateLayout, s)
	if err != nil || t.Format(DateLayout) != s {
		return time.Time{}, fmt.Errorf("%s: a date as %s", field, DateLayout)
	}
	return t, nil
}

// encode is profilepkg.Encode: encoding/json with two-space indentation,
// no HTML escaping and a final newline (TestEncodeMatchesProfilepkg).
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// decodeStrict refuses unknown fields and trailing data.
func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}
