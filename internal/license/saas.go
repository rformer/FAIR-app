package license

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// F-014 T-34 (OQ16; design §3.18): SaaS licences. F-012's onboarding issues
// each SaaS instance a licence for its contract's term from the instance's
// terms file (infra/instances/<instance>.license.json, format
// fair.saas-license-terms.v1, docs/formats/fair-saas-license-terms-v1.md),
// and the fleet renews it when the contract's term is extended. The licence
// is the same fair.license-file.v1 every mode verifies, for the mode saas
// and the instance's installation identifier.

// TermsFormat names a SaaS instance's licence terms.
const TermsFormat = "fair.saas-license-terms.v1"

// instanceID is infra/instance's rule for an instance id (variables.tf).
var instanceID = regexp.MustCompile(`^[a-z][a-z0-9-]{1,19}[a-z0-9]$`)

// SaaSInstallationID is a SaaS instance's installation identifier (design
// §3.18: "installation identifier = the instance id"): a UUID derived from
// the instance id alone (RFC 9562 version 8, from SHA-256 over
// "fair.saas-installation.v1\n" and the id), so that every licence issued
// for the instance, and the installation the instance records, name the
// same installation without a stored mapping.
func SaaSInstallationID(instance string) (string, error) {
	if !instanceID.MatchString(instance) {
		return "", fmt.Errorf("license: %q is not an instance id (3 to 21 lower-case letters, digits and hyphens)", instance)
	}
	h := sha256.Sum256([]byte("fair.saas-installation.v1\n" + instance))
	b := h[:16]
	b[6] = b[6]&0x0f | 0x80 // version 8
	b[8] = b[8]&0x3f | 0x80 // variant 10
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// Terms are a SaaS instance's licence terms: the contract's customer and
// term. They hold no secret.
type Terms struct {
	Format       string   `json:"format"`
	Instance     string   `json:"instance"`
	Customer     Customer `json:"customer"`
	NotAfter     string   `json:"not_after"`     // the contract term's end (TimeLayout)
	UpdatesUntil string   `json:"updates_until"` // DateLayout
	NamedUsers   *int     `json:"named_users,omitempty"`
}

// ParseTerms reads a terms file strictly.
func ParseTerms(b []byte) (*Terms, error) {
	if len(b) > MaxFileSize {
		return nil, fmt.Errorf("license terms: larger than %d bytes", MaxFileSize)
	}
	var t Terms
	if err := decodeStrict(b, &t); err != nil {
		return nil, fmt.Errorf("license terms: %w", err)
	}
	if err := t.Validate(); err != nil {
		return nil, fmt.Errorf("license terms: %w", err)
	}
	return &t, nil
}

// Validate checks the terms' form.
func (t *Terms) Validate() error {
	switch {
	case t.Format != TermsFormat:
		return fmt.Errorf("format is %q, not %s", t.Format, TermsFormat)
	case !instanceID.MatchString(t.Instance):
		return errors.New("instance: an instance id (infra/instance's rule)")
	case !customerID.MatchString(t.Customer.ID):
		return errors.New("customer.id: letters, digits, '.', '_' and '-', at most 128")
	case t.Customer.Name == "" || len(t.Customer.Name) > 256:
		return errors.New("customer.name: 1 to 256 bytes")
	case t.NamedUsers != nil && *t.NamedUsers < 1:
		return errors.New("named_users: positive when present")
	}
	if _, err := parseTime("not_after", t.NotAfter); err != nil {
		return err
	}
	if _, err := parseDate("updates_until", t.UpdatesUntil); err != nil {
		return err
	}
	return nil
}

// NotAfterTime is the term's end.
func (t *Terms) NotAfterTime() time.Time { v, _ := parseTime("", t.NotAfter); return v }

// License is the licence the terms give when issued at issuedAt (whole
// seconds, UTC): valid from issuedAt to the term's end, for the mode saas
// and the instance's installation; its id names the instance and the
// issue instant.
func (t *Terms) License(issuedAt time.Time) (*License, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	inst, err := SaaSInstallationID(t.Instance)
	if err != nil {
		return nil, err
	}
	at := issuedAt.UTC().Truncate(time.Second)
	if !t.NotAfterTime().After(at) {
		return nil, fmt.Errorf("license terms: the term ended %s; extend not_after to issue", t.NotAfter)
	}
	l := &License{
		Format:         Format,
		LicenseID:      "saas-" + t.Instance + "-" + at.Format("20060102T150405Z"),
		Customer:       t.Customer,
		InstallationID: inst,
		Modes:          []string{ModeSaaS},
		IssuedAt:       at.Format(TimeLayout),
		NotBefore:      at.Format(TimeLayout),
		NotAfter:       t.NotAfter,
		UpdatesUntil:   t.UpdatesUntil,
		NamedUsers:     t.NamedUsers,
	}
	return l, l.Validate()
}

// VerifySaaS verifies a SaaS instance's licence file: for the mode saas
// and the instance's installation identifier.
func (v *Verifier) VerifySaaS(file []byte, instance string) (*Verified, error) {
	inst, err := SaaSInstallationID(instance)
	if err != nil {
		return nil, err
	}
	return v.Verify(file, Expect{InstallationID: inst, Mode: ModeSaaS})
}
