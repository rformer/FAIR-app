package license

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/rformer/fair-app/internal/releaseverify"
)

// Reason is why a licence is refused (recorded with license.refused, never
// the file, design §3.9).
type Reason string

// Refusal reasons.
const (
	ReasonMalformed         Reason = "malformed"          // not a licence file
	ReasonUnsigned          Reason = "unsigned"           // no signature or no key id
	ReasonUnknownKey        Reason = "unknown_key"        // signed by a key this release does not ship
	ReasonKeyNotValid       Reason = "key_not_valid"      // issued after the key's "issued until" (rotated out)
	ReasonSignature         Reason = "signature"          // the signature does not verify: altered, or another key
	ReasonInvalid           Reason = "invalid"            // signed, but not a well-formed licence
	ReasonOtherInstallation Reason = "other_installation" // issued for another installation
	ReasonModeNotPermitted  Reason = "mode_not_permitted" // the deployment mode is not among its modes
	ReasonNotYetValid       Reason = "not_yet_valid"      // not_before not reached
	// ReasonShorter: a SaaS renewal ending before the installed licence
	// (the fleet's migration Job never shortens the term; F-014 T-34b).
	ReasonShorter Reason = "shorter"
)

// Reasons lists every refusal reason.
var Reasons = []Reason{ReasonMalformed, ReasonUnsigned, ReasonUnknownKey, ReasonKeyNotValid, ReasonSignature,
	ReasonInvalid, ReasonOtherInstallation, ReasonModeNotPermitted, ReasonNotYetValid, ReasonShorter}

// Refusal is a refused licence. Its message names the reason and what was
// compared; it never carries the file, the signature or the customer's
// name.
type Refusal struct {
	Reason Reason
	Detail string
}

func (r *Refusal) Error() string { return "licence refused (" + string(r.Reason) + "): " + r.Detail }

// ReasonOf is a refusal's reason, or "" for another error.
func ReasonOf(err error) Reason {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

func refuse(r Reason, format string, a ...any) error {
	return &Refusal{Reason: r, Detail: fmt.Sprintf(format, a...)}
}

// Expect is what the installation binds a licence to.
type Expect struct {
	// InstallationID is the recorded installation identifier; "" before
	// one is recorded, when the first licence brings it (OQ6).
	InstallationID string
	// Mode is the installation's deployment mode.
	Mode string
}

// Verifier verifies licence files offline with a set of licence keys.
type Verifier struct {
	Keys Keys
	Now  func() time.Time // nil: time.Now
}

// NewVerifier is a verifier over the release's embedded keys.
func NewVerifier() (*Verifier, error) {
	k, err := Embedded()
	if err != nil {
		return nil, err
	}
	return &Verifier{Keys: k}, nil
}

// Verified is an accepted licence.
type Verified struct {
	License *License
	KeyID   string
	// Digest is the hex SHA-256 of the licence's canonical bytes (what
	// was signed), for records and messages.
	Digest string
	// Signature is the file's signature (base64 ASN.1 DER), stored with
	// the licence (install.license, F-014 T-21).
	Signature string
}

// Canonical is the licence's canonical bytes (what was signed).
func (v *Verified) Canonical() ([]byte, error) { return Encode(v.License) }

// Verify checks a licence file (design §3.9): its signature by a shipped
// key valid for its issued_at, its form, the installation, the mode, and
// that not_before is reached. Every refusal is a *Refusal. An ended licence
// is accepted here: what its dates mean is Term's and T-21's.
func (v *Verifier) Verify(file []byte, want Expect) (*Verified, error) {
	if !slices.Contains(Modes, want.Mode) {
		return nil, fmt.Errorf("license: %q is not a deployment mode", want.Mode)
	}
	if want.InstallationID != "" && !installationID.MatchString(want.InstallationID) {
		return nil, fmt.Errorf("license: the recorded installation identifier %q is not a lower-case UUID", want.InstallationID)
	}
	if len(file) > MaxFileSize {
		return nil, refuse(ReasonMalformed, "the file is larger than %d bytes", MaxFileSize)
	}
	var f File
	if err := decodeStrict(file, &f); err != nil {
		return nil, refuse(ReasonMalformed, "not a %s file: %v", Format, err)
	}
	if len(bytes.TrimSpace(f.License)) == 0 || string(bytes.TrimSpace(f.License)) == "null" {
		return nil, refuse(ReasonMalformed, "the file has no licence")
	}
	if f.Signature == "" || f.KeyID == "" {
		return nil, refuse(ReasonUnsigned, "the licence has no signature or no key id")
	}
	if !keyIDPattern.MatchString(f.KeyID) {
		return nil, refuse(ReasonMalformed, "key_id is not a hex SHA-256")
	}
	var l License
	if err := decodeStrict(f.License, &l); err != nil {
		return nil, refuse(ReasonMalformed, "the licence: %v", err)
	}
	key, ok := v.Keys[f.KeyID]
	if !ok {
		return nil, refuse(ReasonUnknownKey, "key %s is not one of this release's licence keys", f.KeyID)
	}
	canonical, err := Encode(&l)
	if err != nil {
		return nil, err
	}
	if err := releaseverify.VerifySignature(key.Public, canonical, []byte(f.Signature)); err != nil {
		return nil, refuse(ReasonSignature, "the signature does not verify with key %s (the licence was altered or signed by another key)", f.KeyID)
	}
	d := sha256.Sum256(canonical)
	digest := hex.EncodeToString(d[:])
	if err := l.Validate(); err != nil {
		return nil, refuse(ReasonInvalid, "licence %s: %v", digest, err)
	}
	issued := l.IssuedTime()
	if !key.ValidFor(issued) {
		return nil, refuse(ReasonKeyNotValid, "licence %s was issued at %s; key %s verifies licences issued until %s",
			l.LicenseID, l.IssuedAt, f.KeyID, key.IssuedUntil.Format(TimeLayout))
	}
	if want.InstallationID != "" && l.InstallationID != want.InstallationID {
		return nil, refuse(ReasonOtherInstallation, "licence %s is for installation %s, not this installation (%s)",
			l.LicenseID, l.InstallationID, want.InstallationID)
	}
	if !l.Permits(want.Mode) {
		return nil, refuse(ReasonModeNotPermitted, "licence %s permits %v, not %s", l.LicenseID, l.Modes, want.Mode)
	}
	if now := v.now(); now.Before(l.NotBeforeTime()) {
		return nil, refuse(ReasonNotYetValid, "licence %s is valid from %s (now %s)", l.LicenseID, l.NotBefore, now.UTC().Format(TimeLayout))
	}
	return &Verified{License: &l, KeyID: f.KeyID, Digest: digest, Signature: f.Signature}, nil
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Term is where a licence stands at an instant: the input for T-21's
// states (valid, expiring, grace, limited).
type Term struct {
	NotBefore time.Time
	NotAfter  time.Time
	// Started: not_before reached. Ended: not_after passed.
	Started, Ended bool
	// Remaining until not_after (zero once ended).
	Remaining time.Duration
	// SinceEnd is how long ago not_after passed (zero before).
	SinceEnd time.Duration
}

// Term evaluates the licence's term at now.
func (v *Verified) Term(now time.Time) Term {
	nb, na := v.License.NotBeforeTime(), v.License.NotAfterTime()
	t := Term{NotBefore: nb, NotAfter: na, Started: !now.Before(nb), Ended: now.After(na)}
	if t.Ended {
		t.SinceEnd = now.Sub(na)
	} else {
		t.Remaining = na.Sub(now)
	}
	return t
}
