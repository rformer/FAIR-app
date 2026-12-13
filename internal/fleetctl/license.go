package fleetctl

import (
	"errors"
	"fmt"
	"path"
	"time"

	"github.com/rformer/fair-app/internal/license"
)

// F-014 T-34 (OQ16; design §3.18; F-012 design §3.6 amended): each SaaS
// instance carries a licence, instances/<id>/license.json in the fleet
// repository (a licence is not secret). Onboarding issues it for the
// contract's term (license-issue.yml, through the licence key in KMS); the
// fleet renews it: a new licence reaches an instance as a reviewed branch
// (fleetctl license), and fleetctl license-due tells the renewal job which
// instances need one (their terms extended) and which lapse (an alert to
// vendor operations, never a customer's first notice).

// LicenseVerifier gives the verifier licences are checked with: the
// release's embedded licence keys (tests give throwaway keys).
var LicenseVerifier = license.NewVerifier

func verifier(now time.Time) (*license.Verifier, error) {
	v, err := LicenseVerifier()
	if err != nil {
		return nil, err
	}
	v.Now = func() time.Time { return now }
	return v, nil
}

// LicenseGate checks the instance's licence: present, signed by a shipped
// licence key, for the mode saas and the instance's installation, and not
// ended at now. A failure is a *StopError with gate license.
func LicenseGate(in Instance, now time.Time) error {
	stop := func(f string, a ...any) error {
		return &StopError{Instance: in.ID, Gate: "license", Detail: fmt.Sprintf(f, a...)}
	}
	if in.License == nil {
		return stop("instances/%s/license.json is missing: onboarding issues the instance's licence", in.ID)
	}
	v, err := verifier(now)
	if err != nil {
		return stop("%v", err)
	}
	got, err := v.VerifySaaS(in.License, in.ID)
	if err != nil {
		return stop("%v", err)
	}
	if !now.Before(got.License.NotAfterTime()) {
		return stop("licence %s ended %s", got.License.LicenseID, got.License.NotAfter)
	}
	return nil
}

// LicenseChange plans installing a new licence file for an instance: one
// branch, fleet/license/<licence id>/<id>, changing only
// instances/<id>/license.json. The file must verify for the instance (mode
// saas, its installation) and must not end before the current licence.
func (f *Fleet) LicenseChange(id string, file []byte, now time.Time) (Plan, error) {
	in, ok := f.Instance(id)
	if !ok {
		return Plan{}, fmt.Errorf("no instance %q (a new instance's licence comes with its onboarding pull request)", id)
	}
	v, err := verifier(now)
	if err != nil {
		return Plan{}, err
	}
	got, err := v.VerifySaaS(file, id)
	if err != nil {
		return Plan{}, fmt.Errorf("instances/%s: %w", id, err)
	}
	l := got.License
	if in.License != nil {
		if cur, err := v.VerifySaaS(in.License, id); err == nil {
			switch {
			case cur.License.LicenseID == l.LicenseID:
				return Plan{}, fmt.Errorf("instances/%s already has licence %s", id, l.LicenseID)
			case l.NotAfterTime().Before(cur.License.NotAfterTime()):
				return Plan{}, fmt.Errorf("instances/%s: licence %s ends %s, before the current %s (%s); a renewal never shortens the term",
					id, l.LicenseID, l.NotAfter, cur.License.LicenseID, cur.License.NotAfter)
			}
		}
	}
	msg := fmt.Sprintf("Licence %s for %s\n\n"+
		"Installs licence %s (installation %s, mode saas) on instances/%s,\n"+
		"valid from %s until %s, updates until %s. fleetctl merge-check\n"+
		"verifies it again before merge; the platform verifies it with the\n"+
		"release's licence keys.\n\n"+
		"Fleet-Instance: %s\nFleet-License: %s\nFleet-License-Digest: %s\n",
		l.LicenseID, id, l.LicenseID, l.InstallationID, id, l.NotBefore, l.NotAfter, l.UpdatesUntil, id, l.LicenseID, got.Digest)
	return Plan{Changes: []Change{{
		Instance: id,
		Branch:   "fleet/license/" + l.LicenseID + "/" + id,
		Message:  msg,
		Files:    map[string][]byte{path.Join("instances", id, "license.json"): file},
	}}}, nil
}

// Licence states of Renewal.
const (
	LicenseMissing = "missing" // no license.json
	LicenseInvalid = "invalid" // does not verify for the instance
	LicenseEnded   = "ended"
	LicenseEnding  = "ending" // ends within the renewal window
	LicenseValid   = "valid"
)

// Actions of Renewal.
const (
	RenewIssue = "issue" // the terms give a longer licence: issue it
	RenewAlert = "alert" // ending, ended or unusable with no longer term: vendor operations act
)

// Renewal is one instance's licence and what the renewal job does.
type Renewal struct {
	Instance      string `json:"instance"`
	State         string `json:"state"`
	LicenseID     string `json:"license_id,omitempty"`
	NotAfter      string `json:"not_after,omitempty"`
	TermsNotAfter string `json:"terms_not_after,omitempty"`
	Action        string `json:"action,omitempty"`
	Detail        string `json:"detail,omitempty"`
}

// Renewals reports every instance's licence at now: issue when the
// instance's terms (by instance id; nil: none) end later than its licence
// (or it has no usable licence) and have not ended; alert when the licence
// ends within `within`, has ended or is unusable and no longer term is
// recorded.
func (f *Fleet) Renewals(now time.Time, within time.Duration, terms map[string]*license.Terms) ([]Renewal, error) {
	v, err := verifier(now)
	if err != nil {
		return nil, err
	}
	var out []Renewal
	for _, in := range f.Instances {
		r := Renewal{Instance: in.ID}
		var cur time.Time
		switch in.License {
		case nil:
			r.State = LicenseMissing
		default:
			got, err := v.VerifySaaS(in.License, in.ID)
			if err != nil {
				r.State, r.Detail = LicenseInvalid, err.Error()
				break
			}
			cur = got.License.NotAfterTime()
			r.LicenseID, r.NotAfter = got.License.LicenseID, got.License.NotAfter
			switch {
			case !now.Before(cur):
				r.State = LicenseEnded
			case cur.Sub(now) <= within:
				r.State = LicenseEnding
			default:
				r.State = LicenseValid
			}
		}
		t := terms[in.ID]
		if t != nil {
			if t.Instance != in.ID {
				return nil, fmt.Errorf("the terms for %s name instance %s", in.ID, t.Instance)
			}
			r.TermsNotAfter = t.NotAfter
		}
		switch {
		case t != nil && t.NotAfterTime().After(now) && t.NotAfterTime().After(cur):
			r.Action = RenewIssue
		case r.State != LicenseValid:
			r.Action = RenewAlert
			if r.Detail == "" {
				r.Detail = "no longer contract term is recorded (infra/instances/" + in.ID + ".license.json)"
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// errNotLicence is MergeCheck's refusal of a branch changing more than one
// instance's licence.
var errNotLicence = errors.New("a licence branch changes exactly one instance's license.json and nothing else")
