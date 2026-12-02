package installrun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/rformer/fair-app/internal/install"
	"github.com/rformer/fair-app/internal/license"
)

// F-014 T-21 (AC-22, AC-23; design §3.4, §3.9): the install's licence is
// the decisions file's license_file, verified offline with the release's
// licence keys against the decisions' mode (the first licence brings the
// installation identifier, OQ6). fairctl verifies it in the decisions step,
// before anything is created, and again where it is recorded: step 8's
// first part today (install.begin_install, then install.install_license);
// T-18d moves both into step 5, after the migrations.

// FileLicense reads and verifies the licence file at Path for Mode.
type FileLicense struct {
	Path     string
	Mode     string
	Verifier *license.Verifier
}

// License implements Licenses: a refusal is a *license.Refusal.
func (f FileLicense) License(context.Context) (License, error) {
	if f.Verifier == nil {
		return License{}, errors.New("installrun: no licence verifier")
	}
	b, err := readLicenseFile(f.Path)
	if err != nil {
		return License{}, err
	}
	v, err := f.Verifier.Verify(b, license.Expect{Mode: f.Mode})
	if err != nil {
		return License{}, err
	}
	return License{InstallationID: v.License.InstallationID, CustomerID: v.License.Customer.ID, Verified: v}, nil
}

// readLicenseFile reads a licence file of at most license.MaxFileSize.
func readLicenseFile(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("the decisions file names no license_file")
	}
	fh, err := os.Open(path) // #nosec G304 -- the operator's licence file, named in the decisions
	if err != nil {
		return nil, fmt.Errorf("the licence file: %w", err)
	}
	defer func() { _ = fh.Close() }()
	b, err := io.ReadAll(io.LimitReader(fh, license.MaxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("the licence file: %w", err)
	}
	return b, nil
}

// ReadLicenseFile reads a licence file (fairctl license install).
func ReadLicenseFile(path string) ([]byte, error) { return readLicenseFile(path) }

// VerifyLicense verifies the install's licence; a refusal is logged as
// license.refused (replayed into the trail by step 9), with its reason and
// never the file (AC-23, AC-28).
func (r *Run) VerifyLicense(ctx context.Context) (License, error) {
	if r.License == nil {
		return License{}, fmt.Errorf("the licence: %w", ErrNotAvailable)
	}
	lic, err := r.License.License(ctx)
	if err != nil {
		return License{}, r.licenseRefused(err)
	}
	if lic.Verified == nil {
		return License{}, errors.New("the licence was not verified")
	}
	return lic, nil
}

// licenseRefused logs a refusal's license.refused event and returns err.
func (r *Run) licenseRefused(err error) error {
	if ev, ok := install.RefusedEvent(err, r.actor(), ""); ok {
		if lerr := r.event(ev.Target, ev.Type, "", ev.Attributes); lerr != nil {
			return errors.Join(err, lerr)
		}
		return fmt.Errorf("the licence is refused: %w", err)
	}
	return fmt.Errorf("the licence: %w", err)
}
