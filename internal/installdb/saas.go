package installdb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/dbbootstrap"
	"github.com/rformer/fair-app/internal/install"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/pkg/audit"
)

// F-014 T-34b (OQ16; design §3.18): a SaaS instance's installation record
// and licence. SaaS runs no `fairctl install`: the fleet delivers the
// instance's licence (instances/<id>/license.json) and its preflight
// decisions (instances/<id>/preflight.yaml) to the iam-migrate Job
// (deploy/fleet), which, after the release's migrations, runs SaaS.Run as
// app_migrator:
//
//   - first run (no installation recorded, or one still installing): the
//     licence verified in Go for the mode saas and the instance's
//     installation (license.SaaSInstallationID), then step 5's records
//     through the same code fairctl runs (BeginInstall with the licence,
//     SetMode, the MAC key, SeedProfile), then the install release record
//     finished, the installation open and install.saas_recorded, in one
//     transaction; each part is idempotent, so an interrupted Job resumes;
//   - later runs: the instance's licence again. The same licence changes
//     nothing; a renewal is installed (license.replaced); a licence that
//     ends before the installed one is refused (license.ReasonShorter), as
//     is one for another installation or mode, each recorded as
//     license.refused, the Job failing.
//
// A database that already belongs to another installation, or to another
// mode, is refused before anything is written.

// SaaS is one run of the SaaS migration Job's installation step.
type SaaS struct {
	// Instance is the SaaS instance id (FAIR_INSTANCE): the installation is
	// license.SaaSInstallationID(Instance).
	Instance string
	// Decisions are the instance's preflight decisions (mode saas): the
	// profile seeded and the operator recorded.
	Decisions *installer.Decisions
	// License is the instance's licence file, Verifier its verifier (the
	// release's licence keys).
	License  []byte
	Verifier *license.Verifier
	// Release is the release the Job belongs to: its version and the SHA-256
	// of its signed release manifest (the install release record).
	Release Release
	// Sink receives every event after the trail has it (nil: none).
	Sink audit.Emitter
	// Say reports progress (nil: nothing).
	Say func(format string, a ...any)
	// Now is the clock for the MAC key (nil: time.Now).
	Now func() time.Time
}

// SaaSResult is what a run did.
type SaaSResult struct {
	InstallationID string         `json:"installation_id"`
	Recorded       bool           `json:"recorded"` // this run recorded or finished the installation
	License        install.Stored `json:"license"`
}

// ErrSaaSInstallation is returned when the database belongs to another
// installation or mode than the instance's.
var ErrSaaSInstallation = errors.New("installdb: the database belongs to another installation")

func (s *SaaS) say(format string, a ...any) {
	if s.Say != nil {
		s.Say(format, a...)
	}
}

func (s *SaaS) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *SaaS) check() (string, string, error) {
	switch {
	case s.Decisions == nil:
		return "", "", errors.New("installdb: the SaaS installation needs the instance's decisions")
	case s.Decisions.Mode != license.ModeSaaS:
		return "", "", fmt.Errorf("installdb: the instance's decisions are for mode %q, not saas", s.Decisions.Mode)
	case s.Verifier == nil:
		return "", "", errors.New("installdb: no licence verifier")
	case len(s.License) == 0:
		return "", "", errors.New("installdb: the instance's licence file is empty or missing")
	}
	operator := strings.TrimSpace(s.Decisions.Operator)
	actor, err := installer.OperatorActor(operator)
	if err != nil {
		return "", "", err
	}
	inst, err := license.SaaSInstallationID(s.Instance)
	if err != nil {
		return "", "", err
	}
	return inst, actor, nil
}

// Run records the installation on the first run and installs the licence
// (or its renewal), over conn connected as app_migrator after the
// release's migrations.
func (s *SaaS) Run(ctx context.Context, conn *pgx.Conn) (SaaSResult, error) {
	inst, actor, err := s.check()
	if err != nil {
		return SaaSResult{}, err
	}
	res := SaaSResult{InstallationID: inst}
	cat, err := audit.DefaultCatalog()
	if err != nil {
		return res, err
	}
	next := s.Sink
	if next == nil {
		next = audit.NewMemory()
	}
	em := audit.WithTrail(audit.Validating{Next: next, Catalog: cat}, audit.Trail{DB: conn, Role: "fair_owner"})
	operator := strings.TrimSpace(s.Decisions.Operator)

	state := "none"
	bind, err := install.Binding(ctx, conn)
	switch {
	case errors.Is(err, install.ErrNotInstalled):
	case err != nil:
		return res, err
	case bind.InstallationID != inst || bind.Mode != license.ModeSaaS:
		return res, fmt.Errorf("%w: it is installation %s (%s), not instance %s's (%s, saas)", ErrSaaSInstallation, bind.InstallationID,
			bind.Mode, s.Instance, inst)
	default:
		if err := conn.QueryRow(ctx, "SELECT install.state()").Scan(&state); err != nil {
			return res, err
		}
	}

	// The licence, verified offline for the instance's installation and
	// mode before anything is written.
	v, err := s.Verifier.Verify(s.License, license.Expect{InstallationID: inst, Mode: license.ModeSaaS})
	if err != nil {
		return res, refused(ctx, em, err, actor)
	}

	if state == "none" || state == "installing" {
		rid, err := BeginInstall(ctx, conn, inst, v.License.Customer.ID, license.ModeSaaS, s.Release, operator)
		if err != nil {
			return res, fmt.Errorf("the installation: %w", err)
		}
		if res.License, err = s.store(ctx, conn, em, v, actor, operator); err != nil {
			return res, err
		}
		if err := SetMode(ctx, conn, license.ModeSaaS); err != nil {
			return res, fmt.Errorf("the deployment mode: %w", err)
		}
		if _, created, err := dbbootstrap.InstallMACKey(ctx, conn, s.now()); err != nil {
			return res, fmt.Errorf("the MAC key: %w", err)
		} else if created {
			s.say("posture MAC key installed")
		}
		if sd, err := SeedProfile(ctx, conn, em, actor, s.Decisions.Profile); err != nil {
			return res, fmt.Errorf("the posture seed: %w", err)
		} else if sd != nil {
			s.say("posture seeded: %s %s (%d settings)", sd.Profile, sd.Version, sd.Settings)
		}
		if err := s.open(ctx, conn, em, rid, inst, actor, operator); err != nil {
			return res, err
		}
		res.Recorded = true
		s.say("installation %s recorded (instance %s, saas)", inst, s.Instance)
		return res, nil
	}

	res.License, err = s.store(ctx, conn, em, v, actor, operator)
	return res, err
}

// store installs the verified licence: the same again changes nothing; one
// ending before the installed licence is refused (never a shorter term).
func (s *SaaS) store(ctx context.Context, conn *pgx.Conn, em audit.Emitter, v *license.Verified, actor, operator string) (install.Stored, error) {
	cur, err := install.LicenseStatus(ctx, conn)
	if err != nil {
		return install.Stored{}, err
	}
	if c := cur.License; c != nil && c.Digest != v.Digest && v.License.NotAfterTime().Before(c.NotAfter) {
		err := &license.Refusal{Reason: license.ReasonShorter, Detail: fmt.Sprintf("licence %s ends %s, before the installed %s (%s)",
			v.License.LicenseID, v.License.NotAfter, c.LicenseID, c.NotAfter.UTC().Format(license.TimeLayout))}
		return install.Stored{}, refused(ctx, em, err, actor)
	}
	st, err := install.StoreAsOperator(ctx, conn, v, operator, "")
	if err != nil {
		return install.Stored{}, refused(ctx, em, err, actor)
	}
	if st.Outcome != "unchanged" {
		s.say("licence %s %s (%s)", st.LicenseID, st.Outcome, st.State)
	}
	return st, nil
}

// open finishes the install release record, opens the installation and
// records install.saas_recorded, in one transaction; nothing when the
// installation is open already.
func (s *SaaS) open(ctx context.Context, conn *pgx.Conn, em audit.Emitter, rid, inst, actor, operator string) error {
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		var state string
		if err := tx.QueryRow(ctx, "SELECT install.state()").Scan(&state); err != nil {
			return err
		}
		if state != "installing" {
			return nil
		}
		if _, err := tx.Exec(ctx, "SELECT install.finish_release($1::uuid, 'succeeded')", rid); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT install.set_state('open', 'installed', $1)", operator); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE fair_owner"); err != nil {
			return err
		}
		return em.Emit(audit.WithTx(ctx, tx), audit.Event{Type: "install.saas_recorded", Severity: audit.SeverityHigh, Actor: actor,
			Target: "install_release:" + rid, Attributes: map[string]string{"instance": s.Instance, "installation_id": inst,
				"release": s.Release.Release, "release_id": rid}})
	})
}

// refused records a licence refusal (license.refused, the reason, never the
// file) and returns err; another error is returned as it is.
func refused(ctx context.Context, em audit.Emitter, err error, actor string) error {
	ev, ok := install.RefusedEvent(err, actor, "")
	if !ok {
		return fmt.Errorf("the licence: %w", err)
	}
	if aerr := em.Emit(ctx, ev); aerr != nil {
		return errors.Join(err, aerr) // audit failures fail closed
	}
	return fmt.Errorf("the licence is refused: %w", err)
}

// ReadLicenseFile reads a licence file of at most license.MaxFileSize.
func ReadLicenseFile(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("no licence file is named")
	}
	fh, err := os.Open(path) // #nosec G304 -- the operator's or the fleet's licence file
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
