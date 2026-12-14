package upgrade

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/migrate"
)

// Release is a release as the upgrade records it.
type Release struct {
	Release                   string `json:"release"`
	ManifestDigest            string `json:"manifest_digest"`
	PackageDigest             string `json:"package_digest,omitempty"`
	ComponentDefinitionDigest string `json:"component_definition_digest,omitempty"`
}

// Target is the package to upgrade to (verified, design §3.5).
type Target struct {
	Release
	UpgradeFrom        []string
	MinorFirstReleased string
	NotesDir           string // the package's notes/
}

// Status is install.upgrade_status().
type Status struct {
	Installation *struct {
		InstallationID string `json:"installation_id"`
		Mode           string `json:"mode"`
		State          string `json:"state"`
	} `json:"installation"`
	Running *struct {
		ID             string `json:"id"`
		Release        string `json:"release"`
		Kind           string `json:"kind"`
		ManifestDigest string `json:"manifest_digest"`
	} `json:"running"`
	Unfinished *struct {
		ID              string `json:"id"`
		Release         string `json:"release"`
		ManifestDigest  string `json:"manifest_digest"`
		PreviousRelease string `json:"previous_release"`
	} `json:"unfinished"`
	LastUpgrade *struct {
		ID              string  `json:"id"`
		Release         string  `json:"release"`
		PreviousRelease string  `json:"previous_release"`
		Outcome         *string `json:"outcome"`
		RolledBack      bool    `json:"rolled_back"`
	} `json:"last_upgrade"`
}

// Database is what the upgrade reads and records as app_migrator.
type Database interface {
	Status(ctx context.Context) (Status, error)
	// UpdatesUntil is the current licence's updates_until ("" without one).
	UpdatesUntil(ctx context.Context) (string, error)
	Backups(ctx context.Context) ([]Backup, error)
	ExpiredExceptions(ctx context.Context) ([]ExpiredException, error)
	Consent(ctx context.Context) (Consent, error)
	// Plan is `iam migrate -plan` of the new release.
	Plan(ctx context.Context) (migrate.Plan, error)

	// Begin records the upgrade (install.begin_upgrade, event
	// install.upgrade_started) and returns its release record.
	Begin(ctx context.Context, to Release, from, operator string) (string, error)
	// PauseWrites and ResumeWrites move the installation to upgrading and
	// back to open (mutations answer 503 upgrading meanwhile).
	PauseWrites(ctx context.Context, operator string) error
	ResumeWrites(ctx context.Context, operator string) error
	// Migrate applies the new release's migrations and content (db.migrated).
	Migrate(ctx context.Context) (migrate.Result, error)
	// RecordConsent records a consent action (ConsentGrant, ConsentRevoke,
	// ConsentRequest) for the new release's permission manifest.
	RecordConsent(ctx context.Context, action, reason string) error
	// Finish ends the upgrade record (install.finish_upgrade).
	Finish(ctx context.Context, id, outcome, failedStep, operator string) error
}

// Platform is what the upgrade changes outside the database: each step
// idempotent, like install's (a failed upgrade run again continues).
type Platform interface {
	// KeepPrevious keeps the running release's signed manifest for a
	// rollback (ConfigMap fair-release-manifest-previous).
	KeepPrevious(ctx context.Context) error
	// TakeBackup takes and verifies a backup set (fairctl backup run).
	TakeBackup(ctx context.Context) (string, error)
	// Keys delivers what the new release adds to the key store (`iam keys
	// upgrade` on the store's copy: generation skips existing entries) and
	// applies the bundled dependencies' new manifests.
	Keys(ctx context.Context) error
	// Roles re-asserts the database roles (internal/dbbootstrap).
	Roles(ctx context.Context) error
	// Provision creates new buckets and streams.
	Provision(ctx context.Context) error
	// Chart is helm upgrade (hooks: the in-cluster preflight, iam migrate,
	// which finds nothing to do) and the new release manifest.
	Chart(ctx context.Context) error
}

// Options are an upgrade's inputs.
type Options struct {
	Target   Target
	Operator string
	// Preflight runs the new release's preflight (purpose upgrade); an
	// error refuses (a *Refusal with ReasonPreflight, or the run's error).
	Preflight func(ctx context.Context) error
	// TakeBackup takes a backup when none verified within 24 hours exists;
	// false refuses instead.
	TakeBackup bool
	// Scanner is the decisions file's scanner answer; CurrentDigest the new
	// release's permission manifest SHA-256.
	Scanner       ScannerDecision
	CurrentDigest string
	// PlanOnly stops after the checks and the plan, changing nothing.
	PlanOnly bool
	Now      func() time.Time
	Say      func(format string, a ...any)
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o Options) say(format string, a ...any) {
	if o.Say != nil {
		o.Say(format, a...)
	}
}

// Report is what the checks found and the upgrade did (fairctl upgrade
// -output json; docs/formats/fairctl-upgrade.schema.json).
type Report struct {
	From          string       `json:"from"`
	To            string       `json:"to"`
	Resumed       bool         `json:"resumed"`
	Notes         []Note       `json:"notes"`
	Plan          migrate.Plan `json:"plan"`
	Backup        string       `json:"backup"`       // the verified set relied on or taken
	BackupTaken   bool         `json:"backup_taken"` // taken by this upgrade
	Consent       string       `json:"consent"`      // the consent action ("" none)
	Interruption  string       `json:"interruption"` // the expected interruption
	ReleaseID     string       `json:"release_id,omitempty"`
	Applied       []string     `json:"applied_migrations"`
	AlreadyAtThis bool         `json:"already_current"`
	Planned       bool         `json:"planned_only"`
	// WritesPaused is how long mutations answered 503 upgrading, in
	// seconds (the NFR: at most 15 minutes).
	WritesPaused float64 `json:"writes_paused_seconds,omitempty"`
}

// Step names (install.finish_upgrade's failed_step).
const (
	StepKeys      = "keys"
	StepRoles     = "roles"
	StepProvision = "provision"
	StepMigrate   = "migrate"
	StepConsent   = "consent"
	StepChart     = "chart"
)

// StepError is a step of an applied upgrade that failed (recorded as
// install.upgrade_failed; the installation open again).
type StepError struct {
	Step string
	Err  error
}

func (e *StepError) Error() string { return fmt.Sprintf("upgrade step %s: %v", e.Step, e.Err) }
func (e *StepError) Unwrap() error { return e.Err }

// Check runs every check of design §3.10 that reads only (AC-29, AC-30,
// AC-32): the running release and the window, an unfinished upgrade, the
// preflight, the entitlement, the backup, the deployment exceptions, the
// consent, and gathers the notes and the plan. It changes nothing.
func Check(ctx context.Context, db Database, o Options) (*Report, error) {
	t := o.Target
	st, err := db.Status(ctx)
	if err != nil {
		return nil, err
	}
	if st.Installation == nil {
		return nil, refuse(ReasonNoRelease, "no installation is recorded in the database")
	}
	rep := &Report{To: t.Release.Release, Notes: []Note{}, Applied: []string{}}
	if u := st.Unfinished; u != nil {
		if u.Release != t.Release.Release || u.ManifestDigest != t.ManifestDigest {
			return nil, refuse(ReasonUnfinished, "the upgrade from %s to %s is unfinished: run fairctl upgrade with that release's package to finish it, or fairctl rollback",
				u.PreviousRelease, u.Release)
		}
		rep.Resumed = true
	} else if s := st.Installation.State; s != "open" {
		return nil, refuse(ReasonState, "the installation is %s; only an open installation is upgraded", s)
	}
	if st.Running == nil {
		return nil, refuse(ReasonNoRelease, "no finished release is recorded: finish the install first")
	}
	rep.From = st.Running.Release
	if !rep.Resumed && st.Running.Release == t.Release.Release {
		if st.Running.ManifestDigest != t.ManifestDigest {
			return nil, refuse(ReasonUnsupported, "the installation runs %s from another release manifest than this package's", t.Release.Release)
		}
		rep.AlreadyAtThis = true
		return rep, nil
	}
	if err := CheckWindow(rep.From, t.Release.Release, t.UpgradeFrom); err != nil {
		return nil, err
	}
	if o.Preflight != nil {
		if err := o.Preflight(ctx); err != nil {
			return nil, err
		}
	}
	until, err := db.UpdatesUntil(ctx)
	if err != nil {
		return nil, err
	}
	if err := CheckEntitlement(t.Release.Release, t.MinorFirstReleased, until); err != nil {
		return nil, err
	}
	sets, err := db.Backups(ctx)
	if err != nil {
		return nil, err
	}
	if b := FreshBackup(sets, o.now()); b != nil {
		rep.Backup = b.SetID
	} else if !o.TakeBackup {
		return nil, refuse(ReasonBackup, "no backup set verified within the last 24 hours: take one with fairctl backup run, or let the upgrade take it")
	}
	ex, err := db.ExpiredExceptions(ctx)
	if err != nil {
		return nil, err
	}
	if err := CheckExceptions(ex); err != nil {
		return nil, err
	}
	c, err := db.Consent(ctx)
	if err != nil {
		return nil, err
	}
	if rep.Consent, err = ConsentAction(c, o.Scanner, o.CurrentDigest); err != nil {
		return nil, err
	}
	if t.NotesDir != "" {
		if rep.Notes, err = CrossedNotes(t.NotesDir, rep.From, t.Release.Release); err != nil {
			return nil, err
		}
	}
	if rep.Plan, err = db.Plan(ctx); err != nil {
		return nil, err
	}
	rep.Interruption = Interruption(rep.Plan)
	return rep, nil
}

// Interruption describes the expected interruption (AC-32, design §3.10).
func Interruption(p migrate.Plan) string {
	var b strings.Builder
	if n := len(p.Pending); n > 0 {
		fmt.Fprintf(&b, "changes are refused (HTTP 503 upgrading) while %d pending migrations run; reads continue. ", n)
	} else {
		b.WriteString("no pending migrations: changes pause only for a moment while the release content is applied; reads continue. ")
	}
	b.WriteString("The services then restart one replica at a time with the new release's images.")
	return b.String()
}

// Run checks, then (unless PlanOnly) takes a backup when needed and
// applies the upgrade in order (AC-31): the previous release kept for a
// rollback, the upgrade recorded, keys, roles, buckets and streams, the
// migrations with writes paused, the scanner's consent, the chart; the
// record finished. A failure after the record began finishes it failed
// with its step (AC-33: fairctl rollback returns to the previous images).
func Run(ctx context.Context, db Database, p Platform, o Options) (*Report, error) {
	rep, err := Check(ctx, db, o)
	if err != nil {
		return nil, err
	}
	if rep.AlreadyAtThis {
		o.say("the installation already runs %s: nothing to upgrade", rep.To)
		return rep, nil
	}
	if o.PlanOnly {
		rep.Planned = true
		return rep, nil
	}
	if rep.Backup == "" {
		o.say("no backup set verified within 24 hours: taking one")
		id, err := p.TakeBackup(ctx)
		if err != nil {
			return nil, &Refusal{Reason: ReasonBackup, Detail: "taking the backup before the upgrade failed: " + err.Error()}
		}
		rep.Backup, rep.BackupTaken = id, true
	}
	if !rep.Resumed {
		if err := p.KeepPrevious(ctx); err != nil {
			return nil, err
		}
	}
	id, err := db.Begin(ctx, o.Target.Release, rep.From, o.Operator)
	if err != nil {
		return nil, err
	}
	rep.ReleaseID = id
	o.say("upgrade from %s to %s started (release record %s)", rep.From, rep.To, id)
	steps := []struct {
		name string
		run  func(ctx context.Context) error
	}{
		{StepKeys, p.Keys},
		{StepRoles, p.Roles},
		{StepProvision, p.Provision},
		{StepMigrate, func(ctx context.Context) error {
			if err := db.PauseWrites(ctx, o.Operator); err != nil {
				return err
			}
			paused := time.Now() // monotonic, whatever o.Now says
			res, err := db.Migrate(ctx)
			if err != nil {
				return err // writes stay paused until Finish reopens
			}
			rep.Applied = append(rep.Applied, res.Applied...)
			o.say("migrations applied: %d", len(res.Applied))
			if err := db.ResumeWrites(ctx, o.Operator); err != nil {
				return err
			}
			rep.WritesPaused = time.Since(paused).Seconds()
			o.say("writes paused for %s", time.Since(paused).Round(time.Millisecond))
			return nil
		}},
		{StepConsent, func(ctx context.Context) error {
			if rep.Consent == ConsentKeep {
				return nil
			}
			return db.RecordConsent(ctx, rep.Consent, "the posture scanner's permission manifest changed with "+rep.To+": answered in the decisions file")
		}},
		{StepChart, p.Chart},
	}
	for _, s := range steps {
		o.say("step %s: running", s.name)
		if err := s.run(ctx); err != nil {
			ferr := db.Finish(context.WithoutCancel(ctx), id, "failed", s.name, o.Operator)
			return rep, errors.Join(&StepError{Step: s.name, Err: err}, ferr)
		}
		o.say("step %s: done", s.name)
	}
	if err := db.Finish(ctx, id, "succeeded", "", o.Operator); err != nil {
		return rep, err
	}
	return rep, nil
}

// RollbackPlatform is what `fairctl rollback` changes in the cluster. A
// rollback (AC-33, Rollback): the newest release record must
// be an upgrade (finished or not) not yet rolled back; the images return to
// its previous release (helm rollback, hooks off: the previous release's
// iam migrate never runs on the newer schema) with the previous release
// manifest, then the rollback is recorded (install.rolled_back).
type RollbackPlatform interface {
	// Previous is the kept previous release (its version and manifest
	// digest).
	Previous(ctx context.Context) (Release, error)
	// HelmRollback returns the chart to its previous revision and the
	// release manifest to the previous one.
	HelmRollback(ctx context.Context) error
}

// RollbackDatabase records a rollback.
type RollbackDatabase interface {
	Status(ctx context.Context) (Status, error)
	RecordRollback(ctx context.Context, to Release, reason, operator string) (string, error)
}

// Rollback checks and runs a rollback; it returns the rollback's release
// record and the releases.
func Rollback(ctx context.Context, db RollbackDatabase, p RollbackPlatform, reason, operator string) (id, from, to string, err error) {
	if strings.TrimSpace(reason) == "" {
		return "", "", "", refuse(ReasonNoUpgrade, "a rollback states its reason (-reason)")
	}
	st, err := db.Status(ctx)
	if err != nil {
		return "", "", "", err
	}
	u := st.LastUpgrade
	if u == nil || u.RolledBack {
		return "", "", "", refuse(ReasonNoUpgrade, "no upgrade to roll back")
	}
	prev, err := p.Previous(ctx)
	if err != nil {
		return "", "", "", err
	}
	if prev.Release != u.PreviousRelease {
		return "", "", "", refuse(ReasonNoUpgrade, "the kept previous release is %s, but the upgrade to %s came from %s", prev.Release, u.Release, u.PreviousRelease)
	}
	if err := p.HelmRollback(ctx); err != nil {
		return "", "", "", err
	}
	id, err = db.RecordRollback(ctx, prev, reason, operator)
	return id, u.Release, prev.Release, err
}
