// Package installrun runs `fairctl install` (F-014 T-18a; design §3.4,
// AC-09, AC-12, AC-13): the ten steps in order through installer.Progress,
// each recorded in the install log and the fair-install ConfigMap; resume
// from the first step not done; `install remove`; the end of step 5
// (Bootstrap: migrations, installation, mode, MAC key, seed; F-014 T-18d)
// and the bodies of steps 8 to 10 (Record, Events, Report).
//
// The step bodies are a Steps table. Steps 1 to 3 (verify, decisions,
// preflight) are fairctl's (cmd/fairctl); steps 4 to 7 (credentials,
// database, provision, chart) are the provisioning slots T-18b fills; a
// step without a body fails with ErrNotAvailable and the install stops
// there, resumable. Every body is idempotent: a resumed install runs the
// interrupted step again, and nothing is produced twice (the database
// functions accept the same record again and refuse another, generation
// skips what exists).
//
// What a step establishes for later steps, or for a resumed install, is a
// fact in the install log (installer.Fact; never a secret): the verified
// release, the preflight runs, the installation, the deployment exceptions,
// what was provisioned.
package installrun

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/internal/migrate"
	"github.com/rformer/fair-app/internal/preflight"
	"github.com/rformer/fair-app/pkg/audit"
)

// Step is one install step's body. Run is idempotent.
type Step interface {
	Run(ctx context.Context, r *Run) error
}

// Remover is a step that creates something besides the installation
// records (key store entries, database roles, buckets and streams, the
// Helm release, cluster labels): `install remove` calls Remove, in reverse
// step order, for every step that ran. Remove deletes only what the step
// created and is idempotent.
type Remover interface {
	Remove(ctx context.Context, r *Run) error
}

// StepFunc is a Step from a function.
type StepFunc func(ctx context.Context, r *Run) error

// Run implements Step.
func (f StepFunc) Run(ctx context.Context, r *Run) error { return f(ctx, r) }

// Steps holds the step bodies by step.
type Steps map[installer.Step]Step

// Standard returns the bodies of steps 8 to 10 and the given ones (fairctl's
// steps 1 to 3, the provisioning's 4 to 7).
func Standard(others Steps) Steps {
	s := Steps{installer.StepRecord: Record{}, installer.StepEvents: Events{}, installer.StepReport: Report{}}
	for k, v := range others {
		if v != nil {
			s[k] = v
		}
	}
	return s
}

// Errors.
var (
	// ErrNotAvailable: a step, or something a step needs, that this build
	// does not provide yet.
	ErrNotAvailable = errors.New("not yet available in this build")
	// ErrStarted: a new install where the log records one already.
	ErrStarted = errors.New("the install log records an install: resume it (-resume) or remove it (install remove)")
	// ErrOpen: install remove on an open installation.
	ErrOpen = errors.New("the installation is open: install remove removes only an unfinished install (use uninstall)")
	// ErrInterrupted: Run.Interrupt stopped the install (tests: as if the
	// process were killed; the step stays running).
	ErrInterrupted = errors.New("interrupted")
)

// StepError is a step that failed.
type StepError struct {
	Step installer.Step
	Err  error
}

func (e *StepError) Error() string { return fmt.Sprintf("step %s: %v", e.Step, e.Err) }
func (e *StepError) Unwrap() error { return e.Err }

// Database connects to the platform's database as app_migrator (once step 5
// has bootstrapped the roles; the provisioning supplies it, T-18b).
type Database interface {
	Connect(ctx context.Context) (*pgx.Conn, error)
}

// DatabaseFunc is a Database from a function.
type DatabaseFunc func(ctx context.Context) (*pgx.Conn, error)

// Connect implements Database.
func (f DatabaseFunc) Connect(ctx context.Context) (*pgx.Conn, error) { return f(ctx) }

// License is what the installation's licence binds it to (design §3.9:
// the first licence brings the installation identifier).
type License struct {
	InstallationID string
	CustomerID     string
	// Verified is the licence verified offline (FileLicense), recorded
	// with the installation (install.install_license, F-014 T-21).
	Verified *license.Verified
}

// Licenses gives the install's licence, verified (F-014 T-20, T-21).
type Licenses interface {
	License(ctx context.Context) (License, error)
}

// ClusterAttester writes the attestations the cluster itself carries
// (design §3.6): node FIPS mode attested by label, a storage class's
// encryption by annotation. Writes go through the Helm SDK's client
// (T-18b); each is idempotent.
type ClusterAttester interface {
	AttestNodeFIPS(ctx context.Context, reason string) error
	AttestStorageClass(ctx context.Context, class, reason string) error
}

// Run is one install's state: the decisions, the log and recorder, the
// facts so far, and what the steps reach.
type Run struct {
	Decisions *installer.Decisions
	// Overrides named on the command line, beside the decisions'.
	Overrides []installer.Override
	Recorder  *installer.Recorder // the log and the ConfigMap
	Facts     Facts               // read from the log (ReadFacts), extended by the steps
	DB        Database            // nil until the provisioning supplies it
	License   Licenses            // the decisions' licence file (FileLicense, F-014 T-21)
	Cluster   ClusterAttester     // nil until the provisioning supplies it
	// Migrate applies the release's migrations and content over an
	// app_migrator connection in step 5 (Bootstrap); nil: the build's own
	// (shipped.Run).
	Migrate func(ctx context.Context, conn *pgx.Conn) (migrate.Result, error)
	// BreakGlassDir receives the break-glass enrollment codes (one 0600
	// file per holder), never printed or logged.
	BreakGlassDir string
	// ReportDir receives the install report (fair-install-report.json and
	// .txt).
	ReportDir string
	Out       *installer.Output // progress lines; nil for none
	Now       func() time.Time
	// Interrupt, when set (tests), is called at each point (a step's name
	// after its body ran, before it is recorded done; "database:<part>"
	// and "record:<part>" after each part of step 5's Bootstrap and of step
	// 8 committed); an error stops the install there as
	// an interruption would.
	Interrupt func(point string) error
}

func (r *Run) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Run) point(name string) error {
	if r.Interrupt == nil {
		return nil
	}
	return r.Interrupt(name)
}

func (r *Run) log() *installer.Log { return r.Recorder.Log }

func (r *Run) operator() string { return strings.TrimSpace(r.Decisions.Operator) }

func (r *Run) actor() string { return "operator:" + r.operator() }

func (r *Run) say(format string, a ...any) {
	if r.Out != nil {
		r.Out.Line(format, a...)
	}
}

// event logs an installer event on target (replayed into the trail by step
// 9 and again by step 10, so that later ones are recorded too).
func (r *Run) event(target, typ, reason string, attrs map[string]string) error {
	_, err := r.log().Event(audit.Event{Type: typ, Severity: audit.SeverityHigh, Actor: r.actor(), Target: target, Reason: reason,
		Attributes: attrs})
	return err
}

// AllOverrides is every override: the decisions', then the command line's.
func (r *Run) AllOverrides() []preflight.Override {
	var out []preflight.Override
	for _, o := range append(slices.Clone(r.Decisions.Overrides), r.Overrides...) {
		out = append(out, preflight.Override{Check: o.Check, Subject: o.Subject, Reason: o.Reason})
	}
	return out
}

// Install runs the steps from the first one not done (design §3.4). A new
// install (resume false) refuses a log that records one already. Each step
// is recorded running, then done or failed; a step without a body fails
// with ErrNotAvailable. It returns nil when every step is done.
func Install(ctx context.Context, steps Steps, r *Run, resume bool) error {
	p := r.Recorder.Progress
	started := false
	for _, s := range installer.Steps() {
		if p[s] != "" && p[s] != installer.StatePending {
			started = true
		}
	}
	next, more := p.Next()
	if !more {
		return nil
	}
	switch {
	case started && !resume:
		return ErrStarted
	case started:
		if err := r.event("install:steps", "install.resumed", "", map[string]string{"from_step": string(next)}); err != nil {
			return err
		}
		r.say("resuming at step %s", next)
	}
	for _, s := range installer.Steps() {
		if p[s] == installer.StateDone {
			continue
		}
		if err := r.Recorder.Set(ctx, s, installer.StateRunning); err != nil {
			return err
		}
		r.say("step %s: running", s)
		body := steps[s]
		var err error
		if body == nil {
			err = ErrNotAvailable
		} else {
			err = body.Run(ctx, r)
		}
		if err == nil {
			err = r.point(string(s))
		}
		if errors.Is(err, ErrInterrupted) {
			return &StepError{Step: s, Err: err} // stays running, as after a kill
		}
		if err != nil {
			if serr := r.Recorder.Set(context.WithoutCancel(ctx), s, installer.StateFailed); serr != nil {
				err = errors.Join(err, serr)
			}
			r.say("step %s: failed", s)
			return &StepError{Step: s, Err: err}
		}
		if err := r.Recorder.Set(ctx, s, installer.StateDone); err != nil {
			return err
		}
		r.say("step %s: done", s)
	}
	return nil
}

// Remove removes an unfinished install (design §3.4, AC-12): only while
// the installation is not open, only what the recorded steps created, in
// reverse step order (each step's Remover), then every step is pending
// again and the step ConfigMap is deleted. Database records (append-only)
// stay where they were written; a release record started by the install is
// finished as removed. It returns the steps it removed.
func Remove(ctx context.Context, steps Steps, r *Run) ([]installer.Step, error) {
	p := r.Recorder.Progress
	var ran []installer.Step
	for _, s := range installer.Steps() {
		if p[s] != "" && p[s] != installer.StatePending {
			ran = append(ran, s)
		}
	}
	if len(ran) == 0 {
		return nil, nil
	}
	if p[installer.StepReport] == installer.StateDone {
		return nil, ErrOpen
	}
	names := make([]string, len(ran))
	for i, s := range ran {
		names[i] = string(s)
	}
	removed := func() error {
		return r.event("install:steps", "install.removed", "", map[string]string{"steps": strings.Join(names, ",")})
	}
	// The database, when the install reached it: refuse an installation
	// that is not installing, finish the release record, record the events.
	if r.DB != nil && r.Facts.Installation != nil {
		if err := func() error {
			conn, err := r.DB.Connect(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
			var state string
			if err := conn.QueryRow(ctx, "SELECT install.state()").Scan(&state); err != nil {
				return err
			}
			if state != "installing" {
				return ErrOpen
			}
			if err := removed(); err != nil {
				return err
			}
			if _, err := conn.Exec(ctx, `SELECT install.finish_release(x.id, 'removed')
				FROM jsonb_to_recordset((SELECT install.status())->'releases') AS x(id uuid, outcome text)
				WHERE x.id = $1::uuid AND x.outcome IS NULL`, r.Facts.Installation.ReleaseID); err != nil {
				return err
			}
			return replay(ctx, conn, r)
		}(); err != nil {
			return nil, err
		}
	} else if err := removed(); err != nil {
		return nil, err
	}
	for i := len(ran) - 1; i >= 0; i-- {
		rm, ok := steps[ran[i]].(Remover)
		if !ok {
			continue
		}
		if err := rm.Remove(ctx, r); err != nil {
			return nil, &StepError{Step: ran[i], Err: err}
		}
		r.say("step %s: removed", ran[i])
	}
	if err := r.Recorder.Reset(ctx); err != nil {
		return nil, err
	}
	r.Facts = Facts{}
	return ran, nil
}

// ReadLog reads the install log at path (empty entries when it does not
// exist yet).
func ReadLog(path string) ([]installer.Entry, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the operator's install log
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return installer.ReadLog(bytes.NewReader(b))
}

// Facts are what the steps established, read back from the log.
type Facts struct {
	Decisions    *DecisionsFile
	Release      *Release
	Preflight    []preflight.Record
	Installation *Installation
	Exceptions   []Exception
	Provisioned  []Provisioned
}

// DecisionsFile is the decisions file an install began with (step 2): a
// resumed install must use the same one.
type DecisionsFile struct {
	Digest string `json:"digest"` // SHA-256 of the file
}

// Release is the verified release (step 1).
type Release struct {
	Release        string `json:"release"`
	ManifestDigest string `json:"manifest_digest"` // SHA-256 of release-manifest.json
	PackageDigest  string `json:"package_digest"`  // SHA-256 of package-manifest.json
	// ComponentDefinitionDigest is the SHA-256 of the package's
	// compliance/component-definition.json (F-014 T-29, AC-46): the
	// posture exports reference it.
	ComponentDefinitionDigest string `json:"component_definition_digest,omitempty"`
}

// Installation is the recorded installation (step 5).
type Installation struct {
	InstallationID string `json:"installation_id"`
	CustomerID     string `json:"customer_id"`
	ReleaseID      string `json:"release_id"` // the install's install.release record
}

// Exception is an override recorded as a deployment exception (step 8).
type Exception struct {
	Check   string `json:"check"`
	Subject string `json:"subject"`
	Reason  string `json:"reason"`
	ID      string `json:"id"`
}

// Provisioned is what a provisioning step created: names, never values.
type Provisioned struct {
	Step  installer.Step `json:"step"`
	Items []string       `json:"items"`
}

// Fact names.
const (
	FactDecisions    = "decisions"
	FactRelease      = "release"
	FactPreflight    = "preflight"
	FactInstallation = "installation"
	FactExceptions   = "deployment_exceptions"
	FactProvisioned  = "provisioned"
)

// ReadFacts returns the facts the entries record since the last
// install.removed event (earlier ones belong to a removed install).
func ReadFacts(entries []installer.Entry) (Facts, error) {
	start := 0
	for i, en := range entries {
		if en.Kind == installer.KindEvent && en.Event.Type == "install.removed" {
			start = i + 1
		}
	}
	var f Facts
	for _, en := range entries[start:] {
		if en.Kind != installer.KindFact {
			continue
		}
		if err := f.apply(en.Fact.Name, en.Fact.Data); err != nil {
			return f, fmt.Errorf("installrun: fact %s: %w", en.Fact.Name, err)
		}
	}
	return f, nil
}

func (f *Facts) apply(name string, data json.RawMessage) error {
	dec := func(v any) error {
		d := json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		return d.Decode(v)
	}
	switch name {
	case FactDecisions:
		var v DecisionsFile
		if err := dec(&v); err != nil {
			return err
		}
		f.Decisions = &v
	case FactRelease:
		var v Release
		if err := dec(&v); err != nil {
			return err
		}
		f.Release = &v
	case FactInstallation:
		var v Installation
		if err := dec(&v); err != nil {
			return err
		}
		f.Installation = &v
	case FactExceptions:
		var v []Exception
		if err := dec(&v); err != nil {
			return err
		}
		f.Exceptions = v
	case FactPreflight:
		var v preflight.Record
		if err := dec(&v); err != nil {
			return err
		}
		f.Preflight = slices.DeleteFunc(f.Preflight, func(p preflight.Record) bool { return p.RunID == v.RunID })
		f.Preflight = append(f.Preflight, v)
	case FactProvisioned:
		var v Provisioned
		if err := dec(&v); err != nil {
			return err
		}
		f.Provisioned = slices.DeleteFunc(f.Provisioned, func(p Provisioned) bool { return p.Step == v.Step })
		f.Provisioned = append(f.Provisioned, v)
	default:
		return errors.New("unknown fact")
	}
	return nil
}

// AddFact records a fact in the log and applies it; a fact equal to the
// one in force is not written again.
func (r *Run) AddFact(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if cur, ok := r.Facts.current(name, v); ok {
		if c, err := json.Marshal(cur); err == nil && bytes.Equal(c, b) {
			return nil
		}
	}
	if err := r.log().Fact(name, v); err != nil {
		return err
	}
	return r.Facts.apply(name, b)
}

// current is the fact in force under name that v would replace.
func (f *Facts) current(name string, v any) (any, bool) {
	switch name {
	case FactDecisions:
		return f.Decisions, f.Decisions != nil
	case FactRelease:
		return f.Release, f.Release != nil
	case FactInstallation:
		return f.Installation, f.Installation != nil
	case FactExceptions:
		return f.Exceptions, f.Exceptions != nil
	case FactPreflight:
		if rec, ok := v.(*preflight.Record); ok {
			for _, p := range f.Preflight {
				if p.RunID == rec.RunID {
					return &p, true
				}
			}
		}
	case FactProvisioned:
		if pv, ok := v.(Provisioned); ok {
			for _, p := range f.Provisioned {
				if p.Step == pv.Step {
					return p, true
				}
			}
		}
	}
	return nil, false
}

// RecordRelease records the verified release (step 1).
func (r *Run) RecordRelease(rel Release) error { return r.AddFact(FactRelease, rel) }

// ErrDecisionsChanged refuses a resumed install with another decisions file.
var ErrDecisionsChanged = errors.New("the decisions file is not the one the install began with: resume with that file, or remove the install")

// RecordDecisionsFile records the decisions file's digest (step 2); a
// resumed install with another file is refused.
func (r *Run) RecordDecisionsFile(digest string) error {
	if r.Facts.Decisions != nil && r.Facts.Decisions.Digest != digest {
		return ErrDecisionsChanged
	}
	return r.AddFact(FactDecisions, DecisionsFile{Digest: digest})
}

// RecordProvisioned records what a provisioning step created (T-18b):
// names only (a bucket, a stream, a store entry's path), never a value.
func (r *Run) RecordProvisioned(step installer.Step, items []string) error {
	for _, it := range items {
		if installer.LooksSecret(it) {
			return fmt.Errorf("installrun: a provisioned item of %s looks secret", step)
		}
	}
	return r.AddFact(FactProvisioned, Provisioned{Step: step, Items: slices.Clone(items)})
}

// RecordPreflight records a preflight run (step 3): its record (the report,
// run id and digest) as a fact, and the events install.preflight_run and
// install.preflight_override (one per override named) for the trail. A run
// that refused is recorded too; the step then fails.
func (r *Run) RecordPreflight(rep *preflight.Report) (*preflight.Record, error) {
	id, err := preflight.NewRunID()
	if err != nil {
		return nil, err
	}
	rec, err := rep.Record(id)
	if err != nil {
		return nil, err
	}
	if err := r.AddFact(FactPreflight, rec); err != nil {
		return nil, err
	}
	if err := r.event("preflight_run:"+rec.RunID, "install.preflight_run", "", map[string]string{"run_id": rec.RunID,
		"release": rec.Release, "purpose": rec.Purpose, "result": rec.Result, "digest": rec.Digest}); err != nil {
		return nil, err
	}
	for _, o := range rep.Overrides {
		if err := r.event("preflight_run:"+rec.RunID, "install.preflight_override", o.Reason, map[string]string{"run_id": rec.RunID,
			"check_id": o.Check, "subject": o.Subject, "applied": fmt.Sprint(o.Applied)}); err != nil {
			return nil, err
		}
	}
	return rec, nil
}
