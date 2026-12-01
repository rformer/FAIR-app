package installrun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/preflight"
)

// The install report (design §3.4, AC-13; docs/formats/fair-install-report-v1.md).
const (
	ReportFormat = "fair.install-report.v1"
	ReportJSON   = "fair-install-report.json"
	ReportText   = "fair-install-report.txt"
	// AttestedNotVerified marks a fact the administrator attested rather
	// than the cluster showed (AC-09).
	AttestedNotVerified = "attested, not verified"
	// Decided marks a decision.
	Decided = "decided"
)

// InstallReport is fair.install-report.v1: the release, every decision and
// attestation, every preflight run and override, what was provisioned and
// the steps' timings. Built from the decisions and the install log only, so
// that building it again gives the same report (a resumed step 10).
type InstallReport struct {
	Format         string              `json:"format"`
	Release        string              `json:"release"`
	ManifestDigest string              `json:"manifest_digest"`
	PackageDigest  string              `json:"package_digest,omitempty"`
	InstallationID string              `json:"installation_id"`
	CustomerID     string              `json:"customer_id"`
	Mode           string              `json:"mode"`
	Profile        string              `json:"profile"`
	Operator       string              `json:"operator"`
	Started        string              `json:"started"`
	Finished       string              `json:"finished"`
	Decisions      []ReportDecision    `json:"decisions"`
	Preflight      []ReportPreflight   `json:"preflight"`
	Overrides      []ReportOverride    `json:"overrides"`
	Provisioned    []Provisioned       `json:"provisioned"`
	Steps          []ReportStep        `json:"steps"`
	Attestations   []ReportAttestation `json:"attestations"`
}

// ReportDecision is one recorded decision.
type ReportDecision struct {
	Key      string          `json:"key"`
	Value    json.RawMessage `json:"value"`
	Attested bool            `json:"attested"`
	Status   string          `json:"status"` // decided, or attested, not verified
	Reason   string          `json:"reason,omitempty"`
}

// ReportAttestation is an attested fact: shown as attested, not verified.
type ReportAttestation struct {
	Key    string `json:"key"`
	Reason string `json:"reason"`
	Status string `json:"status"`
}

// ReportPreflight is one preflight run.
type ReportPreflight struct {
	RunID       string          `json:"run_id"`
	Purpose     string          `json:"purpose"`
	Result      string          `json:"result"`
	Digest      string          `json:"digest"`
	Started     string          `json:"started"`
	Finished    string          `json:"finished"`
	Failures    []ReportFinding `json:"failures"`
	NotAssessed []ReportFinding `json:"not_assessed"`
}

// ReportFinding is a failed or not-assessed finding.
type ReportFinding struct {
	Check      string `json:"check"`
	Subject    string `json:"subject"`
	Severity   string `json:"severity"`
	HardFloor  bool   `json:"hard_floor"`
	Overridden bool   `json:"overridden"`
	Note       string `json:"note,omitempty"`
}

// ReportOverride is an override named for the install.
type ReportOverride struct {
	Check               string `json:"check"`
	Subject             string `json:"subject"`
	Reason              string `json:"reason"`
	Applied             bool   `json:"applied"`
	Refusal             string `json:"refusal,omitempty"`
	DeploymentException string `json:"deployment_exception,omitempty"`
}

// ReportStep is a step's timing.
type ReportStep struct {
	Step     installer.Step `json:"step"`
	Started  string         `json:"started,omitempty"`
	Finished string         `json:"finished,omitempty"`
	Seconds  int64          `json:"seconds"`
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// BuildReport builds the install report from the run's decisions and facts
// and the log's step entries (since the last removal).
func BuildReport(r *Run, entries []installer.Entry) (*InstallReport, error) {
	f := r.Facts
	if f.Release == nil || f.Installation == nil {
		return nil, errors.New("installrun: the report needs the verified release and the recorded installation")
	}
	d := r.Decisions
	rep := &InstallReport{Format: ReportFormat, Release: f.Release.Release, ManifestDigest: f.Release.ManifestDigest,
		PackageDigest: f.Release.PackageDigest, InstallationID: f.Installation.InstallationID, CustomerID: f.Installation.CustomerID,
		Mode: d.Mode, Profile: d.Profile, Operator: strings.TrimSpace(d.Operator),
		Decisions: []ReportDecision{}, Preflight: []ReportPreflight{}, Overrides: []ReportOverride{}, Provisioned: []Provisioned{},
		Steps: []ReportStep{}, Attestations: []ReportAttestation{}}
	for _, dc := range Decisions(d) {
		v, err := json.Marshal(dc.Value)
		if err != nil {
			return nil, err
		}
		st := Decided
		if dc.Attested {
			st = AttestedNotVerified
			rep.Attestations = append(rep.Attestations, ReportAttestation{Key: dc.Key, Reason: dc.Reason, Status: st})
		}
		rep.Decisions = append(rep.Decisions, ReportDecision{Key: dc.Key, Value: v, Attested: dc.Attested, Status: st, Reason: dc.Reason})
	}
	exc := map[[2]string]string{}
	for _, e := range f.Exceptions {
		exc[[2]string{e.Check, e.Subject}] = e.ID
	}
	for i, p := range f.Preflight {
		var pr preflight.Report
		if err := json.Unmarshal(p.Report, &pr); err != nil {
			return nil, fmt.Errorf("installrun: preflight run %s: %w", p.RunID, err)
		}
		rp := ReportPreflight{RunID: p.RunID, Purpose: p.Purpose, Result: p.Result, Digest: p.Digest, Started: stamp(p.Started),
			Finished: stamp(p.Finished), Failures: []ReportFinding{}, NotAssessed: []ReportFinding{}}
		for _, c := range pr.Checks {
			if c.Result == preflight.ResultError {
				rp.Failures = append(rp.Failures, ReportFinding{Check: c.ID, Note: "could not run: " + c.Error})
			}
			for _, fd := range c.Findings {
				rf := ReportFinding{Check: c.ID, Subject: fd.Subject, Severity: fd.Severity, HardFloor: fd.HardFloor, Overridden: fd.Overridden}
				if fd.NotAssessed {
					rf.Note = fd.NotAssessedReason
					rp.NotAssessed = append(rp.NotAssessed, rf)
				} else {
					rp.Failures = append(rp.Failures, rf)
				}
			}
		}
		rep.Preflight = append(rep.Preflight, rp)
		if i == len(f.Preflight)-1 {
			for _, o := range pr.Overrides {
				ro := ReportOverride{Check: o.Check, Subject: o.Subject, Reason: o.Reason, Applied: o.Applied, Refusal: o.Refusal}
				if o.Applied {
					ro.DeploymentException = exc[[2]string{o.Check, o.Subject}]
				}
				rep.Overrides = append(rep.Overrides, ro)
			}
		}
	}
	rep.Provisioned = append(rep.Provisioned, f.Provisioned...)
	// Timings: each step's first start and last completion since the last
	// removal; the report's own start is the install's finish.
	start := 0
	for i, en := range entries {
		if en.Kind == installer.KindEvent && en.Event.Type == "install.removed" {
			start = i + 1
		}
	}
	first, done := map[installer.Step]time.Time{}, map[installer.Step]time.Time{}
	for _, en := range entries[start:] {
		if en.Kind != installer.KindStep {
			continue
		}
		switch en.State {
		case installer.StateRunning:
			if _, ok := first[en.Step]; !ok {
				first[en.Step] = en.Time
			}
		case installer.StateDone:
			done[en.Step] = en.Time
		}
	}
	for _, s := range installer.Steps() {
		rs := ReportStep{Step: s, Started: stamp(first[s])}
		if s != installer.StepReport {
			rs.Finished = stamp(done[s])
			if !first[s].IsZero() && !done[s].IsZero() {
				rs.Seconds = int64(done[s].Sub(first[s]).Round(time.Second) / time.Second)
			}
		}
		rep.Steps = append(rep.Steps, rs)
	}
	rep.Started, rep.Finished = stamp(first[installer.StepVerify]), stamp(first[installer.StepReport])
	return rep, nil
}

// JSON is the report as recorded (compact; install.record_report keeps it
// as jsonb).
func (rep *InstallReport) JSON() ([]byte, error) { return json.Marshal(rep) }

// Text is the report as plain lines, one fact per line.
func (rep *InstallReport) Text() string {
	var b strings.Builder
	line := func(format string, a ...any) {
		fmt.Fprintf(&b, "%s\n", installer.Printable(fmt.Sprintf(format, a...)))
	}
	line("install report (%s)", rep.Format)
	line("release: %s", rep.Release)
	line("release manifest digest: %s", rep.ManifestDigest)
	if rep.PackageDigest != "" {
		line("package digest: %s", rep.PackageDigest)
	}
	line("installation: %s (customer %s)", rep.InstallationID, rep.CustomerID)
	line("mode: %s", rep.Mode)
	line("profile: %s", rep.Profile)
	line("operator: %s", rep.Operator)
	line("started: %s", rep.Started)
	line("finished: %s", rep.Finished)
	for _, d := range rep.Decisions {
		if d.Attested {
			line("decision %s: %s (%s: %s)", d.Key, d.Value, d.Status, d.Reason)
		} else {
			line("decision %s: %s", d.Key, d.Value)
		}
	}
	for _, a := range rep.Attestations {
		line("attestation %s: %s (%s)", a.Key, a.Reason, a.Status)
	}
	for _, p := range rep.Preflight {
		line("preflight run %s (%s): %s, digest %s, %s to %s", p.RunID, p.Purpose, p.Result, p.Digest, p.Started, p.Finished)
		for _, f := range p.Failures {
			mark := ""
			switch {
			case f.Note != "":
				mark = " " + f.Note
			case f.HardFloor:
				mark = " (hard floor)"
			case f.Overridden:
				mark = " (overridden)"
			}
			line("  failed: %s %s [%s]%s", f.Check, f.Subject, f.Severity, mark)
		}
		for _, f := range p.NotAssessed {
			line("  not assessed: %s %s [%s]: %s", f.Check, f.Subject, f.Severity, f.Note)
		}
	}
	for _, o := range rep.Overrides {
		if o.Applied {
			line("override %s %s: applied (%s); deployment exception %s", o.Check, o.Subject, o.Reason, o.DeploymentException)
		} else {
			line("override %s %s: not applied: %s", o.Check, o.Subject, o.Refusal)
		}
	}
	for _, p := range rep.Provisioned {
		line("provisioned by %s: %s", p.Step, strings.Join(p.Items, ", "))
	}
	for _, s := range rep.Steps {
		if s.Finished != "" {
			line("step %s: %s to %s (%d s)", s.Step, s.Started, s.Finished, s.Seconds)
		} else {
			line("step %s: started %s", s.Step, s.Started)
		}
	}
	return b.String()
}

// Report is step 10: the log's events replayed once more (so that those
// logged after step 9 are recorded too), the install report written as
// JSON and text in ReportDir and recorded with the release finished and the
// installation open (install.complete, which emits install.completed and
// publishes the state change). The same report again records nothing new.
type Report struct{}

// Run implements Step.
func (Report) Run(ctx context.Context, r *Run) error {
	if r.DB == nil {
		return fmt.Errorf("the database connection (provisioning): %w", ErrNotAvailable)
	}
	conn, err := r.DB.Connect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	if err := replay(ctx, conn, r); err != nil {
		return err
	}
	entries, err := ReadLog(r.log().Path())
	if err != nil {
		return err
	}
	rep, err := BuildReport(r, entries)
	if err != nil {
		return err
	}
	js, err := rep.JSON()
	if err != nil {
		return err
	}
	text := rep.Text()
	if installer.LooksSecret(string(js)) || installer.LooksSecret(text) {
		return errors.New("installrun: the install report holds a value that looks secret")
	}
	if r.ReportDir != "" {
		pretty, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(r.ReportDir, ReportJSON), append(pretty, '\n'), 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(r.ReportDir, ReportText), []byte(text), 0o600); err != nil {
			return err
		}
	}
	var recorded bool
	if err := conn.QueryRow(ctx, "SELECT install.complete($1, $2, $3, $4)", r.Facts.Installation.ReleaseID, string(js), text, r.operator()).
		Scan(&recorded); err != nil {
		return err
	}
	if recorded {
		r.say("install report recorded; the installation is open")
	}
	return nil
}
