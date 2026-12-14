package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/installrun"
	"github.com/rformer/fair-app/internal/preflight"
)

// Provisioning is what install steps 4 to 7 bring (F-014 T-18b): their
// bodies (credentials, database, provision, chart), the database as
// app_migrator for steps 8 to 10, the cluster writes (the step ConfigMap,
// the attestation labels and annotations).
type Provisioning struct {
	Steps      installrun.Steps
	DB         installrun.Database
	Cluster    installrun.ClusterAttester
	ConfigMaps installer.ConfigMaps
	// Close ends the provisioning's hold on the cluster when the command
	// ends (F-014 T-18c: the bundled OpenBao's root token revoked); nil
	// for none.
	Close func(context.Context) error
}

// provision returns the provisioning for an install. Until T-18b fills it
// the install stops at step 4 (exit 2, not available), resumable.
var provision = func(*env, *installer.Decisions, kubeFlags) (Provisioning, error) { return Provisioning{}, nil }

// kubeFlags are the cluster flags' values.
type kubeFlags struct {
	kubeconfig, context string
	pkg, key            string // install: the package and the pinned key (the provisioning renders its chart, T-18b)
}

// installOutput is `fairctl install -output json`
// (docs/formats/fairctl-install.schema.json).
type installOutput struct {
	Command string                    `json:"command"`
	OK      bool                      `json:"ok"`
	Steps   map[string]string         `json:"steps"`
	Report  *installrun.InstallReport `json:"report"`
}

// installRemoveOutput is `fairctl install remove -output json`
// (docs/formats/fairctl-install-remove.schema.json).
type installRemoveOutput struct {
	Command string   `json:"command"`
	OK      bool     `json:"ok"`
	Removed []string `json:"removed"`
}

func installFlags(fs *flag.FlagSet) (keyFile, logFile *string, resume *bool, overrides *multi) {
	clusterFlags(fs)
	decisionsFlag(fs)
	pkgFlag(fs)
	keyFile = fs.String("key", "", "the pinned release public key (PEM), obtained apart from the package")
	fs.Bool("interactive", false, "ask for each decision")
	overrides = &multi{}
	fs.Var(overrides, "override", "proceed past a failed check: CHECK:SUBJECT=REASON (repeatable; never the hard floor)")
	resume = fs.Bool("resume", false, "continue from the first step not done")
	logFile = fs.String("log", installer.LogFile, "the install log")
	return
}

// parseOverride reads CHECK:SUBJECT=REASON.
func parseOverride(s string) (installer.Override, error) {
	head, reason, ok := strings.Cut(s, "=")
	check, subject, ok2 := strings.Cut(head, ":")
	if !ok || !ok2 || strings.TrimSpace(check) == "" || strings.TrimSpace(subject) == "" || strings.TrimSpace(reason) == "" {
		return installer.Override{}, fmt.Errorf("-override %q: want CHECK:SUBJECT=REASON", s)
	}
	return installer.Override{Check: strings.TrimSpace(check), Subject: strings.TrimSpace(subject), Reason: strings.TrimSpace(reason)}, nil
}

// installCmd runs `fairctl install` (design §3.4, AC-08 to AC-14; T-18a):
// the ten steps in order, recorded in the install log (and the fair-install
// ConfigMap once the cluster is written to), resuming with -resume from the
// first step not done. Steps 1 to 3 are here; 4 to 7 come from the
// provisioning (T-18b); 8 to 10 are internal/installrun's.
func installCmd(e *env, args []string) int {
	const name = "install"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	o := outputFlags(fs)
	keyFile, logFile, resume, rawOverrides := installFlags(fs)
	out, code, ok := parse(e, name, fs, o, args)
	if !ok {
		return code
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	usage := "usage: fairctl install " + argsOf(name)
	if !set["package"] {
		return out.Fail(name, exitUsage, installer.CodeUsage, "-package is required\n"+usage)
	}
	if set["decisions"] == set["interactive"] {
		return out.Fail(name, exitUsage, installer.CodeUsage, "one of -decisions, -interactive is required\n"+usage)
	}
	if fs.NArg() != 0 {
		return out.Fail(name, exitUsage, installer.CodeUsage, usage)
	}
	if set["interactive"] {
		return out.Fail(name, exitUsage, installer.CodeNotAvailable, "install -interactive is not yet available in this build; use -decisions")
	}
	decisionsPath := fs.Lookup("decisions").Value.String()
	d, code, ok := loadDecisions(out, name, decisionsPath)
	if !ok {
		return code
	}
	if *keyFile == "" {
		return out.Fail(name, exitUsage, installer.CodeUsage, "-key is required\n"+usage)
	}
	var overrides []installer.Override
	for _, s := range *rawOverrides {
		ov, err := parseOverride(s)
		if err != nil {
			return out.Fail(name, exitUsage, installer.CodeUsage, err.Error())
		}
		overrides = append(overrides, ov)
	}
	raw, err := os.ReadFile(decisionsPath) // #nosec G304 -- the operator's decisions file, read and checked above
	if err != nil {
		return out.Fail(name, exitUsage, installer.CodeInvalidDecisions, "decisions: "+err.Error())
	}
	sum := sha256.Sum256(raw)
	kf := kubeFlags{kubeconfig: fs.Lookup("kubeconfig").Value.String(), context: fs.Lookup("context").Value.String(),
		pkg: fs.Lookup("package").Value.String(), key: *keyFile}
	prov, err := provision(e, d, kf)
	if err != nil {
		return out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, err.Error())
	}
	r, lg, err := openRun(out, *logFile, d, prov)
	if err != nil {
		return out.Fail(name, exitUsage, installer.CodeUsage, err.Error())
	}
	defer func() { _ = lg.Close() }()
	r.Overrides = overrides

	pkg := fs.Lookup("package").Value.String()
	ko := kubeOptions(e, fs)
	var v *verified
	verifyOnce := func() (*verified, error) {
		if v != nil {
			return v, nil
		}
		got, err := verifyPackage(pkg, *keyFile)
		if err != nil {
			return nil, err
		}
		if rel := r.Facts.Release; rel != nil && rel.ManifestDigest != got.manifestDigest {
			return nil, failed(exitUsage, installer.CodeUsage, "the package is not the release the install began with ("+rel.Release+")")
		}
		v = got
		return v, nil
	}
	steps := installrun.Standard(prov.Steps)
	steps[installer.StepVerify] = installrun.StepFunc(func(_ context.Context, r *installrun.Run) error {
		got, err := verifyOnce()
		if err != nil {
			return err
		}
		out.Fact("release", got.manifest.Release)
		return r.RecordRelease(installrun.Release{Release: got.manifest.Release, ManifestDigest: got.manifestDigest, PackageDigest: got.packageDigest,
			ComponentDefinitionDigest: got.componentDefinitionDigest})
	})
	steps[installer.StepDecisions] = installrun.StepFunc(func(ctx context.Context, r *installrun.Run) error {
		if err := r.RecordDecisionsFile(hex.EncodeToString(sum[:])); err != nil {
			return err
		}
		// F-014 T-21: the licence, verified offline against the mode before
		// anything is created (and again where it is recorded).
		lic, err := r.VerifyLicense(ctx)
		if err != nil {
			return failed(exitRefused, installer.CodeRefused, err.Error())
		}
		out.Fact("license", lic.Verified.License.LicenseID+" (installation "+lic.InstallationID+")")
		return nil
	})
	steps[installer.StepPreflight] = installrun.StepFunc(func(ctx context.Context, r *installrun.Run) error {
		got, err := verifyOnce()
		if err != nil {
			return err
		}
		rep, err := runPreflight(ctx, d, got, ko, preflight.PurposeInstall, d.Mode, r.AllOverrides(), nil)
		if err != nil {
			return err
		}
		rec, err := r.RecordPreflight(rep)
		if err != nil {
			return err
		}
		if !out.JSON {
			writePreflight(out, rep, rec)
		}
		if rep.Result == preflight.Refused {
			return failed(exitRefused, installer.CodeRefused, "preflight refused the install (run "+rec.RunID+")")
		}
		return nil
	})
	// The decisions file must be the one the install began with.
	if r.Facts.Decisions != nil && r.Facts.Decisions.Digest != hex.EncodeToString(sum[:]) {
		return out.Fail(name, exitUsage, installer.CodeUsage, installrun.ErrDecisionsChanged.Error())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = installrun.Install(ctx, steps, r, *resume)
	if prov.Close != nil {
		if cerr := prov.Close(context.WithoutCancel(ctx)); cerr != nil {
			out.Fact("warning", "ending the provisioning: "+cerr.Error())
		}
	}
	if err != nil {
		return installFailure(ctx, out, name, r, err)
	}
	b, err := os.ReadFile(filepath.Join(r.ReportDir, installrun.ReportJSON)) // #nosec G304 -- the report this install wrote
	var rep installrun.InstallReport
	if err == nil {
		err = json.Unmarshal(b, &rep)
	}
	if err != nil {
		return out.Fail(name, exitRefused, installer.CodeRefused, "the install report: "+err.Error())
	}
	if out.JSON {
		_ = out.Document(installOutput{Command: name, OK: true, Steps: installer.ConfigMapData(r.Recorder.Progress), Report: &rep})
		return exitOK
	}
	text, err := os.ReadFile(filepath.Join(r.ReportDir, installrun.ReportText)) // #nosec G304 -- the report this install wrote
	if err == nil {
		for _, l := range strings.Split(strings.TrimRight(string(text), "\n"), "\n") {
			out.Line("%s", l)
		}
	}
	out.Fact("report", filepath.Join(r.ReportDir, installrun.ReportJSON))
	return exitOK
}

// openRun opens the install log and reads the progress and facts it
// records.
func openRun(out *installer.Output, logFile string, d *installer.Decisions, prov Provisioning) (*installrun.Run, *installer.Log, error) {
	entries, err := installrun.ReadLog(logFile)
	if err != nil {
		return nil, nil, err
	}
	facts, err := installrun.ReadFacts(entries)
	if err != nil {
		return nil, nil, err
	}
	lg, err := installer.OpenLog(logFile)
	if err != nil {
		return nil, nil, err
	}
	dir := filepath.Dir(logFile)
	var progressOut *installer.Output
	if !out.JSON {
		progressOut = out
	}
	v, err := licenseVerifier()
	if err != nil {
		_ = lg.Close()
		return nil, nil, err
	}
	lic := installrun.FileLicense{Path: d.Path(d.LicenseFile), Mode: d.Mode, Verifier: v}
	return &installrun.Run{Decisions: d, Recorder: installer.NewRecorder(lg, prov.ConfigMaps, installer.ProgressOf(entries)), Facts: facts,
		DB: prov.DB, License: lic, Cluster: prov.Cluster, BreakGlassDir: filepath.Join(dir, "fair-breakglass-codes"), ReportDir: dir,
		Out: progressOut}, lg, nil
}

// installFailure reports a failed or stopped install with the steps done.
func installFailure(ctx context.Context, out *installer.Output, name string, r *installrun.Run, err error) int {
	var done []string
	for _, s := range installer.Steps() {
		if r.Recorder.Progress[s] == installer.StateDone {
			done = append(done, string(s))
		}
	}
	steps := "none"
	if len(done) > 0 {
		steps = strings.Join(done, ", ")
	}
	resumable := fmt.Sprintf(" (steps done: %s; resume with -resume, or remove with install remove)", steps)
	var f *failure
	switch {
	case errors.Is(err, installrun.ErrStarted):
		return out.Fail(name, exitUsage, installer.CodeUsage, err.Error())
	case ctx.Err() != nil:
		return out.Fail(name, installer.ExitInterrupted, installer.CodeInterrupted, "interrupted"+resumable)
	case errors.Is(err, installrun.ErrNotAvailable):
		return out.Fail(name, exitUsage, installer.CodeNotAvailable, err.Error()+resumable)
	case errors.As(err, &f):
		f2 := *f
		f2.msg += resumable
		return report(out, name, &f2)
	}
	return out.Fail(name, exitRefused, installer.CodeRefused, err.Error()+resumable)
}

// installRemoveCmd runs `fairctl install remove` (design §3.4, AC-12;
// T-18a): it removes what the recorded steps of an unfinished install
// created, in reverse order, only while the installation is not open.
func installRemoveCmd(e *env, args []string) int {
	const name = "install remove"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	o := outputFlags(fs)
	clusterFlags(fs)
	logFile := fs.String("log", installer.LogFile, "the install log")
	decisionsFlag(fs)
	out, code, ok := parse(e, name, fs, o, args)
	if !ok {
		return code
	}
	if fs.NArg() != 0 {
		return out.Fail(name, exitUsage, installer.CodeUsage, "usage: fairctl install remove "+argsOf(name))
	}
	if _, err := os.Stat(*logFile); err != nil {
		return out.Fail(name, exitUsage, installer.CodeUsage, "no install log at "+*logFile+": nothing to remove")
	}
	d := &installer.Decisions{}
	if p := fs.Lookup("decisions").Value.String(); p != "" {
		if d, code, ok = loadDecisions(out, name, p); !ok {
			return code
		}
	}
	kf := kubeFlags{kubeconfig: fs.Lookup("kubeconfig").Value.String(), context: fs.Lookup("context").Value.String()}
	prov, err := provision(e, d, kf)
	if err != nil {
		return out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, err.Error())
	}
	r, lg, err := openRun(out, *logFile, d, prov)
	if err != nil {
		return out.Fail(name, exitUsage, installer.CodeUsage, err.Error())
	}
	defer func() { _ = lg.Close() }()
	if strings.TrimSpace(d.Operator) == "" {
		d.Operator = operatorFromLog(*logFile)
	}
	if strings.TrimSpace(d.Operator) == "" {
		return out.Fail(name, exitUsage, installer.CodeUsage, "name the decisions file (-decisions) to record who removes the install")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	removed, err := installrun.Remove(ctx, installrun.Standard(prov.Steps), r)
	switch {
	case errors.Is(err, installrun.ErrOpen):
		return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
	case err != nil:
		return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
	}
	names := make([]string, 0, len(removed))
	for _, s := range removed {
		names = append(names, string(s))
	}
	if out.JSON {
		_ = out.Document(installRemoveOutput{Command: name, OK: true, Removed: names})
		return exitOK
	}
	if len(names) == 0 {
		out.Line("nothing to remove: no step of an install is recorded")
		return exitOK
	}
	out.Fact("removed", strings.Join(names, ", "))
	return exitOK
}

// operatorFromLog is the operator of the log's last installer event.
func operatorFromLog(path string) string {
	entries, err := installrun.ReadLog(path)
	if err != nil {
		return ""
	}
	for i := len(entries) - 1; i >= 0; i-- {
		if en := entries[i]; en.Kind == installer.KindEvent {
			return strings.TrimPrefix(en.Event.Actor, "operator:")
		}
	}
	return ""
}
