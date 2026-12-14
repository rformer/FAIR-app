package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/backuprun"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/posture"
	"github.com/rformer/fair-app/internal/preflight"
	provisionpkg "github.com/rformer/fair-app/internal/provision"
	"github.com/rformer/fair-app/internal/upgrade"
)

// F-014 T-28 (AC-29 to AC-34; design §3.10): `fairctl upgrade` and
// `fairctl rollback`. The operator runs the new release's fairctl: its
// migrations and release content are the ones it was built with, so the
// package must be its own release (verified with the pinned key).

// upgradeOutput is `fairctl upgrade -output json`
// (docs/formats/fairctl-upgrade.schema.json).
type upgradeOutput struct {
	Command string          `json:"command"`
	OK      bool            `json:"ok"`
	Report  *upgrade.Report `json:"report"`
	// Preflight is the new release's preflight report (when it ran);
	// Error is set when the preflight refused (ok false, exit 1), so that
	// the findings to fix or override come with the refusal.
	Preflight *preflight.Report    `json:"preflight,omitempty"`
	Error     *installer.ErrorBody `json:"error,omitempty"`
}

// rollbackOutput is `fairctl rollback -output json`
// (docs/formats/fairctl-rollback.schema.json).
type rollbackOutput struct {
	Command   string `json:"command"`
	OK        bool   `json:"ok"`
	ReleaseID string `json:"release_id"`
	From      string `json:"from"`
	To        string `json:"to"`
}

// upgradeDeps opens what an upgrade reaches (tests replace it): the
// provisioning environment over the verified package, and the database as
// app_migrator.
var upgradeDeps = func(ctx context.Context, d *installer.Decisions, kf kubeFlags) (*provisionpkg.Env, *pgx.Conn, error) {
	h := provisionpkg.NewHelm(kf.kubeconfig, kf.context)
	cfg, err := h.Getter.ToRESTConfig()
	if err != nil {
		return nil, nil, fmt.Errorf("the cluster is unreachable: %w", err)
	}
	k, err := provisionpkg.NewKube(cfg)
	if err != nil {
		return nil, nil, err
	}
	p := &installProvisioning{d: d, kf: kf, kube: k, helm: h}
	e, err := p.env(nil)
	if err != nil {
		return nil, nil, err
	}
	conn, err := e.MigratorConn(ctx)
	if err != nil {
		_ = e.Close(context.WithoutCancel(ctx))
		return nil, nil, fmt.Errorf("the database: %w", err)
	}
	return e, conn, nil
}

// upgradePlatform is upgrade.Platform over the provisioning environment.
type upgradePlatform struct {
	e         *provisionpkg.Env
	d         *installer.Decisions
	overrides []preflight.Override
	decisions string // the decisions file's path (the backup's configuration)
	pkg       string
}

func (p *upgradePlatform) KeepPrevious(ctx context.Context) error {
	return p.e.KeepPreviousManifest(ctx)
}

func (p *upgradePlatform) TakeBackup(ctx context.Context) (string, error) {
	s, err := p.e.BackupSources(ctx, false)
	if err != nil {
		return "", err
	}
	defer func() { _ = s.DB.Close(context.WithoutCancel(ctx)) }()
	j := backuprun.Job{DB: s.DB, Destination: s.Bucket, Stores: s.Stores, BackupKey: s.BackupKey, Signer: s.Signer,
		Actor: operatorActor(p.d), Origin: backuprun.OriginManual, Files: map[string][]byte{}, Release: version}
	if s.BaseBackup != nil {
		j.PG, j.BaseBackup = s.Bucket, s.BaseBackup
	}
	if raw, err := os.ReadFile(p.decisions); err == nil { // #nosec G304 -- the operator's decisions file
		j.Files["decisions"] = raw
	}
	if raw, err := os.ReadFile(filepath.Join(p.pkg, preflight.PlatformsFile)); err == nil { // #nosec G304 -- the verified package
		j.Files["platforms"] = raw
	}
	r, err := backuprun.Run(ctx, j)
	if err != nil {
		return "", err
	}
	return r.SetID, nil
}

func (p *upgradePlatform) Keys(ctx context.Context) error {
	_, err := p.e.Credentials(ctx)
	return err
}

func (p *upgradePlatform) Roles(ctx context.Context) error     { return p.e.Database(ctx) }
func (p *upgradePlatform) Provision(ctx context.Context) error { return p.e.Provision(ctx) }

func (p *upgradePlatform) Chart(ctx context.Context) error {
	p.e.HookDecisions = preflight.InstallDecisionsOf(p.d, p.overrides)
	return p.e.Chart(ctx)
}

// upgradeCmd runs `fairctl upgrade` (design §3.10): verify the package,
// check (window, downgrade, preflight, entitlement, backup, deployment
// exceptions, scanner consent), show the crossed releases' notes, the
// plan and the expected interruption; with -plan stop there; else take a
// backup when none is fresh and apply. Exit 0 done, 1 refused or failed (a
// failed upgrade leaves a runnable release: fairctl rollback), 2 usage,
// 4 unreachable.
func upgradeCmd(e *env, args []string) int {
	const name = "upgrade"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	o := outputFlags(fs)
	clusterFlags(fs)
	decisionsFlag(fs)
	pkgFlag(fs)
	keyFile := fs.String("key", "", "the pinned release public key (PEM), obtained apart from the package")
	overrides := &multi{}
	fs.Var(overrides, "override", "proceed past a failed check: CHECK:SUBJECT=REASON (repeatable; never the hard floor)")
	planOnly := fs.Bool("plan", false, "check and show what the upgrade would do, changing nothing")
	takeBackup := fs.Bool("take-backup", true, "take a backup when none was verified within 24 hours (false: refuse instead)")
	out, code, ok := parse(e, name, fs, o, args)
	if !ok {
		return code
	}
	usage := "usage: fairctl upgrade " + argsOf(name)
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	for _, r := range []string{"package", "decisions", "key"} {
		if !set[r] {
			return out.Fail(name, exitUsage, installer.CodeUsage, "-"+r+" is required\n"+usage)
		}
	}
	if fs.NArg() != 0 {
		return out.Fail(name, exitUsage, installer.CodeUsage, usage)
	}
	decisionsPath := fs.Lookup("decisions").Value.String()
	d, code, ok := loadDecisions(out, name, decisionsPath)
	if !ok {
		return code
	}
	var ovs []preflight.Override
	for _, o := range d.Overrides {
		ovs = append(ovs, preflight.Override{Check: o.Check, Subject: o.Subject, Reason: o.Reason})
	}
	for _, s := range *overrides {
		ov, err := parseOverride(s)
		if err != nil {
			return out.Fail(name, exitUsage, installer.CodeUsage, err.Error())
		}
		ovs = append(ovs, preflight.Override{Check: ov.Check, Subject: ov.Subject, Reason: ov.Reason})
	}
	pkg := fs.Lookup("package").Value.String()
	v, err := verifyPackage(pkg, *keyFile)
	if err != nil {
		return report(out, name, err)
	}
	if v.pkg == nil {
		return out.Fail(name, exitRefused, installer.CodeRefused, "the package has no package manifest")
	}
	if version != "dev" && version != v.manifest.Release {
		return out.Fail(name, exitUsage, installer.CodeUsage,
			fmt.Sprintf("this fairctl is %s; upgrade with the fairctl of the package's release %s (its tools/)", version, v.manifest.Release))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	kf := kubeFlags{kubeconfig: fs.Lookup("kubeconfig").Value.String(), context: fs.Lookup("context").Value.String(), pkg: pkg, key: *keyFile}
	pe, conn, err := upgradeDeps(ctx, d, kf)
	if err != nil {
		return out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, err.Error())
	}
	defer func() {
		_ = conn.Close(context.WithoutCancel(ctx))
		_ = pe.Close(context.WithoutCancel(ctx))
	}()
	if !out.JSON {
		pe.Out = out
	}
	digest, err := posture.CurrentAccessDigest()
	if err != nil {
		return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
	}
	db := &upgrade.PG{Conn: conn, Operator: d.Operator}
	ko := kubeOptions(e, fs)
	var pre *preflight.Report
	opts := upgrade.Options{
		Target: upgrade.Target{Release: upgrade.Release{Release: v.manifest.Release, ManifestDigest: v.manifestDigest, PackageDigest: v.packageDigest,
			ComponentDefinitionDigest: v.componentDefinitionDigest}, UpgradeFrom: v.pkg.UpgradeFrom, MinorFirstReleased: v.pkg.MinorFirstReleased,
			NotesDir: filepath.Join(pkg, "notes")},
		Operator:   d.Operator,
		TakeBackup: *takeBackup,
		Scanner:    upgrade.ScannerDecision{Access: d.Scanner.Access, ManifestSHA256: d.Scanner.ManifestSHA256},
		PlanOnly:   *planOnly, CurrentDigest: digest,
		Preflight: func(ctx context.Context) error {
			// The bundled dependencies are assessed as drift: their
			// connections come from the installation (removed after).
			deps := preflight.DependenciesFrom(d)
			dir, err := os.MkdirTemp("", "fairctl-upgrade-")
			if err != nil {
				return err
			}
			defer func() { _ = os.RemoveAll(dir) }()
			stopDeps, err := pe.UpgradeDependencies(ctx, deps, dir)
			if err != nil {
				return fmt.Errorf("the bundled dependencies: %w", err)
			}
			defer stopDeps()
			rep, err := runPreflight(ctx, d, v, ko, preflight.PurposeUpgrade, d.Mode, ovs, deps)
			if err != nil {
				return err
			}
			pre = rep
			var rec *preflight.Record
			if !*planOnly { // a plan records nothing (no deployment exceptions either)
				if rec, err = db.RecordPreflight(ctx, rep); err != nil {
					return err
				}
			}
			if !out.JSON {
				writePreflight(out, rep, rec)
			}
			if rep.Result == preflight.Refused {
				return &upgrade.Refusal{Reason: upgrade.ReasonPreflight, Detail: "the new release's preflight refused the upgrade; nothing was changed"}
			}
			return nil
		},
	}
	if !out.JSON {
		opts.Say = func(f string, a ...any) { out.Line(f, a...) }
	}
	plat := &upgradePlatform{e: pe, d: d, overrides: ovs, decisions: decisionsPath, pkg: pkg}
	rep, err := upgrade.Run(ctx, db, plat, opts)
	if err != nil {
		var se *upgrade.StepError
		if errors.As(err, &se) {
			return out.Fail(name, exitRefused, "upgrade_failed", err.Error()+
				" (the upgrade is recorded failed and the installation is open; run fairctl upgrade again to continue, or fairctl rollback)")
		}
		if r, ok := upgrade.AsRefusal(err); ok {
			if r.Reason == upgrade.ReasonPreflight && out.JSON && pre != nil {
				_ = out.Document(upgradeOutput{Command: name, Preflight: pre,
					Error: &installer.ErrorBody{Code: installer.CodeRefused, Message: installer.Printable(r.Error())}})
				return exitRefused
			}
			return out.Fail(name, exitRefused, installer.CodeRefused, r.Error())
		}
		if ctx.Err() != nil {
			return out.Fail(name, installer.ExitInterrupted, installer.CodeInterrupted, "interrupted; run fairctl upgrade again to continue")
		}
		return report(out, name, err)
	}
	if out.JSON {
		_ = out.Document(upgradeOutput{Command: name, OK: true, Report: rep, Preflight: pre})
		return exitOK
	}
	writeUpgrade(out, rep)
	return exitOK
}

// writeUpgrade prints the plan and the result, one fact per line.
func writeUpgrade(out *installer.Output, rep *upgrade.Report) {
	out.Fact("from", rep.From)
	out.Fact("to", rep.To)
	if rep.AlreadyAtThis {
		out.Line("the installation already runs %s", rep.To)
		return
	}
	for _, n := range rep.Notes {
		out.Line("release notes of %s:", n.Release)
		for _, l := range strings.Split(strings.TrimRight(n.Text, "\n"), "\n") {
			out.Line("  %s", l)
		}
	}
	out.Fact("pending migrations", fmt.Sprint(len(rep.Plan.Pending)))
	for _, m := range rep.Plan.Pending {
		out.Line("  %s", m)
	}
	for _, p := range rep.Plan.Packages {
		out.Fact("profile package "+p.Package, p.State)
	}
	if rep.Plan.NewerProfile != "" {
		out.Fact("active profile", rep.Plan.ActiveProfile+" (the release brings "+rep.Plan.NewerProfile+"; switch to it in the application)")
		for _, c := range rep.Plan.ProfileChanges {
			out.Line("  %s %s: default %s to %s, bound %s to %s", c.Change, c.Key, raw(c.FromDefault), raw(c.ToDefault), raw(c.FromBound), raw(c.ToBound))
		}
	} else if rep.Plan.ActiveProfile != "" {
		out.Fact("active profile", rep.Plan.ActiveProfile+" (unchanged by this release)")
	}
	out.Fact("expected interruption", rep.Interruption)
	if rep.Consent != "" {
		out.Fact("scanner consent", rep.Consent+" for the new permission manifest")
	}
	if rep.Backup != "" {
		taken := "verified within 24 hours"
		if rep.BackupTaken {
			taken = "taken and verified by this upgrade"
		}
		out.Fact("backup", rep.Backup+" ("+taken+")")
	}
	if rep.Planned {
		out.Line("plan only: nothing was changed")
		return
	}
	out.Fact("release record", rep.ReleaseID)
	out.Fact("migrations applied", fmt.Sprint(len(rep.Applied)))
	if rep.WritesPaused > 0 {
		out.Fact("writes paused", fmt.Sprintf("%.1f s", rep.WritesPaused))
	}
	out.Line("upgraded from %s to %s", rep.From, rep.To)
}

func raw(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return string(b)
}

// rollbackPlatform is upgrade.RollbackPlatform.
type rollbackPlatform struct {
	e    *provisionpkg.Env
	helm interface {
		Rollback(ctx context.Context) (int, error)
	}
	data map[string]string
}

func (p *rollbackPlatform) Previous(ctx context.Context) (upgrade.Release, error) {
	rel, digest, data, err := p.e.PreviousRelease(ctx)
	if err != nil {
		return upgrade.Release{}, err
	}
	p.data = data
	return upgrade.Release{Release: rel, ManifestDigest: digest}, nil
}

func (p *rollbackPlatform) HelmRollback(ctx context.Context) error {
	if _, err := p.helm.Rollback(ctx); err != nil {
		return err
	}
	return p.e.RestorePreviousManifest(ctx, p.data)
}

// rollbackDeps opens what a rollback reaches (tests replace it).
var rollbackDeps = func(ctx context.Context, d *installer.Decisions, kf kubeFlags) (*provisionpkg.Env, *provisionpkg.Helm, *pgx.Conn, error) {
	e, err := backupEnv(d, kf)
	if err != nil {
		return nil, nil, nil, err
	}
	conn, err := e.MigratorConn(ctx)
	if err != nil {
		_ = e.Close(context.WithoutCancel(ctx))
		return nil, nil, nil, fmt.Errorf("the database: %w", err)
	}
	return e, provisionpkg.NewHelm(kf.kubeconfig, kf.context), conn, nil
}

// rollbackCmd runs `fairctl rollback` (AC-33): helm rollback to the
// previous release's images on the upgraded schema (hooks off), the
// previous release manifest back, the rollback recorded with both
// releases. The schema before the upgrade comes back only by restore.
func rollbackCmd(e *env, args []string) int {
	const name = "rollback"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	o := outputFlags(fs)
	clusterFlags(fs)
	decisionsFlag(fs)
	reason := fs.String("reason", "", "why the upgrade is rolled back (recorded)")
	out, code, ok := parse(e, name, fs, o, args)
	if !ok {
		return code
	}
	usage := "usage: fairctl rollback " + argsOf(name)
	if fs.Lookup("decisions").Value.String() == "" || strings.TrimSpace(*reason) == "" {
		return out.Fail(name, exitUsage, installer.CodeUsage, "-decisions and -reason are required\n"+usage)
	}
	if fs.NArg() != 0 {
		return out.Fail(name, exitUsage, installer.CodeUsage, usage)
	}
	d, code, ok := loadDecisions(out, name, fs.Lookup("decisions").Value.String())
	if !ok {
		return code
	}
	if installer.LooksSecret(*reason) {
		return out.Fail(name, exitUsage, installer.CodeUsage, "-reason looks secret; nothing was run")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	kf := kubeFlags{kubeconfig: fs.Lookup("kubeconfig").Value.String(), context: fs.Lookup("context").Value.String()}
	pe, helm, conn, err := rollbackDeps(ctx, d, kf)
	if err != nil {
		return out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, err.Error())
	}
	defer func() {
		_ = conn.Close(context.WithoutCancel(ctx))
		_ = pe.Close(context.WithoutCancel(ctx))
	}()
	db := &upgrade.PG{Conn: conn, Operator: d.Operator}
	id, from, to, err := upgrade.Rollback(ctx, db, &rollbackPlatform{e: pe, helm: helm}, *reason, d.Operator)
	if err != nil {
		if r, ok := upgrade.AsRefusal(err); ok {
			return out.Fail(name, exitRefused, installer.CodeRefused, strings.Replace(r.Error(), "upgrade refused", "rollback refused", 1))
		}
		return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
	}
	if out.JSON {
		_ = out.Document(rollbackOutput{Command: name, OK: true, ReleaseID: id, From: from, To: to})
		return exitOK
	}
	out.Fact("release record", id)
	out.Line("rolled back from %s to %s (the images; the schema stays upgraded)", from, to)
	return exitOK
}
