package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/airgap"
	"github.com/rformer/fair-app/internal/chartgate"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/preflight"
	"github.com/rformer/fair-app/internal/releasemanifest"
	"github.com/rformer/fair-app/internal/releaseverify"
	"github.com/rformer/fair-app/internal/scanner"
	"github.com/rformer/fair-app/internal/scanner/checks"
	"github.com/rformer/fair-app/internal/scanner/kube"
)

// preflightOutput is `fairctl preflight -output json`
// (docs/formats/fairctl-preflight.schema.json).
type preflightOutput struct {
	Command string            `json:"command"`
	RunID   string            `json:"run_id"`
	Digest  string            `json:"digest"`
	Report  *preflight.Report `json:"report"`
}

// preflightTimeout bounds a whole run (design §3.7: at most 5 minutes).
const preflightTimeout = 5 * time.Minute

// dialCluster connects to the cluster (tests replace it).
var dialCluster = func(o kube.KubeconfigOptions) (scanner.Reader, error) {
	cfg, err := kube.FromKubeconfig(o)
	if err != nil {
		return nil, err
	}
	return kube.New(cfg)
}

// dialInCluster connects with the pod's projected service-account token
// and the cluster's CA (the hook's; tests replace it).
var dialInCluster = func() (scanner.Reader, error) {
	cfg, err := kube.InCluster()
	if err != nil {
		return nil, err
	}
	cfg.UserAgent = "fairctl-preflight"
	return kube.New(cfg)
}

// The in-cluster files (tests replace them).
var (
	inClusterDir       = preflight.InClusterDir
	inClusterOpenBaoCA = preflight.InClusterOpenBaoCA
)

// failure is a command's failure: its exit code, error code and message.
type failure struct {
	exit      int
	code, msg string
	problems  []installer.Problem
}

func (f *failure) Error() string { return f.msg }

func failed(exit int, code, msg string) *failure { return &failure{exit: exit, code: code, msg: msg} }

// report prints a failure through out and returns its exit code.
func report(out *installer.Output, name string, err error) int {
	var f *failure
	if errors.As(err, &f) {
		return out.Fail(name, f.exit, f.code, f.msg, f.problems...)
	}
	return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
}

// verified is a release package that verified with the pinned key.
type verified struct {
	dir       string
	manifest  *releasemanifest.Manifest
	checks    *releasemanifest.Manifest // the manifest the checks compare with
	chart     string                    // the chart archive's path
	platforms *preflight.Platforms
	pkg       *releaseverify.PackageManifest // the signed package manifest (upgrade window, entitlement: F-014 T-28)
	// The digests the install records (install.begin_install); the
	// component definition's from the signed package manifest (F-014 T-29).
	manifestDigest, packageDigest, componentDefinitionDigest string
}

// componentDefinitionPath is the component definition in the package.
const componentDefinitionPath = airgap.ComponentDefinitionPath

func sha256File(p string) (string, error) {
	b, err := os.ReadFile(p) // #nosec G304 -- a file of the verified package
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// verifyPackage verifies a package directory with the pinned key and reads
// what the preflight and the install need (a release that does not verify
// is on the hard floor, AC-19).
func verifyPackage(pkg, keyFile string) (*verified, error) {
	key, err := releaseverify.LoadPublicKey(keyFile)
	if err != nil {
		return nil, failed(exitUsage, installer.CodeUsage, "-key: "+err.Error())
	}
	if st, err := os.Stat(pkg); err != nil || !st.IsDir() {
		return nil, failed(exitUsage, installer.CodeUsage, pkg+" is not a package directory")
	}
	vr := releaseverify.Verify(pkg, releaseverify.Options{Key: key, Package: true, Provenance: releaseverify.ReleasePolicy()})
	if err := vr.Err(); err != nil {
		return nil, failed(exitRefused, installer.CodeRefused, "the package does not verify: "+err.Error())
	}
	m, err := releasemanifest.Load(key, filepath.Join(pkg, releaseverify.ReleaseManifestFile))
	if err != nil {
		return nil, failed(exitRefused, installer.CodeRefused, "the release manifest: "+err.Error())
	}
	b, err := os.ReadFile(filepath.Join(pkg, releaseverify.PackageManifestFile)) // #nosec G304 -- the verified package
	if err != nil {
		return nil, failed(exitRefused, installer.CodeRefused, "the package manifest: "+err.Error())
	}
	pm, err := releaseverify.DecodePackageManifest(b)
	if err != nil {
		return nil, failed(exitRefused, installer.CodeRefused, "the package manifest: "+err.Error())
	}
	v := &verified{dir: pkg, manifest: m, pkg: pm}
	for _, f := range pm.Files {
		if f.Path == preflight.PlatformsFile {
			b, err := os.ReadFile(filepath.Join(pkg, preflight.PlatformsFile)) // #nosec G304 -- the verified package
			if err != nil {
				return nil, failed(exitRefused, installer.CodeRefused, err.Error())
			}
			if v.platforms, err = preflight.ParsePlatforms(b); err != nil {
				return nil, failed(exitRefused, installer.CodeRefused, err.Error())
			}
		}
		if f.Path == componentDefinitionPath {
			v.componentDefinitionDigest = f.SHA256
		}
		if path.Base(f.Path) == chartgate.ChartFile(m.Release) {
			if v.chart != "" {
				return nil, failed(exitRefused, installer.CodeRefused, "the package holds more than one chart")
			}
			v.chart = filepath.Join(pkg, filepath.FromSlash(f.Path))
		}
	}
	if v.chart == "" {
		return nil, failed(exitRefused, installer.CodeRefused, "the package holds no chart "+chartgate.ChartFile(m.Release))
	}
	if v.checks, err = preflight.PackageManifest(m, pm); err != nil {
		return nil, failed(exitRefused, installer.CodeRefused, err.Error())
	}
	if v.manifestDigest, err = sha256File(filepath.Join(pkg, releaseverify.ReleaseManifestFile)); err != nil {
		return nil, failed(exitRefused, installer.CodeRefused, err.Error())
	}
	sum := sha256.Sum256(b)
	v.packageDigest = hex.EncodeToString(sum[:])
	return v, nil
}

// kubeOptions are the kubeconfig flags' connection options.
func kubeOptions(e *env, fs *flag.FlagSet) kube.KubeconfigOptions {
	ko := kube.KubeconfigOptions{Context: fs.Lookup("context").Value.String(), UserAgent: "fairctl", Paths: kube.KubeconfigPaths(e.getenv)}
	if p := fs.Lookup("kubeconfig").Value.String(); p != "" {
		ko.Paths = []string{p}
	}
	return ko
}

// runPreflight renders the package's chart with the decisions' values and
// runs every check over the cluster read through ko with the release
// applied, read only (design §3.7).
func runPreflight(ctx context.Context, d *installer.Decisions, v *verified, ko kube.KubeconfigOptions, purpose, mode string,
	overrides []preflight.Override, deps *preflight.Dependencies) (*preflight.Report, error) {
	if deps == nil {
		deps = preflight.DependenciesFrom(d)
	}
	objs, err := preflight.RenderChart(v.chart, installer.ChartValues(d), false)
	if errors.Is(err, preflight.ErrValues) {
		return nil, failed(exitUsage, installer.CodeInvalidDecisions, "the decisions do not give the chart's values: "+err.Error())
	} else if err != nil {
		return nil, failed(exitRefused, installer.CodeRefused, err.Error())
	}
	live, err := dialCluster(ko)
	if err != nil {
		return nil, failed(exitUsage, installer.CodeUsage, "kubeconfig: "+err.Error())
	}
	s := preflight.ScannerSettings(objs)
	// The cluster checks' view of the decisions (T-14) and the dependencies
	// (T-15: read only too). No network probe here: the install-time probe
	// pair comes with the provisioning (T-18b).
	cl := preflight.ClusterOptions{Platforms: v.platforms, KeyStore: preflight.KeyStore{Kind: d.KeyStore.Kind, Address: d.KeyStore.Address,
		Bundled: d.Dependencies.OpenBao.Bundled}}
	if d.KeyStore.CAFile != "" {
		if cl.KeyStore.CA, err = os.ReadFile(d.Path(d.KeyStore.CAFile)); err != nil { // #nosec G304 G703 -- the operator's decisions name the file
			return nil, failed(exitUsage, installer.CodeUsage, "key_store.ca_file: "+err.Error())
		}
	}
	if a := d.Attestations.SecretsEncryption; a != nil {
		cl.SecretsEncryption = a.Reason
	}
	ctx, cancel := context.WithTimeout(ctx, preflightTimeout)
	defer cancel()
	rep, err := preflight.Run(ctx, preflight.Options{Live: live, Objects: objs, Scope: s.Scope,
		Config:  checks.Config{Manifest: v.checks, PSADefault: s.PSADefault, IngressEndpoints: s.IngressEndpoints},
		Release: v.manifest.Release, Purpose: purpose, Mode: mode, Profile: d.Profile, Overrides: overrides, Cluster: cl,
		Dependencies: deps})
	if errors.Is(err, preflight.ErrUnreachable) {
		return nil, failed(installer.ExitUnreachable, installer.CodeUnreachable, err.Error())
	} else if err != nil {
		return nil, failed(exitUsage, installer.CodeUsage, err.Error())
	}
	return rep, nil
}

// preflightCmd runs the preflight alone (T-13; AC-15, AC-18, AC-21; design
// §3.7): it verifies the package with the pinned key, renders its chart
// with the decisions' values, and runs every check over the cluster read
// through the administrator's kubeconfig with the release applied, read
// only and installing nothing. Exit 0 passed (overrides included), 1
// refused, 2 usage or invalid input, 4 the cluster unreachable. Overrides
// come from the decisions; fairctl install records them as deployment
// exceptions (T-16, T-18a).
func preflightCmd(e *env, args []string) int {
	const name = "preflight"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	o := outputFlags(fs)
	clusterFlags(fs)
	decisionsFlag(fs)
	pkgFlag(fs)
	keyFile := fs.String("key", "", "the pinned release public key (PEM), obtained apart from the package")
	inCluster := fs.Bool("in-cluster", false, "run inside the cluster (the chart's hook)")
	mode := fs.String("mode", "", "the deployment mode to check for (saas: no overrides)")
	out, code, ok := parse(e, name, fs, o, args)
	if !ok {
		return code
	}
	if fs.NArg() != 0 {
		return out.Fail(name, exitUsage, installer.CodeUsage, "usage: fairctl preflight "+argsOf(name))
	}
	if *inCluster {
		for _, f := range []string{"decisions", "package", "key", "mode", "kubeconfig", "context"} {
			if fs.Lookup(f).Value.String() != "" {
				return out.Fail(name, exitUsage, installer.CodeUsage, "-in-cluster takes no -"+f+": the hook reads the release the chart carries and fairctl's "+preflight.InstallDecisionsConfigMap)
			}
		}
		return preflightInCluster(e, out)
	}
	var d *installer.Decisions
	if p := fs.Lookup("decisions").Value.String(); p != "" {
		if d, code, ok = loadDecisions(out, name, p); !ok {
			return code
		}
	}
	pkg := fs.Lookup("package").Value.String()
	for flagName, v := range map[string]string{"decisions": fs.Lookup("decisions").Value.String(), "package": pkg, "key": *keyFile} {
		if v == "" {
			return out.Fail(name, exitUsage, installer.CodeUsage, fmt.Sprintf("-%s is required\nusage: fairctl preflight %s", flagName, argsOf(name)))
		}
	}
	switch *mode {
	case "":
		*mode = d.Mode
	case preflight.ModeSaaS:
	default:
		return out.Fail(name, exitUsage, installer.CodeUsage, "-mode must be saas")
	}
	v, err := verifyPackage(pkg, *keyFile)
	if err != nil {
		return report(out, name, err)
	}
	var overrides []preflight.Override
	for _, ov := range d.Overrides {
		overrides = append(overrides, preflight.Override{Check: ov.Check, Subject: ov.Subject, Reason: ov.Reason})
	}
	rep, err := runPreflight(context.Background(), d, v, kubeOptions(e, fs), preflight.PurposeCheck, *mode, overrides, nil)
	if err != nil {
		return report(out, name, err)
	}
	id, err := preflight.NewRunID()
	if err != nil {
		return out.Fail(name, exitUsage, installer.CodeUsage, err.Error())
	}
	rec, err := rep.Record(id)
	if err != nil {
		return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
	}
	if out.JSON {
		if err := out.Document(preflightOutput{Command: name, RunID: rec.RunID, Digest: rec.Digest, Report: rep}); err != nil {
			say(e.stderr, "fairctl preflight: %v\n", err)
		}
	} else {
		writePreflight(out, rep, rec)
	}
	if rep.Result == preflight.Refused {
		return exitRefused
	}
	return exitOK
}

// preflightInCluster is the chart's pre-install and pre-upgrade hook
// (F-014 T-19; AC-15, AC-19; design §3.2): the same registry of checks as
// `fairctl preflight`, over the cluster read with the hook's projected
// service-account token (read-only RBAC deleted with the hook) and the
// release's objects the chart rendered into the hook's ConfigMap; purpose
// install or upgrade by Helm's event (FAIR_PREFLIGHT_PURPOSE), the mode
// the chart's (FAIR_DEPLOYMENT_MODE). Its overrides, profile and
// attestations are fairctl's ConfigMap fair-install-decisions (F-014
// T-18d), read by name; a bare helm install has none (every failed finding
// refuses). No dependency checks; the report says in_cluster. It prints the report to the Job's
// log and exits 1 when refused, so Helm stops before anything else is
// applied.
func preflightInCluster(e *env, out *installer.Output) int {
	const name = "preflight"
	purpose := e.getenv("FAIR_PREFLIGHT_PURPOSE")
	if purpose != preflight.PurposeInstall && purpose != preflight.PurposeUpgrade {
		return out.Fail(name, exitUsage, installer.CodeUsage, fmt.Sprintf("FAIR_PREFLIGHT_PURPOSE is %q, not install or upgrade (the chart's hook sets it)", purpose))
	}
	mode := e.getenv("FAIR_DEPLOYMENT_MODE")
	if mode != preflight.ModeSelfHosted && mode != preflight.ModeAirGapped {
		return out.Fail(name, exitUsage, installer.CodeUsage, fmt.Sprintf("FAIR_DEPLOYMENT_MODE is %q, not self-hosted or air-gapped (the chart's hook sets it)", mode))
	}
	rel, err := preflight.ReadInClusterRelease(inClusterDir)
	if err != nil {
		return out.Fail(name, exitUsage, installer.CodeUsage, err.Error())
	}
	live, err := dialInCluster()
	if err != nil {
		return out.Fail(name, exitUsage, installer.CodeUsage, "in-cluster: "+err.Error())
	}
	// fairctl's recorded overrides and attestations (F-014 T-18d), read by
	// name; none for a bare helm install.
	var dec *preflight.InstallDecisions
	if g, ok := live.(preflight.ObjectGetter); ok {
		if dec, err = preflight.ReadInstallDecisions(context.Background(), g); err != nil {
			return out.Fail(name, exitUsage, installer.CodeUsage, err.Error())
		}
	}
	if dec != nil && dec.Mode != mode {
		return out.Fail(name, exitUsage, installer.CodeUsage, fmt.Sprintf("%s is for mode %s, the chart's is %s", preflight.InstallDecisionsConfigMap, dec.Mode, mode))
	}
	s := preflight.ScannerSettings(rel.Objects)
	cl := preflight.ClusterOptions{Platforms: rel.Platforms, KeyStore: preflight.KeyStoreOf(rel.Objects)}
	var overrides []preflight.Override
	profile := ""
	if dec != nil {
		overrides, profile = dec.Overrides, dec.Profile
		cl.SecretsEncryption = dec.Attestations[preflight.AttestSecretsEncryption]
	}
	if cl.KeyStore.Kind == preflight.KeyStoreOpenBao {
		ca, err := os.ReadFile(inClusterOpenBaoCA) // #nosec G304 -- the hook's mounted ConfigMap
		switch {
		case err == nil:
			cl.KeyStore.CA = ca
		case !errors.Is(err, os.ErrNotExist):
			return out.Fail(name, exitUsage, installer.CodeUsage, "the OpenBao CA: "+err.Error())
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), preflightTimeout)
	defer cancel()
	rep, err := preflight.Run(ctx, preflight.Options{Live: live, Objects: rel.Objects, Scope: s.Scope,
		Config:  checks.Config{Manifest: rel.Manifest, PSADefault: s.PSADefault, IngressEndpoints: s.IngressEndpoints},
		Release: rel.Release, Purpose: purpose, Mode: mode, Profile: profile, Overrides: overrides, Cluster: cl, InCluster: true})
	if errors.Is(err, preflight.ErrUnreachable) {
		return out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, err.Error())
	} else if err != nil {
		return out.Fail(name, exitUsage, installer.CodeUsage, err.Error())
	}
	id, err := preflight.NewRunID()
	if err != nil {
		return out.Fail(name, exitUsage, installer.CodeUsage, err.Error())
	}
	rec, err := rep.Record(id)
	if err != nil {
		return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
	}
	if out.JSON {
		if err := out.Document(preflightOutput{Command: name, RunID: rec.RunID, Digest: rec.Digest, Report: rep}); err != nil {
			say(e.stderr, "fairctl preflight: %v\n", err)
		}
	} else {
		if dec != nil {
			out.Line("in-cluster: the chart's hook, with fairctl's install decisions (%s): their overrides and attestations; no dependency checks", preflight.InstallDecisionsConfigMap)
		} else {
			out.Line("in-cluster: the chart's hook, without install decisions: no overrides, attestations or dependency checks (fairctl install gives them)")
		}
		writePreflight(out, rep, rec)
	}
	if rep.Result == preflight.Refused {
		return exitRefused
	}
	return exitOK
}

// writePreflight prints a report as plain lines, one fact per line.
func writePreflight(out *installer.Output, r *preflight.Report, rec *preflight.Record) {
	out.Fact("release", r.Release)
	out.Fact("purpose", r.Purpose)
	out.Fact("mode", r.Mode)
	if r.Profile != "" {
		out.Fact("profile", r.Profile)
	}
	inMode := map[string]bool{}
	for _, c := range preflight.Checks() {
		inMode[c.ID] = c.AppliesTo(r.Mode)
	}
	for _, c := range r.Checks {
		switch c.Result {
		case preflight.ResultNotApplicable:
			if inMode[c.ID] {
				out.Line("skip: %s (a dependency check: no install decisions)", c.ID)
			} else {
				out.Line("skip: %s (not in mode %s)", c.ID, r.Mode)
			}
			continue
		case preflight.ResultPassed:
			out.Result(true, "%s: %s", c.ID, c.Title)
			continue
		case preflight.ResultError:
			out.Result(false, "%s: %s: could not run: %s", c.ID, c.Title, c.Error)
			continue
		}
		for _, f := range c.Findings {
			if f.NotAssessed {
				out.Line("not assessed: %s: %s [%s]: %s", c.ID, f.Subject, f.Severity, f.NotAssessedReason)
				continue
			}
			mark := ""
			switch {
			case f.Overridden:
				mark = " (overridden)"
			case f.HardFloor:
				mark = " (hard floor: no override)"
			}
			out.Result(f.Overridden, "%s: %s [%s]%s", c.ID, f.Subject, f.Severity, mark)
			out.Line("  found: %s", string(f.Detail))
			out.Line("  controls: %s", strings.Join(f.Controls, ", "))
			out.Line("  remediation: %s", f.Remediation)
		}
	}
	for _, o := range r.Overrides {
		if o.Applied {
			out.Line("override: %s %s: applied (%s)", o.Check, o.Subject, o.Reason)
		} else {
			out.Line("override: %s %s: not applied: %s", o.Check, o.Subject, o.Refusal)
		}
	}
	out.Fact("result", r.Result)
	if rec != nil { // fairctl upgrade -plan records no run
		out.Fact("run", rec.RunID)
		out.Fact("digest", rec.Digest)
	}
}
