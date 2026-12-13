// Command profilegen is the build-time profile tool (F-015 design §2, §4).
// Run it from the repository root.
//
//	profilegen profiles                    regenerate the in-repo OSCAL profiles under profiles/
//	profilegen packages                    rebuild profiles/packages/ (packages + manifest) from
//	                                       profiles/packages.yaml and bindings/
//	profilegen sign -key FILE -out DIR     copy the pinned packages and manifest to DIR with
//	                                       detached signatures (release pipeline)
//	profilegen verify -pub FILE -dir DIR   verify a signed release directory
//	profilegen release-check [-online] [-report FILE] [-manifest FILE]
//	                                       release checklist gate (T-07): pins, generated
//	                                       files, CMMC rule revision (online: against the eCFR)
//	    [-chart DIR|TGZ] [-package DIR|TAR -key FILE] [-bundled DIR]
//	                                       F-014 T-09: the chart in every option combination
//	                                       and the air-gap package (see chart.go)
//	    [-release V] [-install-runs DIR]   F-014 T-33: a .0 release needs a passed recorded
//	                                       run of every recorded distribution
//
// Signing keys are read from files (a mounted secret), never from flags or
// environment values.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/installruns"
	"github.com/rformer/fair-app/internal/pentest"
	"github.com/rformer/fair-app/internal/profilegen"
	"github.com/rformer/fair-app/internal/profilepkg"
	"github.com/rformer/fair-app/internal/releasemanifest"
	"github.com/rformer/fair-app/pkg/settings"
)

const packagesDir = "profiles/packages"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "profiles":
		err = profiles()
	case "packages":
		err = packages()
	case "sign":
		fs := flag.NewFlagSet("sign", flag.ExitOnError)
		key := fs.String("key", "", "PEM ECDSA P-256 release signing key file")
		out := fs.String("out", "", "output directory")
		_ = fs.Parse(os.Args[2:])
		if *key == "" || *out == "" {
			usage()
		}
		err = sign(*key, *out)
	case "verify":
		fs := flag.NewFlagSet("verify", flag.ExitOnError)
		pub := fs.String("pub", "", "PEM release public key file")
		dir := fs.String("dir", "", "signed release directory")
		_ = fs.Parse(os.Args[2:])
		if *pub == "" || *dir == "" {
			usage()
		}
		err = verify(*pub, *dir)
	case "release-check":
		fs := flag.NewFlagSet("release-check", flag.ExitOnError)
		online := fs.Bool("online", false, "re-check the CMMC rule against the eCFR (release pipeline)")
		report := fs.String("report", "", "write the report (Markdown) to this file")
		manifest := fs.String("manifest", "", "the release manifest (unsigned), for the engine validation record (F-005 T-09) and -chart")
		var g gateInputs
		fs.StringVar(&g.chart, "chart", "", "the fair-platform chart (directory or .tgz): the chart release gate (F-014 T-09)")
		fs.StringVar(&g.pkg, "package", "", "the air-gap package (directory or .tar): verified with -key, its chart gated (F-014 T-09)")
		fs.StringVar(&g.key, "key", "", "the pinned release public key (PEM), for -package")
		fs.StringVar(&g.layout, "layout", "", "the package's OCI image layout, relative to it (\"\": images/<component>/)")
		fs.StringVar(&g.bundled, "bundled", "deploy/bundled", "the bundled dependencies (what fairctl applies at cluster scope for each)")
		fs.StringVar(&g.release, "release", "", "the release (default: the -manifest's), for the recorded install runs (F-014 T-33)")
		fs.StringVar(&g.installRuns, "install-runs", "docs/operations/install-runs", "the recorded install runs (F-014 T-33)")
		_ = fs.Parse(os.Args[2:])
		g.manifest = *manifest
		err = releaseCheck(*online, *report, *manifest, g)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "profilegen:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: profilegen profiles | packages | sign -key FILE -out DIR | verify -pub FILE -dir DIR | release-check [-online] [-report FILE] [-manifest FILE] [-chart DIR|TGZ] [-package DIR|TAR -key FILE]   (run from the repository root)")
	os.Exit(2)
}

func profiles() error {
	files, err := profilegen.InRepoProfiles("third_party/oscal", "profiles")
	if err != nil {
		return err
	}
	return write("profiles", files)
}

func packages() error {
	var previous *profilepkg.Manifest
	if b, err := os.ReadFile(filepath.Join(packagesDir, profilegen.ManifestFile)); err == nil {
		if previous, err = profilepkg.DecodeManifest(b); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	files, err := profilegen.BuildPackages("third_party/oscal", "profiles", "bindings", settings.ReleaseDefs(), previous)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(packagesDir, 0o750); err != nil {
		return err
	}
	// Packages dropped from packages.yaml (or superseded by a new version)
	// leave the directory; earlier releases keep their own copies.
	old, err := filepath.Glob(filepath.Join(packagesDir, "profile-*.json"))
	if err != nil {
		return err
	}
	for _, f := range old {
		if _, keep := files[filepath.Base(f)]; !keep {
			if err := os.Remove(f); err != nil {
				return err
			}
			fmt.Println("removed", f)
		}
	}
	return write(packagesDir, files)
}

func sign(keyFile, out string) error {
	key, err := profilepkg.LoadPrivateKey(keyFile)
	if err != nil {
		return err
	}
	files, err := readDir(packagesDir)
	if err != nil {
		return err
	}
	sigs, err := profilepkg.SignRelease(key, profilegen.ManifestFile, files)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o750); err != nil {
		return err
	}
	release := map[string][]byte{}
	for name, b := range files {
		if strings.HasSuffix(name, ".json") {
			release[name] = b
		}
	}
	for name, b := range sigs {
		release[name] = b
	}
	if err := write(out, release); err != nil {
		return err
	}
	if _, err := profilepkg.VerifyRelease(&key.PublicKey, profilegen.ManifestFile, release); err != nil {
		return fmt.Errorf("signed release does not verify: %w", err)
	}
	return nil
}

func verify(pubFile, dir string) error {
	pub, err := profilepkg.LoadPublicKey(pubFile)
	if err != nil {
		return err
	}
	files, err := readDir(dir)
	if err != nil {
		return err
	}
	pkgs, err := profilepkg.VerifyRelease(pub, profilegen.ManifestFile, files)
	if err != nil {
		return err
	}
	for _, p := range pkgs {
		fmt.Printf("ok %s %s (%d settings)\n", p.Profile.ID, p.Profile.Version, len(p.Settings))
	}
	return nil
}

func releaseCheck(online bool, reportFile, manifestFile string, g gateInputs) error {
	var ecfr *profilegen.ECFR
	if online {
		ecfr = profilegen.NewECFR()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	r, err := profilegen.ReleaseCheck(ctx, profilegen.ReleaseInputs{
		PinDir: "third_party/oscal", ProfilesDir: "profiles", BindingsDir: "bindings", PackagesDir: packagesDir,
		ChecklistFile: "profiles/release-checklist.yaml", Defs: settings.ReleaseDefs(),
	}, ecfr, time.Now().UTC())
	if err != nil {
		return err
	}
	// F-001 T-40: open external pen-test findings block the release.
	detail, err := pentest.ReleaseCheck("security/pentest-findings.yaml", time.Now().UTC())
	if err != nil {
		detail = err.Error()
	}
	r.Checks = append(r.Checks, profilegen.Check{Name: "No pen-test finding blocks the release", OK: err == nil, Detail: detail})
	// F-005 T-09 (AC-21): the engine image passed its validation suite.
	detail, err = releasemanifest.EngineCheckFile(manifestFile)
	if err != nil {
		detail = err.Error()
	}
	r.Checks = append(r.Checks, profilegen.Check{Name: "The engine image passed its validation suite", OK: err == nil, Detail: detail})
	// F-014 T-29 (AC-44; design §3.13): the component definition's gate.
	r.Checks = append(r.Checks, complianceChecks(".")...)
	// F-014 T-09 (AC-02, AC-03): the chart and the air-gap package.
	r.Checks = append(r.Checks, chartChecks(ctx, g)...)
	// F-014 T-33 (AC-06): a .0 release has its recorded install runs.
	r.Checks = append(r.Checks, installRunsCheck(g))
	md := r.Markdown()
	fmt.Print(md)
	if reportFile != "" {
		if err := os.WriteFile(reportFile, []byte(md), 0o600); err != nil {
			return err
		}
	}
	if r.Failed() {
		return errors.New("release checklist failed")
	}
	return nil
}

// installRunsCheck is the recorded install runs' row: the release from
// -release or the manifest; skipped when neither names one.
func installRunsCheck(g gateInputs) profilegen.Check {
	const name = "A .0 release has its recorded install runs"
	release := g.release
	if release == "" && g.manifest != "" {
		b, err := os.ReadFile(g.manifest) // #nosec G304 -- operator-named file
		if err != nil {
			return profilegen.Check{Name: name, Detail: err.Error()}
		}
		var m struct {
			Release string `json:"release"`
		}
		if err := json.Unmarshal(b, &m); err != nil {
			return profilegen.Check{Name: name, Detail: "the manifest: " + err.Error()}
		}
		release = m.Release
	}
	if release == "" {
		return profilegen.Check{Name: name, OK: true, Detail: "skipped (no -release or -manifest)"}
	}
	detail, err := installruns.ReleaseCheck(g.installRuns, "deploy/platforms.json", release)
	if err != nil {
		detail = err.Error()
	}
	return profilegen.Check{Name: name, OK: err == nil, Detail: detail}
}

func readDir(dir string) (map[string][]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for _, e := range entries {
		if e.Type().IsRegular() {
			b, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- operator-named directory
			if err != nil {
				return nil, err
			}
			files[e.Name()] = b
		}
	}
	return files, nil
}

func write(dir string, files map[string][]byte) error {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		p := filepath.Join(dir, filepath.FromSlash(n))
		if err := os.WriteFile(p, files[n], 0o600); err != nil { // #nosec G703 -- names are generated or read from the directory itself
			return err
		}
		fmt.Println("wrote", p)
	}
	return nil
}
