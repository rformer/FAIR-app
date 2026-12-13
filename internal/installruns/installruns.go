// Package installruns checks the install matrix's recorded manual runs
// (F-014 T-33, design §3.17, OQ14): the distributions deploy/platforms.json
// marks "recorded" (OKD or OpenShift Local, EKS, AKS, GKE) are installed by
// hand before each minor release, and each run is recorded in
// docs/operations/install-runs/<release>-<distribution>.md, format
// fair.install-run.v1 (the YAML front matter; README.md there). The release
// gate (profilegen release-check) requires a passed record of every such
// distribution for a .0 release.
package installruns

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Format is a record's format.
const Format = "fair.install-run.v1"

// The NFR targets a recorded run's timings are held to (F-014
// requirements, Performance).
const (
	PreflightSeconds = 5 * 60
	InstallSeconds   = 60 * 60
)

// Step results.
const (
	Passed       = "passed"
	Failed       = "failed"
	NotAvailable = "not_available" // the release has no such command yet
)

// Steps are a run's steps (design §3.17, "Each run"); the first four must
// pass, the others pass or are not available in the release.
var Steps = []string{"verify", "preflight", "install", "smoke", "upgrade", "backup", "restore", "ac38", "uninstall"}

var mustPass = []string{"verify", "preflight", "install", "smoke"}

// Run is a record's front matter.
type Run struct {
	Format              string            `yaml:"format"`
	Release             string            `yaml:"release"`
	Distribution        string            `yaml:"distribution"`
	DistributionVersion string            `yaml:"distribution_version"`
	Kubernetes          string            `yaml:"kubernetes"`
	Date                string            `yaml:"date"`
	Operator            string            `yaml:"operator"`
	Reviewer            string            `yaml:"reviewer"`
	PackageSHA256       string            `yaml:"package_sha256"`
	Configurations      []Configuration   `yaml:"configurations"`
	Steps               map[string]string `yaml:"steps"`
	Timings             struct {
		PreflightSeconds int `yaml:"preflight_seconds"`
		InstallSeconds   int `yaml:"install_seconds"`
	} `yaml:"timings"`
	Result string `yaml:"result"`
}

// Configuration is one configuration the run installed.
type Configuration struct {
	Name   string `yaml:"name"`
	Result string `yaml:"result"`
}

// Platforms is what the check reads of deploy/platforms.json.
type Platforms struct {
	Kubernetes struct {
		Tested []string `json:"tested"`
	} `json:"kubernetes"`
	Distributions []struct {
		Name           string   `json:"name"`
		Verification   string   `json:"verification"`
		Configurations []string `json:"configurations"`
	} `json:"distributions"`
}

var (
	releaseRE = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	shaRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Version is a release without its leading v ("1.2.0"), as the record's
// file name and release field write it.
func Version(release string) string { return strings.TrimPrefix(release, "v") }

// RequiresRecordedRuns reports whether a release is a .0 release (X.Y.0,
// no pre-release): the first release of a minor line.
func RequiresRecordedRuns(release string) (bool, error) {
	m := releaseRE.FindStringSubmatch(release)
	if m == nil {
		return false, fmt.Errorf("release %q is not a version (X.Y.Z)", release)
	}
	return m[3] == "0" && m[4] == "", nil
}

// FileName is the record of release on distribution.
func FileName(release, distribution string) string {
	return Version(release) + "-" + distribution + ".md"
}

// Parse reads a record's front matter (strict: unknown fields refused).
func Parse(b []byte) (*Run, error) {
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	if !bytes.HasPrefix(b, []byte("---\n")) {
		return nil, errors.New("no front matter (the file starts with ---)")
	}
	end := bytes.Index(b[4:], []byte("\n---\n"))
	if end < 0 {
		return nil, errors.New("the front matter is not closed (---)")
	}
	dec := yaml.NewDecoder(bytes.NewReader(b[4 : 4+end+1]))
	dec.KnownFields(true)
	var r Run
	if err := dec.Decode(&r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Problems are everything wrong with a record of release on the
// distribution d, as platforms names it.
func (r *Run) Problems(release, distribution string, configurations, tested []string) []string {
	var out []string
	bad := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	if r.Format != Format {
		bad("format is %q, not %s", r.Format, Format)
	}
	if Version(r.Release) != Version(release) {
		bad("release is %q, not %s", r.Release, Version(release))
	}
	if r.Distribution != distribution {
		bad("distribution is %q, not %s", r.Distribution, distribution)
	}
	if strings.TrimSpace(r.DistributionVersion) == "" {
		bad("no distribution_version")
	}
	if !slices.Contains(tested, r.Kubernetes) {
		bad("kubernetes %q is not one of the release's tested minors %v", r.Kubernetes, tested)
	}
	if _, err := time.Parse("2006-01-02", r.Date); err != nil {
		bad("date %q is not YYYY-MM-DD", r.Date)
	}
	if strings.TrimSpace(r.Operator) == "" || strings.TrimSpace(r.Reviewer) == "" {
		bad("an operator and a reviewer are required")
	} else if strings.EqualFold(strings.TrimSpace(r.Operator), strings.TrimSpace(r.Reviewer)) {
		bad("the reviewer is the operator")
	}
	if !shaRE.MatchString(r.PackageSHA256) {
		bad("package_sha256 is not the SHA-256 (hex) of the package's package-manifest.json")
	}
	for _, c := range configurations {
		i := slices.IndexFunc(r.Configurations, func(x Configuration) bool { return x.Name == c })
		switch {
		case i < 0:
			bad("configuration %s not run", c)
		case r.Configurations[i].Result != Passed:
			bad("configuration %s: %s", c, r.Configurations[i].Result)
		}
	}
	for _, s := range Steps {
		v, ok := r.Steps[s]
		switch {
		case !ok:
			bad("step %s not recorded", s)
		case v == Passed:
		case v == NotAvailable && !slices.Contains(mustPass, s):
		default:
			bad("step %s: %s", s, v)
		}
	}
	for s := range r.Steps {
		if !slices.Contains(Steps, s) {
			bad("unknown step %s", s)
		}
	}
	if r.Timings.PreflightSeconds <= 0 || r.Timings.PreflightSeconds > PreflightSeconds {
		bad("preflight took %d s (the NFR: at most %d s)", r.Timings.PreflightSeconds, PreflightSeconds)
	}
	if r.Timings.InstallSeconds <= 0 || r.Timings.InstallSeconds > InstallSeconds {
		bad("install took %d s (the NFR: at most %d s)", r.Timings.InstallSeconds, InstallSeconds)
	}
	if r.Result != Passed {
		bad("result is %q", r.Result)
	}
	return out
}

// ReleaseCheck is the gate's row: for a .0 release, a passed record in dir
// of every distribution platformsFile marks "recorded"; for any other
// release, nothing.
func ReleaseCheck(dir, platformsFile, release string) (string, error) {
	need, err := RequiresRecordedRuns(release)
	if err != nil {
		return "", err
	}
	if !need {
		return fmt.Sprintf("%s is not a .0 release: no recorded runs required", release), nil
	}
	b, err := os.ReadFile(platformsFile) // #nosec G304 -- the repository's file
	if err != nil {
		return "", err
	}
	var pl Platforms
	if err := json.Unmarshal(b, &pl); err != nil {
		return "", fmt.Errorf("%s: %w", platformsFile, err)
	}
	var problems, ok []string
	for _, d := range pl.Distributions {
		if d.Verification != "recorded" {
			continue
		}
		name := FileName(release, d.Name)
		b, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- the repository's records
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: no recorded run (%s)", d.Name, name))
			continue
		}
		r, err := Parse(b)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		if p := r.Problems(release, d.Name, d.Configurations, pl.Kubernetes.Tested); len(p) > 0 {
			problems = append(problems, fmt.Sprintf("%s: %s", name, strings.Join(p, "; ")))
			continue
		}
		ok = append(ok, d.Name)
	}
	if len(problems) > 0 {
		return "", errors.New(strings.Join(problems, "; "))
	}
	if len(ok) == 0 {
		return "", fmt.Errorf("%s names no distribution verified by recorded runs", platformsFile)
	}
	return fmt.Sprintf("recorded runs passed for %s", strings.Join(ok, ", ")), nil
}
