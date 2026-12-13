package fleetctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/rformer/fair-app/internal/installer"
)

// F-014 T-34 (OQ4; design §3.18; F-012 design §3.6 amended): promotion and
// onboarding run `fairctl preflight -mode saas` against the instance with
// no overrides. The instance's preflight decisions are
// instances/<id>/preflight.yaml in the fleet repository
// (fair.install-decisions.v1, mode saas, no overrides, no secrets: the
// credential files it names are the pipeline runner's), beside its licence
// instances/<id>/license.json.

// PreflightReportFormat is fairctl's report format
// (docs/formats/fair-preflight-report-v1.md).
const PreflightReportFormat = "fair.preflight-report.v1"

// PreflightReport is what fleetctl reads of a fair.preflight-report.v1.
type PreflightReport struct {
	Format    string              `json:"format"`
	Release   string              `json:"release"`
	Purpose   string              `json:"purpose"`
	Mode      string              `json:"mode"`
	Result    string              `json:"result"`
	Checks    []PreflightCheck    `json:"checks"`
	Overrides []PreflightOverride `json:"overrides"`
}

// PreflightCheck is one check's outcome.
type PreflightCheck struct {
	ID       string             `json:"id"`
	Result   string             `json:"result"`
	Error    string             `json:"error,omitempty"`
	Findings []PreflightFinding `json:"findings"`
}

// PreflightFinding is one failure of a check.
type PreflightFinding struct {
	Subject     string `json:"subject"`
	Severity    string `json:"severity"`
	Remediation string `json:"remediation"`
	HardFloor   bool   `json:"hard_floor"`
	Overridden  bool   `json:"overridden"`
	NotAssessed bool   `json:"not_assessed"`
}

// PreflightOverride is an override the run was given.
type PreflightOverride struct {
	Check   string `json:"check"`
	Subject string `json:"subject"`
	Applied bool   `json:"applied"`
	Refusal string `json:"refusal,omitempty"`
}

// preflightDecisions is the part of the decisions fleetctl reads itself
// before anything runs.
type preflightDecisions struct {
	Mode      string `yaml:"mode"`
	Overrides []struct {
		Check   string `yaml:"check"`
		Subject string `yaml:"subject"`
	} `yaml:"overrides"`
}

// CheckPreflightDecisions checks an instance's preflight decisions: a
// valid decisions file for the mode saas with no override (OQ4: overrides
// are never allowed in SaaS).
func CheckPreflightDecisions(b []byte) error {
	var d preflightDecisions
	if err := yaml.Unmarshal(b, &d); err != nil {
		return fmt.Errorf("preflight.yaml: %w", err)
	}
	if d.Mode != "saas" {
		return fmt.Errorf("preflight.yaml: mode is %q; the fleet's preflight runs for saas", d.Mode)
	}
	if len(d.Overrides) > 0 {
		var names []string
		for _, o := range d.Overrides {
			names = append(names, o.Check+":"+o.Subject)
		}
		return fmt.Errorf("overrides refused: SaaS allows no override (OQ4): %s", strings.Join(names, ", "))
	}
	if _, err := installer.ParseDecisions(b); err != nil {
		return fmt.Errorf("preflight.yaml: %w", err)
	}
	return nil
}

// PreflightGate runs the instance's SaaS preflight for the release p: its
// decisions checked (mode saas, no override), then the run through src. It
// passes only when the report is fair.preflight-report.v1 for p in the
// mode saas with the result passed and no override; otherwise a
// *StopError (gate preflight) names the failing checks and findings.
func PreflightGate(ctx context.Context, src Sources, in Instance, p Pin) error {
	stop := func(f string, a ...any) error {
		return &StopError{Instance: in.ID, Gate: "preflight", Detail: fmt.Sprintf(f, a...)}
	}
	if in.PreflightDecisions == nil {
		return stop("instances/%s/preflight.yaml is missing: the instance's SaaS preflight decisions", in.ID)
	}
	if err := CheckPreflightDecisions(in.PreflightDecisions); err != nil {
		return stop("%v", err)
	}
	rep, err := src.Preflight(ctx, in, p)
	if err != nil {
		return stop("fairctl preflight -mode saas: %v", err)
	}
	switch {
	case rep.Format != PreflightReportFormat:
		return stop("the report's format is %q, not %s", rep.Format, PreflightReportFormat)
	case rep.Mode != "saas":
		return stop("the report is for mode %q, not saas", rep.Mode)
	case rep.Release != p.Tag:
		return stop("the report is for release %q, not %s (another package?)", rep.Release, p.Tag)
	}
	if len(rep.Overrides) > 0 {
		var names []string
		for _, o := range rep.Overrides {
			names = append(names, o.Check+":"+o.Subject)
		}
		return stop("overrides refused: SaaS allows no override (OQ4): %s", strings.Join(names, ", "))
	}
	if rep.Result == "passed" {
		return nil
	}
	var why []string
	for _, c := range rep.Checks {
		switch c.Result {
		case "error":
			why = append(why, fmt.Sprintf("check %s could not run: %s", c.ID, c.Error))
		case "failed", "overridden":
			for _, f := range c.Findings {
				if f.NotAssessed {
					continue
				}
				s := fmt.Sprintf("check %s failed for %s (%s", c.ID, f.Subject, f.Severity)
				if f.HardFloor {
					s += ", hard floor"
				}
				s += ")"
				if f.Remediation != "" {
					s += ": " + f.Remediation
				}
				why = append(why, s)
			}
		}
	}
	if len(why) == 0 {
		why = []string{"no failing check reported"}
	}
	const show = 5
	more := ""
	if len(why) > show {
		more = fmt.Sprintf("; and %d more", len(why)-show)
		why = why[:show]
	}
	return stop("refused (%s): %s%s", rep.Result, strings.Join(why, "; "), more)
}

// Preflight runs `fairctl preflight -mode saas -output json` for the
// instance: its preflight decisions and licence from the fleet (the
// revision checked) in a private temporary directory, the release package
// and its pinned key from the runner, and a kubeconfig naming the
// instance's API server with DIR/<id>/ca.crt and DIR/<id>/preflight-token
// (a read-only token bound to the preflight's rights, the chart hook's
// ClusterRole; never in the fleet repository).
func (l Live) Preflight(ctx context.Context, in Instance, _ Pin) (PreflightReport, error) {
	if l.Fairctl == "" || l.Package == "" || l.ReleaseKey == "" {
		return PreflightReport{}, errors.New("the SaaS preflight needs -fairctl, -package and -release-key")
	}
	if !idRE.MatchString(in.ID) {
		return PreflightReport{}, fmt.Errorf("instance id %q", in.ID)
	}
	tmp, err := os.MkdirTemp("", "fleetctl-preflight-")
	if err != nil {
		return PreflightReport{}, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	cred, err := filepath.Abs(filepath.Join(l.Credentials, in.ID))
	if err != nil {
		return PreflightReport{}, err
	}
	kc := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
  - name: %[1]s
    cluster:
      server: %[2]q
      certificate-authority: %[3]q
users:
  - name: %[1]s-preflight
    user:
      tokenFile: %[4]q
contexts:
  - name: %[1]s
    context:
      cluster: %[1]s
      user: %[1]s-preflight
current-context: %[1]s
`, in.ID, in.Health.Kubernetes, filepath.Join(cred, "ca.crt"), filepath.Join(cred, "preflight-token"))
	files := map[string][]byte{"preflight.yaml": in.PreflightDecisions, "kubeconfig": []byte(kc)}
	if in.License != nil {
		files["license.json"] = in.License
	}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(tmp, n), b, 0o600); err != nil {
			return PreflightReport{}, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Minute) // fairctl bounds a run at 5 minutes
	defer cancel()
	cmd := exec.CommandContext(ctx, l.Fairctl, "preflight", "-mode", "saas", "-output", "json", // #nosec G204 -- the operator's fairctl; arguments are paths
		"-decisions", filepath.Join(tmp, "preflight.yaml"), "-package", l.Package, "-key", l.ReleaseKey,
		"-kubeconfig", filepath.Join(tmp, "kubeconfig"))
	cmd.Env = append(os.Environ(), "KUBECONFIG="+filepath.Join(tmp, "kubeconfig"))
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	runErr := cmd.Run()
	return ParsePreflightOutput(out.Bytes(), runErr, errb.String())
}

// ParsePreflightOutput reads fairctl preflight's JSON document: the report
// when the run finished (exit 0 passed, 1 refused), else the error
// document's message.
func ParsePreflightOutput(stdout []byte, runErr error, stderr string) (PreflightReport, error) {
	var doc struct {
		Report *PreflightReport `json:"report"`
		Error  *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(stdout, &doc); err != nil {
		msg := strings.TrimSpace(stderr)
		if runErr != nil {
			return PreflightReport{}, fmt.Errorf("%w: %s", runErr, msg)
		}
		return PreflightReport{}, fmt.Errorf("no JSON document: %w", err)
	}
	if doc.Report != nil {
		var ee *exec.ExitError
		if runErr == nil || errors.As(runErr, &ee) && ee.ExitCode() == 1 {
			return *doc.Report, nil
		}
	}
	if doc.Error != nil {
		return PreflightReport{}, fmt.Errorf("%s: %s", doc.Error.Code, doc.Error.Message)
	}
	if runErr != nil {
		return PreflightReport{}, runErr
	}
	return PreflightReport{}, errors.New("neither a report nor an error")
}
