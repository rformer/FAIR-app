package compliance

// F-014 T-29 (F-014-AC-45; design §3.13, OQ17): the bundled dependencies'
// shared responsibilities, compliance/dependencies.yaml. The bundled
// dependencies (deploy/bundled) are not components of the component
// definition in v1; they appear in the responsibility matrix, per control
// and mode, with their hardening guidance.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"
)

// DependenciesFile is the dependencies' file, relative to the repository.
const DependenciesFile = "compliance/dependencies.yaml"

// DependencyModes are the modes a bundled dependency runs in: SaaS runs
// managed services, which the platform's own statements (F-012) cover.
var DependencyModes = []string{"self-hosted", "air-gapped"}

// Dependencies is compliance/dependencies.yaml.
type Dependencies struct {
	Title        string       `yaml:"title"`
	Status       string       `yaml:"status"` // draft or approved
	Dependencies []Dependency `yaml:"dependencies"`
}

// Dependency is one bundled dependency.
type Dependency struct {
	ID      string `yaml:"id"`      // the deploy/bundled directory's name
	Title   string `yaml:"title"`   // e.g. PostgreSQL (CloudNativePG)
	Bundled string `yaml:"bundled"` // its kustomization: deploy/bundled/<id>
	// Brought is what the customer's own service must meet when the
	// customer brings it in place of the bundled one.
	Brought  string              `yaml:"brought"`
	Controls []DependencyControl `yaml:"controls"`
}

// DependencyControl is a bundled dependency's part in one control.
type DependencyControl struct {
	ID             string            `yaml:"id"`
	Responsibility map[string]string `yaml:"responsibility"` // per DependencyModes
	Statement      string            `yaml:"statement"`      // what the bundled dependency provides
	Customer       string            `yaml:"customer"`       // the customer's part where shared or customer
	Hardening      string            `yaml:"hardening"`      // the hardening guidance
	Evidence       struct {
		Code  []string `yaml:"code"`
		Tests []string `yaml:"tests"`
	} `yaml:"evidence"`
}

// LoadDependencies decodes the file strictly.
func LoadDependencies(b []byte) (*Dependencies, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var d Dependencies
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("compliance: %w", err)
	}
	return &d, nil
}

// CheckDependencies verifies d like Check verifies statements: every
// dependency once, named after its deploy/bundled directory, which
// exists; every bundled directory under root listed; controls
// well-formed and each once per dependency; a responsibility for each of
// DependencyModes, the customer's part wherever it is not the provider's
// alone, the hardening guidance always; evidence that exists.
func CheckDependencies(d *Dependencies, root string) error {
	var errs []error
	if d.Title == "" || (d.Status != "draft" && d.Status != Approved) {
		errs = append(errs, errors.New("title and status (draft or approved) are required"))
	}
	listed := map[string]bool{}
	for _, dep := range d.Dependencies {
		bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(dep.ID+": "+format, a...)) }
		if listed[dep.ID] {
			bad("listed twice")
		}
		listed[dep.ID] = true
		if dep.Title == "" || strings.TrimSpace(dep.Brought) == "" {
			bad("title and brought are required")
		}
		if dep.Bundled != "deploy/bundled/"+dep.ID {
			bad("bundled must be deploy/bundled/%s", dep.ID)
		} else if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(dep.Bundled), "kustomization.yaml")); err != nil {
			bad("%s has no kustomization", dep.Bundled)
		}
		if len(dep.Controls) == 0 {
			bad("no controls")
		}
		seen := map[string]bool{}
		for _, c := range dep.Controls {
			cbad := func(format string, a ...any) { bad(c.ID+": "+format, a...) }
			if !controlIDRE.MatchString(c.ID) {
				cbad("not an OSCAL control id")
			}
			if seen[c.ID] {
				cbad("stated twice")
			}
			seen[c.ID] = true
			if strings.TrimSpace(c.Statement) == "" {
				cbad("no statement")
			}
			if strings.TrimSpace(c.Hardening) == "" {
				cbad("no hardening guidance")
			}
			providerOnly := true
			for _, m := range DependencyModes {
				switch c.Responsibility[m] {
				case Provider:
				case Shared, Customer:
					providerOnly = false
				default:
					cbad("responsibility in %s mode must be provider, shared or customer", m)
				}
			}
			if len(c.Responsibility) != len(DependencyModes) {
				cbad("responsibility must name exactly the modes %v", DependencyModes)
			}
			if !providerOnly && strings.TrimSpace(c.Customer) == "" {
				cbad("shared or customer responsibility without the customer's part")
			}
			if providerOnly && c.Customer != "" {
				cbad("a customer part for a provider-only control")
			}
			if len(c.Evidence.Code) == 0 || len(c.Evidence.Tests) == 0 {
				cbad("evidence needs code and tests")
			}
			for _, p := range c.Evidence.Code {
				if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(p))); err != nil {
					cbad("evidence %s does not exist", p)
				}
			}
			for _, ref := range c.Evidence.Tests {
				if !testExists(root, ref) {
					cbad("evidence test %s does not exist", ref)
				}
			}
		}
	}
	entries, err := os.ReadDir(filepath.Join(root, "deploy", "bundled"))
	if err != nil {
		errs = append(errs, err)
	}
	for _, e := range entries {
		if e.IsDir() && !listed[e.Name()] {
			errs = append(errs, fmt.Errorf("deploy/bundled/%s: a bundled dependency without its responsibilities", e.Name()))
		}
	}
	return errors.Join(errs...)
}

// ReadDependencies reads and checks root's dependencies file; with release
// set a draft is refused, as for the statements (AC-44).
func ReadDependencies(file, root string, release bool) (*Dependencies, error) {
	b, err := os.ReadFile(file) // #nosec G304 -- the repository's file
	if err != nil {
		return nil, err
	}
	d, err := LoadDependencies(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if err := CheckDependencies(d, root); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if release && d.Status != Approved {
		return nil, fmt.Errorf("%s: status %q: a release publishes only signed-off responsibilities (status approved)", file, d.Status)
	}
	return d, nil
}
