package preflight

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/scanner/kube"
)

// F-014 T-18d (design §3.4, "The in-cluster hook sees the install's
// decisions", decided 2026-12-03): fairctl writes the install's recorded
// overrides and attestations (never a secret) to the ConfigMap
// fair-install-decisions in fair-platform before the chart (step 7); the
// in-cluster preflight hook reads it by name (its RBAC: get on that one
// ConfigMap by resourceName) and applies them as the CLI preflight does,
// so `fairctl install` and `upgrade` pass where the CLI preflight passed.
// A bare `helm install` has none: no overrides or attestations.

// The ConfigMap and its one key.
const (
	InstallDecisionsConfigMap = "fair-install-decisions"
	InstallDecisionsNamespace = "fair-platform"
	InstallDecisionsKey       = "decisions.json"
	// InstallDecisionsFormat is the document's format.
	InstallDecisionsFormat = "fair.install-hook-decisions.v1"
)

// InstallDecisions is what the hook takes from the install's decisions.
type InstallDecisions struct {
	Format string `json:"format"`
	// Mode and Profile are the install's: the mode must be the chart's,
	// the profile places the FIPS hard floor (HardFloor).
	Mode    string `json:"mode"`
	Profile string `json:"profile"`
	// Overrides are the install's (the decisions' and the command line's),
	// applied as the CLI applies them: never on the hard floor, never in
	// SaaS.
	Overrides []Override `json:"overrides"`
	// Attestations are the decisions' attested facts, by key
	// (attestation.secrets_encryption, ...) and reason. The checks use
	// secrets_encryption (secret_store), as the CLI preflight does.
	Attestations map[string]string `json:"attestations"`
}

// Attestation keys.
const (
	AttestSecretsEncryption = "attestation.secrets_encryption"
	AttestPodSecurity       = "attestation.pod_security"
	AttestPostgresFIPS      = "attestation.postgres_fips"
	AttestNodeFIPS          = "node_fips"
	attestStoragePrefix     = "attestation.storage_encryption."
)

// InstallDecisionsOf builds the document from the decisions and the
// install's overrides.
func InstallDecisionsOf(d *installer.Decisions, overrides []Override) *InstallDecisions {
	a := map[string]string{}
	at := d.Attestations
	for k, v := range map[string]*installer.Attestation{AttestSecretsEncryption: at.SecretsEncryption, AttestPodSecurity: at.PodSecurity,
		AttestPostgresFIPS: at.PostgresFIPS} {
		if v != nil {
			a[k] = v.Reason
		}
	}
	for _, c := range at.StorageEncryption {
		a[attestStoragePrefix+c.Class] = c.Reason
	}
	if d.NodeFIPS.Evidence == "attest" {
		a[AttestNodeFIPS] = d.NodeFIPS.Reason
	}
	ovs := slices.Clone(overrides)
	if ovs == nil {
		ovs = []Override{}
	}
	return &InstallDecisions{Format: InstallDecisionsFormat, Mode: d.Mode, Profile: d.Profile, Overrides: ovs, Attestations: a}
}

// ErrSecretLooking refuses a document any string of which looks secret.
var ErrSecretLooking = errors.New("preflight: the install decisions for the hook hold a value that looks secret")

// check refuses an incomplete document or one with a secret-looking string.
func (d *InstallDecisions) check() error {
	if d.Format != InstallDecisionsFormat {
		return fmt.Errorf("preflight: the install decisions' format is %q, not %s", d.Format, InstallDecisionsFormat)
	}
	if !slices.Contains(Modes, d.Mode) {
		return fmt.Errorf("preflight: the install decisions' mode %q", d.Mode)
	}
	strs := []string{d.Mode, d.Profile}
	for _, o := range d.Overrides {
		if o.Check == "" || o.Subject == "" || o.Reason == "" {
			return errors.New("preflight: an override of the install decisions lacks its check, subject or reason")
		}
		strs = append(strs, o.Check, o.Subject, o.Reason)
	}
	for k, v := range d.Attestations {
		strs = append(strs, k, v)
	}
	for _, s := range strs {
		if installer.LooksSecret(s) {
			return ErrSecretLooking
		}
	}
	return nil
}

// Data is the ConfigMap's data.
func (d *InstallDecisions) Data() (map[string]string, error) {
	if err := d.check(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	return map[string]string{InstallDecisionsKey: string(b)}, nil
}

// ParseInstallDecisions reads the ConfigMap's document (strict).
func ParseInstallDecisions(b []byte) (*InstallDecisions, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var d InstallDecisions
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("preflight: the install decisions: %w", err)
	}
	if err := d.check(); err != nil {
		return nil, err
	}
	return &d, nil
}

// ObjectGetter reads one object by name (kube.Client).
type ObjectGetter interface {
	Get(ctx context.Context, r kube.Resource, namespace, name string) (kube.Object, error)
}

// ReadInstallDecisions reads fair-install-decisions through g: nil, nil
// when it does not exist (a bare helm install).
func ReadInstallDecisions(ctx context.Context, g ObjectGetter) (*InstallDecisions, error) {
	o, err := g.Get(ctx, kube.ConfigMaps, InstallDecisionsNamespace, InstallDecisionsConfigMap)
	if errors.Is(err, kube.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("preflight: reading %s: %w", InstallDecisionsConfigMap, err)
	}
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(o.Raw, &cm); err != nil {
		return nil, fmt.Errorf("preflight: %s: %w", InstallDecisionsConfigMap, err)
	}
	doc, ok := cm.Data[InstallDecisionsKey]
	if !ok {
		return nil, fmt.Errorf("preflight: %s has no %s", InstallDecisionsConfigMap, InstallDecisionsKey)
	}
	return ParseInstallDecisions([]byte(doc))
}
