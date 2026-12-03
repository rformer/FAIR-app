package preflight

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rformer/fair-app/internal/releasemanifest"
	"github.com/rformer/fair-app/internal/scanner/objreader"
)

// F-014 T-19 (F-014-AC-15, AC-19; design §3.2): the in-cluster preflight,
// the chart's pre-install and pre-upgrade hook (`fairctl preflight
// -in-cluster`). It runs the registry of Checks over the cluster as the
// CLI preflight does, with what the hook carries in place of a verified
// package and the install decisions:
//
//   - the release's rendered objects, from the hook ConfigMap the chart
//     renders with the release's own values (internal/fleet's
//     PreflightRelease, mounted at InClusterDir);
//   - the release manifest the chart was rendered with (its SHA-256 is the
//     one Chart.yaml records), for the image and RBAC checks: part of the
//     chart, as trustworthy as the chart's own objects, not re-verified
//     with the release key (fairctl verifies the package, design §3.5);
//   - platforms.json, for kubernetes_version;
//   - the key store, read from the objects (KeyStoreOf).
//
// The install decisions come from fairctl's ConfigMap fair-install-decisions
// (ReadInstallDecisions, F-014 T-18d): the overrides, the profile and the
// attestations fairctl install recorded. A bare Helm install has none: no
// overrides (every failed finding refuses), no attestations (secrets
// encryption, node FIPS by label are what the cluster shows). The hook
// runs no dependency checks. The report says in_cluster.

// The in-cluster files: where the hook mounts the release ConfigMap, and
// the OpenBao CA (fairctl's ConfigMap openbao-ca, optional).
const (
	InClusterDir       = "/etc/fair/release"
	InClusterOpenBaoCA = "/etc/openbao/ca/ca.crt"
)

// The release ConfigMap's keys (internal/fleet's Preflight*Key; held equal
// by TestInClusterKeysMatchChart).
const (
	InClusterObjectsKey        = "objects.yaml"
	InClusterReleaseKey        = "release"
	InClusterManifestKey       = "release-manifest.json"
	InClusterManifestDigestKey = "release-manifest.sha256"
	InClusterPlatformsKey      = "platforms.json"
)

// InClusterRelease is what the hook carries.
type InClusterRelease struct {
	Release string
	// Objects are the release's rendered objects (a hook among them is
	// dropped as Helm applies it apart: objreader.Applied).
	Objects []map[string]any
	// Manifest is the chart's release manifest (nil: the chart carries
	// none, and the image and RBAC checks cannot run).
	Manifest *releasemanifest.Manifest
	// Platforms is platforms.json (nil: none carried).
	Platforms *Platforms
}

// ReadInClusterRelease reads the hook's release ConfigMap mounted at dir.
func ReadInClusterRelease(dir string) (*InClusterRelease, error) {
	read := func(key string) ([]byte, bool, error) {
		b, err := os.ReadFile(filepath.Join(dir, key)) // #nosec G304 -- the hook's mounted ConfigMap
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return b, err == nil, err
	}
	rel, ok, err := read(InClusterReleaseKey)
	if err != nil || !ok {
		return nil, fmt.Errorf("preflight: the hook's release (%s): %w", filepath.Join(dir, InClusterReleaseKey), orMissing(err))
	}
	r := &InClusterRelease{Release: strings.TrimSpace(string(rel))}
	if r.Release == "" {
		return nil, errors.New("preflight: the hook's release is empty")
	}
	objs, ok, err := read(InClusterObjectsKey)
	if err != nil || !ok {
		return nil, fmt.Errorf("preflight: the release's objects (%s): %w", InClusterObjectsKey, orMissing(err))
	}
	if r.Objects, err = objreader.DecodeYAML(bytes.NewReader(objs)); err != nil {
		return nil, fmt.Errorf("preflight: the release's objects: %w", err)
	}
	if len(r.Objects) == 0 {
		return nil, errors.New("preflight: the release's objects are empty")
	}
	if m, ok, err := read(InClusterManifestKey); err != nil {
		return nil, err
	} else if ok {
		d, _, err := read(InClusterManifestDigestKey)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(m)
		if got := hex.EncodeToString(sum[:]); got != strings.TrimSpace(string(d)) {
			return nil, fmt.Errorf("preflight: the release manifest's SHA-256 is %s, the chart records %q", got, strings.TrimSpace(string(d)))
		}
		dec := json.NewDecoder(bytes.NewReader(m))
		dec.DisallowUnknownFields()
		var man releasemanifest.Manifest
		if err := dec.Decode(&man); err != nil {
			return nil, fmt.Errorf("preflight: the release manifest: %w", err)
		}
		if err := man.Validate(); err != nil {
			return nil, err
		}
		if man.Release != r.Release {
			return nil, fmt.Errorf("preflight: the release manifest is %s's, the chart %s's", man.Release, r.Release)
		}
		r.Manifest = &man
	}
	if p, ok, err := read(InClusterPlatformsKey); err != nil {
		return nil, err
	} else if ok {
		if r.Platforms, err = ParsePlatforms(p); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func orMissing(err error) error {
	if err == nil {
		return os.ErrNotExist
	}
	return err
}

// KeyStoreOf reads the key store from the release's objects: OpenBao when a
// workload runs the OpenBao Agent (deploy/k8s/keys/openbao), bundled when
// the release runs the OpenBao servers; otherwise Kubernetes Secrets. The
// address is the agents' (BundledOpenBaoAddress, the only one the chart's
// agents use).
func KeyStoreOf(objs []map[string]any) KeyStore {
	var ks KeyStore
	ks.Kind = KeyStoreSecrets
	for _, o := range objs {
		md, _ := o["metadata"].(map[string]any)
		if o["kind"] == "StatefulSet" && md["name"] == "openbao" && md["namespace"] == "openbao" {
			ks.Bundled = true
		}
		spec, _ := dig(o, "spec", "template", "spec").(map[string]any)
		for _, list := range []string{"initContainers", "containers"} {
			cs, _ := spec[list].([]any)
			for _, c := range cs {
				if n, _ := dig(c, "name").(string); n == "openbao-agent" {
					ks.Kind = KeyStoreOpenBao
				}
			}
		}
	}
	if ks.Kind != KeyStoreOpenBao {
		ks.Bundled = false
	}
	return ks
}
