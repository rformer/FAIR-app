package preflight

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
)

// PlatformsFile is the supported platforms list in a package
// (deploy/platforms.json; internal/airgap writes it, design §3.17).
const PlatformsFile = "platforms.json"

// Platforms is what kubernetes_version reads of platforms.json
// (fair.platforms.v1): the minimum and tested Kubernetes minors and the
// supported distributions. internal/airgap.ParsePlatforms checks the file
// strictly when the release is built; TestPlatformsMatchAirgap holds the
// two readings equal.
type Platforms struct {
	Minimum       string   // 1.NN
	Tested        []string // 1.NN each
	Distributions []string // names: kubernetes, rke2, openshift, ...
}

var platformMinorRE = regexp.MustCompile(`^1\.([0-9]{2})$`)

// ParsePlatforms reads platforms.json.
func ParsePlatforms(b []byte) (*Platforms, error) {
	var doc struct {
		Format     string `json:"format"`
		Kubernetes struct {
			Minimum string   `json:"minimum"`
			Tested  []string `json:"tested"`
		} `json:"kubernetes"`
		Distributions []struct {
			Name string `json:"name"`
		} `json:"distributions"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("preflight: %s: %w", PlatformsFile, err)
	}
	if doc.Format != "fair.platforms.v1" {
		return nil, fmt.Errorf("preflight: %s: format %q", PlatformsFile, doc.Format)
	}
	p := &Platforms{Minimum: doc.Kubernetes.Minimum, Tested: doc.Kubernetes.Tested}
	for _, d := range doc.Distributions {
		p.Distributions = append(p.Distributions, d.Name)
	}
	if _, ok := minorOf(p.Minimum); !ok || len(p.Tested) == 0 || len(p.Distributions) == 0 {
		return nil, errors.New("preflight: " + PlatformsFile + ": kubernetes.minimum, kubernetes.tested and distributions are required")
	}
	for _, v := range p.Tested {
		if _, ok := minorOf(v); !ok {
			return nil, fmt.Errorf("preflight: %s: tested version %q", PlatformsFile, v)
		}
	}
	return p, nil
}

// newest is the newest tested minor.
func (p *Platforms) newest() int {
	n := 0
	for _, v := range p.Tested {
		if m, ok := minorOf(v); ok && m > n {
			n = m
		}
	}
	return n
}

func (p *Platforms) supports(distribution string) bool {
	return slices.Contains(p.Distributions, distribution)
}

// minorOf returns NN of "1.NN".
func minorOf(v string) (int, bool) {
	m := platformMinorRE.FindStringSubmatch(v)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	return n, err == nil
}

// kubeMinorRE reads the minor of a Kubernetes version string: v1.34.2,
// v1.34.2+rke2r1, v1.31.4-eks-2d5f260, 1.34.
var kubeMinorRE = regexp.MustCompile(`^v?1\.([0-9]+)(\.|$|[-+])`)

// kubeMinor returns the minor of a Kubernetes version string.
func kubeMinor(v string) (int, bool) {
	m := kubeMinorRE.FindStringSubmatch(v)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	return n, err == nil
}
