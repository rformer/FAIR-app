package preflight

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"github.com/rformer/fair-app/internal/scanner"
	"github.com/rformer/fair-app/internal/scanner/checks"
	"github.com/rformer/fair-app/internal/scanner/kube"
	"github.com/rformer/fair-app/internal/scanner/objreader"
)

// What the release itself creates (design §3.7, decided 2026-11-27). Before
// install, the endpoints the release's own Services and ingress will expose
// cannot be reached, and node FIPS evidence that only fips-probe gives
// cannot exist: preflight reports those findings not assessed ("not
// assessed before install": shown, never passed, never refusing). It does so
// by classifying the drift checks' findings, never by changing F-015's
// rules: the check runs as the scanner runs it, and only a finding whose
// subject is one of the release's objects still to be created, and that
// says only that it could not be assessed, is marked. An endpoint that
// already exists is probed and its findings stand; a node FIPS attestation
// still counts (an observation, not a finding). Purpose upgrade assesses
// everything as the drift scanner does (no release context); purpose
// check, preflight alone ahead of an install (AC-21: the same report), is
// classified as install.
//
// The chart's in-cluster hook in pre-install (decided 2026-12-03; F-014
// T-18d) marks every one of the release's own endpoints not assessed when
// it could only not be reached, served or not: fairctl install applies part
// of the release (the bundled dependencies) before the chart, so the hook
// sees as served what the CLI preflight saw as still to be created. Any
// other finding on them (plaintext, an old protocol, a weak suite) stands.

// Not-assessed reasons.
const (
	NotAssessedEndpoint = "not assessed before install: the release creates this endpoint"
	NotAssessedNodeFIPS = "not assessed before install: only fips-probe, which the release deploys, verifies node FIPS"
)

// releaseContext is what the release creates that the cluster does not yet
// serve.
type releaseContext struct {
	endpoints map[string]bool // host:port of the release's Services not yet served, and of its ingress
	fipsProbe bool            // the release deploys fips-probe and the cluster runs none yet
}

// newReleaseContext reads, for a purpose that is not upgrade, which of the
// release's endpoints and probes the live cluster does not have yet (the
// in-cluster hook: every endpoint of the release). A read the cluster
// refuses counts as existing (its findings then stand).
func newReleaseContext(ctx context.Context, purpose string, inCluster bool, live scanner.Reader, objs []map[string]any, ingress []string) *releaseContext {
	if purpose == PurposeUpgrade {
		return nil
	}
	rc := &releaseContext{endpoints: map[string]bool{}}
	liveNames := map[string]map[string]bool{} // resource/namespace -> names, nil: unknown (treated as existing)
	existing := func(res kube.Resource, ns, name string) bool {
		key := res.String() + "/" + ns
		names, ok := liveNames[key]
		if !ok {
			objs, _, err := live.List(ctx, res, ns)
			if err == nil {
				names = map[string]bool{}
				for _, o := range objs {
					names[o.Metadata.Name] = true
				}
			}
			liveNames[key] = names
		}
		return names == nil || names[name]
	}
	for _, o := range objs {
		if objreader.IsHook(o) {
			continue
		}
		ns, name := str(o, "metadata", "namespace"), str(o, "metadata", "name")
		switch o["kind"] {
		case "Service":
			if str(o, "spec", "type") == "ExternalName" || !inCluster && existing(kube.Services, ns, name) {
				continue
			}
			ports, _ := dig(o, "spec", "ports").([]any)
			for _, p := range ports {
				if proto := str(p, "protocol"); proto != "" && proto != "TCP" {
					continue
				}
				rc.endpoints[net.JoinHostPort(name+"."+ns+".svc", fmt.Sprint(dig(p, "port")))] = true
			}
		case "DaemonSet":
			if fipsProbeWorkload(o) && !existing(kube.DaemonSets, ns, name) {
				rc.fipsProbe = true
			}
		}
	}
	for _, e := range ingress {
		rc.endpoints[e] = true
	}
	return rc
}

// fipsProbeWorkload reports whether a workload is fips-probe's.
func fipsProbeWorkload(o map[string]any) bool {
	return str(o, "metadata", "name") == "fips-probe" || str(o, "spec", "template", "metadata", "labels", "app.kubernetes.io/name") == "fips-probe"
}

// endpointPending: a finding about one of the release's endpoints still to
// be created that says only that the endpoint could not be reached
// (tls_endpoints; secret_store's bundled OpenBao).
func endpointPending(f Finding, rc *releaseContext) string {
	var d struct {
		Endpoint string   `json:"endpoint"`
		Problems []string `json:"problems"`
	}
	if json.Unmarshal(f.Detail, &d) != nil || !rc.endpoints[d.Endpoint] || len(d.Problems) == 0 {
		return ""
	}
	for _, p := range d.Problems {
		if !strings.HasPrefix(p, "unreachable") {
			return ""
		}
	}
	return NotAssessedEndpoint
}

// driftPending classifies the drift checks' findings not assessed before
// install.
var driftPending = map[string]func(Finding, *releaseContext) string{
	"tls_endpoints": endpointPending,
	"node_fips": func(f Finding, rc *releaseContext) string {
		var d struct{ Probe, Label string }
		if !rc.fipsProbe || json.Unmarshal(f.Detail, &d) != nil || d.Probe != checks.ProbeAbsent || d.Label == "attested" {
			return ""
		}
		return NotAssessedNodeFIPS
	},
}

func str(v any, path ...string) string {
	s, _ := dig(v, path...).(string)
	return s
}
