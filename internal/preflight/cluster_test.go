package preflight

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/rformer/fair-app/internal/airgap"
	"github.com/rformer/fair-app/internal/scanner/checks"
	"github.com/rformer/fair-app/internal/scanner/kube"
	"github.com/rformer/fair-app/internal/scanner/objreader"
)

// The preflight's reading of platforms.json is internal/airgap's.
func TestPlatformsMatchAirgap(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, "deploy", PlatformsFile))
	if err != nil {
		t.Fatal(err)
	}
	want, err := airgap.ParsePlatforms(b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePlatforms(b)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range want.Distributions {
		names = append(names, d.Name)
	}
	if got.Minimum != want.Kubernetes.Minimum || !slices.Equal(got.Tested, want.Kubernetes.Tested) || !slices.Equal(got.Distributions, names) {
		t.Fatalf("preflight %+v, airgap %+v", got, want)
	}
	for _, bad := range []string{`{}`, `{"format":"fair.platforms.v1","kubernetes":{"minimum":"2.1","tested":["1.34"]},"distributions":[{"name":"x"}]}`,
		`{"format":"fair.platforms.v1","kubernetes":{"minimum":"1.29","tested":[]},"distributions":[{"name":"x"}]}`} {
		if _, err := ParsePlatforms([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for v, want := range map[string]int{"v1.34.2": 34, "v1.34.2+rke2r1": 34, "v1.31.4-eks-2d5f260": 31, "1.29": 29, "v1.7": 7} {
		if got, ok := kubeMinor(v); !ok || got != want {
			t.Errorf("kubeMinor(%s) = %d %v", v, got, ok)
		}
	}
	if _, ok := kubeMinor("v2.0.0"); ok {
		t.Error("kubeMinor accepted v2")
	}
}

// runInstalled runs the preflight over a distribution fixture as installed
// (the whole fixture served by a recording API server).
func runInstalled(t *testing.T, distro, variant, mode, purpose string) (*Report, fixture) {
	t.Helper()
	f := loadFixture(t, distro, variant)
	applied, err := objreader.Applied(f.all)
	if err != nil {
		t.Fatal(err)
	}
	api := newAPIServer(t, set(t, applied, f.notServed), f.version)
	rep, err := Run(context.Background(), Options{Live: api.client(t), Config: checks.Config{Manifest: fixtureManifest(t), Dial: routes(t, applied)},
		Scope: fixtureScope, Release: "1.0.0", Purpose: purpose, Mode: mode, Profile: "fedramp-moderate", Cluster: clusterOptions(t, distro, variant)})
	if err != nil {
		t.Fatal(err)
	}
	api.readOnly(t)
	return rep, f
}

func checkOf(t *testing.T, r *Report, id string) CheckResult {
	t.Helper()
	for _, c := range r.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no check %s", id)
	return CheckResult{}
}

func subjects(c CheckResult) []string {
	var out []string
	for _, f := range c.Findings {
		out = append(out, f.Subject)
	}
	slices.Sort(out)
	return out
}

// T-14 (AC-16, AC-17; design §3.7, D-OQ6): every cluster check over the
// distribution fixtures for kind, OpenShift and RKE2 (F-015's fixtures with
// the cluster facts of testdata/), pass and fail: what each finds, the
// passing subjects' observations, and that none is on the hard floor.
func TestClusterChecks(t *testing.T) {
	want := map[string]map[string][]string{ // distribution -> check -> failing subjects of the fail fixture
		"kind": {
			"kubernetes_version": {"cluster/version", "node/fair-control-plane"},
			"network_plugin":     {"cluster/network-plugin"},
			"admission_policy":   {"namespace/fair-platform"},
			"secret_store":       {"keystore/secrets-encryption"},
			"clock_skew":         {"node/fair-control-plane"},
		},
		"openshift": {
			"kubernetes_version": {"cluster/version"},
			"network_plugin":     {"cluster/network-plugin"},
			"admission_policy":   {"namespace/fair-platform"},
			"secret_store":       {"keystore/secrets-encryption"},
		},
		"rke2": {
			"kubernetes_version": {"cluster/distribution"},
			"network_plugin":     {"cluster/network-plugin"},
			"admission_policy":   {"namespace/fair-platform"},
			"secret_store":       {"keystore/secrets-encryption"},
		},
	}
	observed := map[string]map[string]string{ // distribution -> check/subject -> method on the pass fixture
		"kind":      {"network_plugin cluster/network-plugin": "recognized", "secret_store keystore/secrets-encryption": "attested", "kubernetes_version cluster/distribution": "verified"},
		"openshift": {"network_plugin cluster/network-plugin": "recognized", "secret_store keystore/secrets-encryption": "verified", "kubernetes_version cluster/distribution": "verified"},
		"rke2":      {"network_plugin cluster/network-plugin": "recognized", "secret_store keystore/secrets-encryption": "attested", "kubernetes_version cluster/distribution": "verified"},
	}
	distribution := map[string]string{"kind": "kubernetes", "openshift": "openshift", "rke2": "rke2"}
	cluster := []string{"kubernetes_version", "network_plugin", "admission_policy", "secret_store", "clock_skew"}
	for _, d := range distributions {
		t.Run(d.name+"/pass", func(t *testing.T) {
			for _, mode := range []string{ModeSelfHosted, ModeAirGapped} {
				r, _ := runInstalled(t, d.name, "pass", mode, PurposeUpgrade)
				for _, id := range append(slices.Clone(cluster), "no_egress") {
					c := checkOf(t, r, id)
					wantResult := ResultPassed
					if id == "no_egress" && mode != ModeAirGapped {
						wantResult = ResultNotApplicable
					}
					if c.Result != wantResult || c.Source != SourcePreflight {
						t.Errorf("%s %s: %s %s %+v", mode, id, c.Result, c.Error, c.Findings)
					}
				}
				for key, method := range observed[d.name] {
					id, subject, _ := strings.Cut(key, " ")
					c := checkOf(t, r, id)
					if !slices.ContainsFunc(c.Observations, func(o Observation) bool { return o.Subject == subject && o.Method == method }) {
						t.Errorf("%s: no %s observation of %s: %+v", id, method, subject, c.Observations)
					}
				}
				dist := checkOf(t, r, "kubernetes_version").Observations
				if !slices.ContainsFunc(dist, func(o Observation) bool {
					return o.Subject == "cluster/distribution" && strings.Contains(string(o.Detail), `"distribution":"`+distribution[d.name]+`"`)
				}) {
					t.Errorf("distribution: %+v", dist)
				}
			}
		})
		t.Run(d.name+"/fail", func(t *testing.T) {
			r, _ := runInstalled(t, d.name, "fail", ModeSelfHosted, PurposeUpgrade)
			for _, id := range cluster {
				c := checkOf(t, r, id)
				w := want[d.name][id]
				if got := subjects(c); !slices.Equal(got, w) {
					t.Errorf("%s: findings %v, want %v (%s %s)", id, got, w, c.Result, c.Error)
				}
				if len(w) == 0 && c.Result != ResultPassed {
					t.Errorf("%s: %s", id, c.Result)
				}
				for _, f := range c.Findings {
					if f.HardFloor || HardFloor(id, f, Context{Mode: ModeSelfHosted, Profile: "fedramp-moderate"}) {
						t.Errorf("%s %s on the hard floor", id, f.Subject)
					}
				}
			}
			if r.Result != Refused {
				t.Errorf("result %s", r.Result)
			}
		})
	}
	// The fail fixtures' particulars.
	r, _ := runInstalled(t, "kind", "fail", ModeSelfHosted, PurposeUpgrade)
	if d := string(checkOf(t, r, "network_plugin").Findings[0].Detail); !strings.Contains(d, "kindnet") || !strings.Contains(d, "does not enforce") {
		t.Errorf("kindnet: %s", d)
	}
	r, _ = runInstalled(t, "openshift", "fail", ModeSelfHosted, PurposeUpgrade)
	if f := checkOf(t, r, "kubernetes_version").Findings[0]; f.Severity != "medium" || !strings.Contains(string(f.Detail), "newer than the newest tested") {
		t.Errorf("a newer minor: %+v", f)
	}
	if d := string(checkOf(t, r, "admission_policy").Findings[0].Detail); !strings.Contains(d, "fail-open") {
		t.Errorf("fail-open: %s", d)
	}
	if d := string(checkOf(t, r, "secret_store").Findings[0].Detail); !strings.Contains(d, `"apiserver_encryption":"identity"`) {
		t.Errorf("identity: %s", d)
	}
	r, _ = runInstalled(t, "rke2", "fail", ModeSelfHosted, PurposeUpgrade)
	if d := string(checkOf(t, r, "kubernetes_version").Findings[0].Detail); !strings.Contains(d, `"distribution":"k3s"`) {
		t.Errorf("k3s: %s", d)
	}
}

// freshCluster is a pass fixture before install: the cluster's own objects
// live, and as the release, the fixture's platform objects except the pods
// (they exist only once the workloads run), with fips-probe's DaemonSet.
func freshCluster(t *testing.T, distro string) (live, release []map[string]any, f fixture) {
	t.Helper()
	f = loadFixture(t, distro, "pass")
	for _, o := range f.all {
		switch {
		case !platform(o):
			live = append(live, o)
		case o["kind"] != "Pod":
			release = append(release, o)
		}
	}
	release = append(release, map[string]any{"apiVersion": "apps/v1", "kind": "DaemonSet",
		"metadata": map[string]any{"name": "fips-probe", "namespace": "fair-fips-probe", "labels": map[string]any{"app.kubernetes.io/name": "fips-probe"}},
		"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app.kubernetes.io/name": "fips-probe"}},
			"spec": map[string]any{"containers": []any{map[string]any{"name": "fips-probe", "image": "ghcr.io/rformer/fair-fips-probe@sha256:5555555555555555555555555555555555555555555555555555555555555555"}}}}}})
	return live, release, f
}

// noRoute dials nothing: before install the release's Services do not
// resolve.
func noRoute(context.Context, string) (net.Conn, error) { return nil, errors.New("no such host") }

// T-14 (design §3.7, "What the release itself creates"): a fresh kind,
// OpenShift or RKE2 cluster passes preflight install (and check, the same
// report) with the release's own endpoints and probe-evidenced node FIPS
// shown as not assessed; an upgrade assesses them and refuses; an endpoint
// that already exists is still probed, and a FIPS attestation still counts.
func TestFreshClusterInstall(t *testing.T) {
	schema := reportSchema(t)
	for _, d := range distributions {
		t.Run(d.name, func(t *testing.T) {
			live, release, f := freshCluster(t, d.name)
			run := func(live, release []map[string]any, purpose string) *Report {
				api := newAPIServer(t, set(t, live, f.notServed), f.version)
				r, err := Run(context.Background(), Options{Live: api.client(t), Objects: release, Scope: fixtureScope,
					Config:  checks.Config{Manifest: fixtureManifest(t), PSADefault: d.psaDefault, Dial: noRoute},
					Release: "1.0.0", Purpose: purpose, Mode: ModeSelfHosted, Profile: "fedramp-moderate", Cluster: clusterOptions(t, d.name, "pass")})
				if err != nil {
					t.Fatal(err)
				}
				api.readOnly(t)
				return r
			}
			for _, purpose := range []string{PurposeInstall, PurposeCheck} {
				r := run(live, release, purpose)
				if r.Result != Passed {
					t.Fatalf("%s: result %s, failures %v", purpose, r.Result, r.Failures())
				}
				tlsC := checkOf(t, r, "tls_endpoints")
				if tlsC.Result != ResultNotAssessed || len(tlsC.Findings) == 0 {
					t.Fatalf("%s: tls_endpoints %s %+v", purpose, tlsC.Result, tlsC.Findings)
				}
				for _, fd := range tlsC.Findings {
					if !fd.NotAssessed || fd.NotAssessedReason != NotAssessedEndpoint || fd.Overridden {
						t.Errorf("%+v", fd)
					}
				}
				fips := checkOf(t, r, "node_fips")
				switch d.name {
				case "rke2": // the server's FIPS is the probe's to verify; the agent is attested
					if fips.Result != ResultNotAssessed || !slices.Equal(subjects(fips), []string{"node/rke2-server-0"}) || fips.Findings[0].NotAssessedReason != NotAssessedNodeFIPS ||
						!fips.Findings[0].HardFloor {
						t.Errorf("node_fips %s %+v", fips.Result, fips.Findings)
					}
					if !slices.ContainsFunc(fips.Observations, func(o Observation) bool { return o.Subject == "node/rke2-agent-1" && o.Method == "attested" }) {
						t.Errorf("the attested agent: %+v", fips.Observations)
					}
				default: // attested nodes: passed, attested
					if fips.Result != ResultPassed || len(fips.Observations) == 0 || fips.Observations[0].Method != "attested" {
						t.Errorf("node_fips %s %+v", fips.Result, fips.Observations)
					}
				}
				rec, err := r.Record("00000000-0000-4000-8000-000000000000")
				if err != nil {
					t.Fatal(err)
				}
				inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(rec.Report))
				if err := schema.Validate(inst); err != nil {
					t.Fatalf("schema: %v", err)
				}
				// An override of a not-assessed finding has nothing to apply to.
				r.applyOverrides([]Override{{Check: "tls_endpoints", Subject: tlsC.Findings[0].Subject, Reason: "r"}})
				if o := r.Overrides[0]; o.Applied || o.Refusal != "not assessed before install" || r.Result != Passed {
					t.Errorf("%+v %s", o, r.Result)
				}
			}
			// Upgrade: the drift scanner's assessment, refused.
			if r := run(live, release, PurposeUpgrade); r.Result != Refused || checkOf(t, r, "tls_endpoints").Result != ResultFailed {
				t.Errorf("upgrade: %s", r.Result)
			}
			// An endpoint that already exists is probed: unreachable, it
			// stands (and refuses the install).
			var withIAM, rest []map[string]any
			withIAM = slices.Clone(live)
			for _, o := range release {
				if o["kind"] == "Service" && str(o, "metadata", "name") == "iam" {
					withIAM = append(withIAM, o)
					continue
				}
				rest = append(rest, o)
			}
			r := run(withIAM, rest, PurposeInstall)
			if r.Result != Refused || !slices.Equal(r.Failures(), [][2]string{{"tls_endpoints", "endpoint/iam.fair-platform.svc:443"}}) {
				t.Errorf("an existing endpoint: %s %v", r.Result, r.Failures())
			}
			// The release's own endpoint, already served (fairctl applied it
			// before the chart): the CLI probes it and it stands; the
			// in-cluster hook in pre-install marks it not assessed (F-014
			// T-18d, design §3.4).
			if r := run(withIAM, release, PurposeInstall); r.Result != Refused {
				t.Errorf("the CLI, a served release endpoint: %s %v", r.Result, r.Failures())
			}
			api := newAPIServer(t, set(t, withIAM, f.notServed), f.version)
			r, err := Run(context.Background(), Options{Live: api.client(t), Objects: release, Scope: fixtureScope,
				Config:  checks.Config{Manifest: fixtureManifest(t), PSADefault: d.psaDefault, Dial: noRoute},
				Release: "1.0.0", Purpose: PurposeInstall, Mode: ModeSelfHosted, Profile: "fedramp-moderate", Cluster: clusterOptions(t, d.name, "pass"),
				InCluster: true})
			if err != nil {
				t.Fatal(err)
			}
			if tlsC := checkOf(t, r, "tls_endpoints"); r.Result != Passed || tlsC.Result != ResultNotAssessed {
				t.Errorf("in-cluster, a served release endpoint: %s %v %s", r.Result, r.Failures(), tlsC.Result)
			}
		})
	}
}

// --- the network probe ----------------------------------------------------------

// fakeProbe is a cluster for the probe: it records every write and plays a
// network plugin that does or does not enforce NetworkPolicies, and an
// outside world that is or is not reachable.
type fakeProbe struct {
	enforces, egressOpen bool
	failCreate           string // a name whose creation fails

	mu      sync.Mutex
	objs    map[string]map[string]any // kind/ns/name
	created []string
	deleted []string
}

func (f *fakeProbe) Create(_ context.Context, obj map[string]any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := str(obj, "metadata", "name")
	if name == f.failCreate {
		return errors.New("forbidden")
	}
	if f.objs == nil {
		f.objs = map[string]map[string]any{}
	}
	k := fmt.Sprint(obj["kind"]) + "/" + str(obj, "metadata", "namespace") + "/" + name
	f.objs[k] = obj
	f.created = append(f.created, k)
	return nil
}

func (f *fakeProbe) Delete(_ context.Context, kind, ns, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := kind + "/" + ns + "/" + name
	delete(f.objs, k)
	f.deleted = append(f.deleted, k)
	return nil
}

func (f *fakeProbe) Pod(_ context.Context, ns, name string) (PodState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.objs["Pod/"+ns+"/"+name]; !ok {
		return PodState{}, errors.New("not found")
	}
	_, allowed := f.objs["NetworkPolicy/"+ns+"/"+probeAllowPolicy]
	reached := false
	switch name {
	case probeServer:
		return PodState{Phase: "Running", IP: "10.244.0.7"}, nil
	case probeDenyClient:
		reached = !f.enforces
	case probeAllowClient:
		reached = allowed
	case probeEgress:
		reached = f.egressOpen
	}
	if reached {
		return PodState{Phase: "Succeeded"}, nil
	}
	return PodState{Phase: "Failed"}, nil
}

func probeOptions(p *fakeProbe) *ProbeOptions {
	return &ProbeOptions{Cluster: p, Image: "ghcr.io/rformer/fair-fairctl@sha256:6666666666666666666666666666666666666666666666666666666666666666",
		Serve: []string{"fairctl", "netprobe", "serve"}, Connect: func(addr string) []string { return []string{"fairctl", "netprobe", "connect", addr} },
		EgressTarget: "198.51.100.10:443", Poll: time.Millisecond, Timeout: time.Second}
}

// D-OQ6: the probe pair runs only in an install given write access, creates
// only its own namespace, policies and restricted pods, deletes all of them
// in reverse order whatever happens, and decides network_plugin (and, air-
// gapped, no_egress) by what the client pods could reach. Read-only runs
// (check, upgrade) never write, even when given the probe.
func TestNetworkProbe(t *testing.T) {
	f := loadFixture(t, "kind", "pass")
	applied, err := objreader.Applied(f.all)
	if err != nil {
		t.Fatal(err)
	}
	run := func(p *fakeProbe, purpose, mode string) *Report {
		cl := clusterOptions(t, "kind", "pass")
		cl.NetworkProbe = probeOptions(p)
		r, err := Run(context.Background(), Options{Live: versioned{Reader: set(t, applied, f.notServed), version: f.version},
			Config: checks.Config{Manifest: fixtureManifest(t), Dial: routes(t, applied)}, Scope: fixtureScope,
			Release: "1.0.0", Purpose: purpose, Mode: mode, Profile: "fedramp-moderate", Cluster: cl})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	cleanedUp := func(t *testing.T, p *fakeProbe) {
		t.Helper()
		want := slices.Clone(p.created)
		slices.Reverse(want)
		if !slices.Equal(p.deleted, want) || len(p.objs) != 0 {
			t.Errorf("created %v, deleted %v, left %v", p.created, p.deleted, slices.Collect(maps.Keys(p.objs)))
		}
	}

	// Enforcing: verified.
	p := &fakeProbe{enforces: true}
	r := run(p, PurposeInstall, ModeSelfHosted)
	np := checkOf(t, r, "network_plugin")
	if np.Result != ResultPassed || len(np.Observations) != 1 || np.Observations[0].Method != "verified" {
		t.Fatalf("%s %+v %+v", np.Result, np.Findings, np.Observations)
	}
	want := []string{"Namespace//" + DefaultProbeNS, "NetworkPolicy/" + DefaultProbeNS + "/" + probeDenyPolicy, "Pod/" + DefaultProbeNS + "/" + probeServer,
		"Pod/" + DefaultProbeNS + "/" + probeDenyClient, "NetworkPolicy/" + DefaultProbeNS + "/" + probeAllowPolicy, "Pod/" + DefaultProbeNS + "/" + probeAllowClient}
	if !slices.Equal(p.created, want) {
		t.Errorf("created %v", p.created)
	}
	cleanedUp(t, p)

	// Every object is the probe's own and restricted.
	for _, obj := range ProbePlan(*probeOptions(p), ModeAirGapped, "10.244.0.7") {
		if obj["kind"] == "Namespace" {
			if str(obj, "metadata", "labels", "pod-security.kubernetes.io/enforce") != "restricted" {
				t.Errorf("namespace %v", obj["metadata"])
			}
			continue
		}
		if str(obj, "metadata", "namespace") != DefaultProbeNS || str(obj, "metadata", "labels", "app.kubernetes.io/name") != "fair-netprobe" {
			t.Errorf("not the probe's: %v", obj["metadata"])
		}
		if obj["kind"] == "Pod" {
			spec := dig(obj, "spec").(map[string]any)
			ctr := spec["containers"].([]any)[0].(map[string]any)
			if spec["automountServiceAccountToken"] != false || dig(spec, "securityContext", "runAsNonRoot") != true ||
				dig(ctr, "securityContext", "readOnlyRootFilesystem") != true || dig(ctr, "securityContext", "allowPrivilegeEscalation") != false {
				t.Errorf("pod not restricted: %v", spec)
			}
		}
		if str(obj, "metadata", "name") == probeDenyClient && !strings.Contains(fmt.Sprint(dig(obj, "spec", "containers")), "10.244.0.7:8443") {
			t.Errorf("the client does not connect to the server: %v", dig(obj, "spec", "containers"))
		}
	}

	// Not enforcing: a high finding, whatever the DaemonSets say (Calico).
	p = &fakeProbe{}
	np = checkOf(t, run(p, PurposeInstall, ModeSelfHosted), "network_plugin")
	if np.Result != ResultFailed || np.Findings[0].Severity != "high" || !strings.Contains(string(np.Findings[0].Detail), "not enforced") {
		t.Errorf("%s %+v", np.Result, np.Findings)
	}
	cleanedUp(t, p)

	// Air-gapped: the egress client; reaching out fails no_egress.
	p = &fakeProbe{enforces: true, egressOpen: true}
	r = run(p, PurposeInstall, ModeAirGapped)
	ne := checkOf(t, r, "no_egress")
	if !slices.Equal(subjects(ne), []string{"cluster/egress"}) || !slices.Contains(p.created, "Pod/"+DefaultProbeNS+"/"+probeEgress) {
		t.Errorf("%s %+v", ne.Result, ne.Findings)
	}
	cleanedUp(t, p)
	p = &fakeProbe{enforces: true}
	if ne := checkOf(t, run(p, PurposeInstall, ModeAirGapped), "no_egress"); ne.Result != ResultPassed || len(ne.Observations) != 1 {
		t.Errorf("%s %+v", ne.Result, ne.Findings)
	}

	// A step that fails: the probe could not run (an error, never passed),
	// and what it created is deleted.
	p = &fakeProbe{enforces: true, failCreate: probeAllowPolicy}
	np = checkOf(t, run(p, PurposeInstall, ModeSelfHosted), "network_plugin")
	if np.Result != ResultError || !strings.Contains(np.Error, "forbidden") {
		t.Errorf("%s %s", np.Result, np.Error)
	}
	cleanedUp(t, p)

	// Read-only purposes never write, and recognize instead.
	for _, purpose := range []string{PurposeCheck, PurposeUpgrade} {
		p = &fakeProbe{}
		np = checkOf(t, run(p, purpose, ModeSelfHosted), "network_plugin")
		if len(p.created) != 0 || np.Result != ResultPassed || np.Observations[0].Method != "recognized" {
			t.Errorf("%s: created %v, %s", purpose, p.created, np.Result)
		}
	}
	if _, err := RunNetworkProbe(context.Background(), ProbeOptions{Cluster: &fakeProbe{}}, ModeSelfHosted); err == nil {
		t.Error("a probe without an image or commands ran")
	}
}

// --- no_egress ---------------------------------------------------------------------

func TestReachesOutside(t *testing.T) {
	for _, c := range []struct {
		cidr   string
		except []string
		want   bool
	}{
		{"0.0.0.0/0", nil, true},
		{"0.0.0.0/0", []string{"10.96.0.0/12", "10.244.0.0/16", "169.254.0.0/16", "127.0.0.0/8"}, true}, // notify's and integrate's
		{"10.0.0.0/8", nil, false},
		{"10.20.0.0/16", nil, false},
		{"172.16.0.0/12", nil, false},
		{"192.168.1.0/24", nil, false},
		{"100.64.0.0/10", nil, false},
		{"8.8.8.8/32", nil, true},
		{"198.51.100.0/24", []string{"198.51.100.0/25", "198.51.100.128/25"}, false},
		{"198.51.100.0/24", []string{"198.51.100.0/25"}, true},
		{"::/0", nil, true},
		{"fd00::/8", nil, false},
		{"2001:db8::/32", nil, true},
	} {
		got, err := reachesOutside(c.cidr, c.except)
		if err != nil || got != c.want {
			t.Errorf("%s except %v: %v %v", c.cidr, c.except, got, err)
		}
	}
	if _, err := reachesOutside("10.0.0.0", nil); err == nil {
		t.Error("not a CIDR accepted")
	}
}

// no_egress (air-gapped): rules allowing every destination, ipBlocks
// reaching beyond the private ranges and proxy variables fail; port-only
// rules (the brought dependencies), private ipBlocks and pod selectors pass.
// The release's notify and integrate policies allow public addresses: an
// air-gapped install reports them (see the T-14 open item).
func TestNoEgress(t *testing.T) {
	objs, err := objreader.DecodeYAMLString(`
apiVersion: v1
kind: Namespace
metadata: { name: fair-platform }
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: ok, namespace: fair-platform }
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - ports: [{ port: 5432, protocol: TCP }]
    - to: [{ podSelector: { matchLabels: { app: nats } } }]
    - to: [{ ipBlock: { cidr: 10.20.0.0/16 } }]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: anywhere, namespace: fair-platform }
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress: [{}]
---
apiVersion: v1
kind: Pod
metadata:
  name: risk-5f6d7c8b9-ref00
  namespace: fair-platform
  labels: { pod-template-hash: 5f6d7c8b9 }
  ownerReferences: [{ kind: ReplicaSet, name: risk-5f6d7c8b9 }]
spec:
  containers: [{ name: risk, image: x, env: [{ name: HTTPS_PROXY, value: "http://proxy.example.com:3128" }, { name: no_proxy, value: ".svc" }] }]
`)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"notify.yaml", "integrate.yaml"} {
		for _, d := range yamlFile(t, filepath.Join(root, "deploy/k8s", file)) {
			if d["kind"] == "NetworkPolicy" {
				objs = append(objs, d)
			}
		}
	}
	in := Input{Reader: set(t, objs, nil), Scope: fixtureScope, Mode: ModeAirGapped, Release: objs}
	res, err := runNoEgress(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range res.Findings {
		got = append(got, f.Subject)
		if strings.Contains(f.DetailJSON, "proxy.example.com") {
			t.Errorf("a proxy value reported: %s", f.DetailJSON)
		}
	}
	slices.Sort(got)
	want := []string{"networkpolicy/fair-platform/anywhere", "networkpolicy/fair-platform/integrate-egress", "networkpolicy/fair-platform/notify-egress",
		"workload/fair-platform/Deployment/risk"}
	if !slices.Equal(got, want) {
		t.Errorf("findings %v, want %v", got, want)
	}
	for _, c := range Checks() {
		if c.ID == "no_egress" && (c.AppliesTo(ModeSelfHosted) || c.AppliesTo(ModeSaaS) || !c.AppliesTo(ModeAirGapped)) {
			t.Errorf("no_egress modes %v", c.Modes)
		}
	}
}

// --- clock_skew ---------------------------------------------------------------------

func TestClockSkew(t *testing.T) {
	base := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	in := func(offset time.Duration, profile string, bound time.Duration) Input {
		return Input{Reader: objreader.New(), Live: versioned{Reader: objreader.New(), at: func() time.Time { return base.Add(offset) }},
			Profile: profile, Cluster: ClusterOptions{MaxClockSkew: bound}, Now: func() time.Time { return base }}
	}
	for _, c := range []struct {
		offset, bound time.Duration
		profile       string
		fails         bool
	}{
		{0, 0, "fedramp-moderate", false},
		{4 * time.Minute, 0, "fedramp-moderate", false},
		{6 * time.Minute, 0, "fedramp-moderate", true},
		{-6 * time.Minute, 0, "fedramp-moderate", true},
		{6 * time.Minute, 0, "enterprise-baseline", true}, // its default is 5 minutes too
		{6 * time.Minute, 0, "unknown", true},
		{6 * time.Minute, 10 * time.Minute, "fedramp-moderate", false},
	} {
		res, err := runClockSkew(context.Background(), in(c.offset, c.profile, c.bound))
		if err != nil {
			t.Fatal(err)
		}
		if got := len(res.Findings) == 1 && res.Findings[0].Subject == "clock/api-server"; got != c.fails {
			t.Errorf("%+v: %+v", c, res)
		}
	}
	if d := maxClockSkew("fedramp-moderate"); d != 5*time.Minute {
		t.Errorf("fedramp-moderate %s", d)
	}
	if _, err := runClockSkew(context.Background(), Input{Reader: objreader.New(), Live: objreader.New()}); err == nil {
		t.Error("a reader without the server's time passed")
	}
}

// --- secret_store ---------------------------------------------------------------------

func TestSecretStore(t *testing.T) {
	health := 200
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/sys/health" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(health)
	}))
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	brought := func(ca []byte) Input {
		return Input{Reader: objreader.New(), Live: objreader.New(), Mode: ModeSelfHosted,
			Cluster: ClusterOptions{KeyStore: KeyStore{Kind: KeyStoreOpenBao, Address: srv.URL, CA: ca}}}
	}
	for code, want := range map[int]string{200: "", 429: "", 503: "OpenBao is sealed", 501: "OpenBao is not initialized", 500: "answered 500"} {
		health = code
		res, err := runSecretStore(context.Background(), brought(ca))
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case want == "" && (len(res.Findings) != 0 || res.Observations[0].Method != "verified"):
			t.Errorf("%d: %+v", code, res)
		case want != "" && (len(res.Findings) != 1 || !strings.Contains(res.Findings[0].DetailJSON, want)):
			t.Errorf("%d: %+v", code, res)
		}
	}
	health = 200
	other := selfSigned(t, time.Now().Add(time.Hour)) // a CA that did not issue the server's certificate
	res, _ := runSecretStore(context.Background(), brought(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.Certificate[0]})))
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].DetailJSON, "does not verify") {
		t.Errorf("an untrusted certificate: %+v", res)
	}

	// The bundled OpenBao is the release's: unreachable before install it
	// is not assessed; an upgrade refuses.
	bundled := []map[string]any{{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"name": "openbao", "namespace": "openbao"},
		"spec": map[string]any{"ports": []any{map[string]any{"name": "api", "port": 8200}}}}}
	f := loadFixture(t, "kind", "pass")
	applied, err := objreader.Applied(f.all)
	if err != nil {
		t.Fatal(err)
	}
	for purpose, want := range map[string]string{PurposeInstall: ResultNotAssessed, PurposeUpgrade: ResultFailed} {
		cl := clusterOptions(t, "kind", "pass")
		cl.KeyStore = KeyStore{Kind: KeyStoreOpenBao, Bundled: true}
		cl.HTTPClient = func([]byte) (*http.Client, error) {
			return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return noRoute(ctx, addr) }, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool()}}}, nil
		}
		r, err := Run(context.Background(), Options{Live: versioned{Reader: set(t, applied, f.notServed), version: f.version}, Objects: bundled,
			Config: checks.Config{Manifest: fixtureManifest(t), Dial: routes(t, applied)}, Scope: fixtureScope,
			Release: "1.0.0", Purpose: purpose, Mode: ModeSelfHosted, Profile: "fedramp-moderate", Cluster: cl})
		if err != nil {
			t.Fatal(err)
		}
		c := checkOf(t, r, "secret_store")
		if c.Result != want || !slices.Equal(subjects(c), []string{"keystore/openbao"}) {
			t.Errorf("%s: %s %+v", purpose, c.Result, c.Findings)
		}
	}

	// SaaS with Kubernetes Secrets: the External Secrets API must be served
	// by the cluster itself (the release's ExternalSecrets do not count).
	es := []map[string]any{{"apiVersion": "external-secrets.io/v1", "kind": "ExternalSecret", "metadata": map[string]any{"name": "x", "namespace": "fair-platform"}}}
	for served, want := range map[bool][]string{false: {"keystore/external-secrets"}, true: nil} {
		live := set(t, nil, nil)
		if !served {
			live.NotServed(kube.ExternalSecrets)
		}
		top := set(t, es, nil)
		res, err := runSecretStore(context.Background(), Input{Reader: objreader.Overlay(live, top), Live: live, Scope: fixtureScope, Mode: ModeSaaS,
			Cluster: ClusterOptions{SecretsEncryption: "KMS envelope encryption"}}) // #nosec G101 -- an attestation's reason
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range res.Findings {
			got = append(got, f.Subject)
		}
		if !slices.Equal(got, want) {
			t.Errorf("served %v: %v", served, got)
		}
	}
	if _, err := runSecretStore(context.Background(), Input{Reader: objreader.New(), Cluster: ClusterOptions{KeyStore: KeyStore{Kind: "vault"}}}); err == nil {
		t.Error("an unknown key store passed")
	}
}

// admission_policy: a webhook selecting namespaces by label covers only
// those labelled (the Sigstore policy-controller's include label); an
// objectSelector or rules without Pod creation do not cover.
func TestAdmissionPolicySelectors(t *testing.T) {
	objs, err := objreader.DecodeYAMLString(`
apiVersion: v1
kind: Namespace
metadata: { name: fair-platform, labels: { policy.sigstore.dev/include: "true" } }
---
apiVersion: v1
kind: Namespace
metadata: { name: fair-data }
---
apiVersion: v1
kind: Namespace
metadata: { name: fair-objects }
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata: { name: policy.sigstore.dev }
webhooks:
  - name: policy.sigstore.dev
    failurePolicy: Fail
    namespaceSelector: { matchExpressions: [{ key: policy.sigstore.dev/include, operator: In, values: ["true"] }] }
    rules: [{ apiGroups: [""], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [pods] }]
  - name: other.sigstore.dev
    failurePolicy: Fail
    namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: fair-data } }
    objectSelector: { matchLabels: { verify: "yes" } }
  - name: services.sigstore.dev
    failurePolicy: Fail
    namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: fair-objects } }
    rules: [{ operations: [CREATE], resources: [services] }]
`)
	if err != nil {
		t.Fatal(err)
	}
	res, err := runAdmissionPolicy(context.Background(), Input{Reader: set(t, objs, nil), Release: objs, Scope: fixtureScope})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range res.Findings {
		got = append(got, f.Subject)
	}
	if !slices.Equal(got, []string{"namespace/fair-data", "namespace/fair-objects"}) {
		t.Errorf("%v", got)
	}
}
