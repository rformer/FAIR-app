package main

import (
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/rformer/fair-app/internal/fleet"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/preflight"
	"github.com/rformer/fair-app/internal/scanner"
	"github.com/rformer/fair-app/internal/scanner/kube"
)

// hookRelease writes the in-cluster preflight's ConfigMap, as the package's
// chart renders it with vals, into a directory (as the Job mounts it).
func hookRelease(t *testing.T, pkg string, vals map[string]any) string {
	t.Helper()
	dir := t.TempDir()
	for _, o := range renderPackageChart(t, pkg, vals) {
		if o["kind"] != "ConfigMap" || dig(o, "metadata", "name") != fleet.PreflightRelease {
			continue
		}
		data, _ := o["data"].(map[string]any)
		for k, v := range data {
			if err := os.WriteFile(filepath.Join(dir, k), []byte(v.(string)), 0o600); err != nil { // #nosec G703 -- a test directory
				t.Fatal(err)
			}
		}
		return dir
	}
	t.Fatalf("the chart renders no %s", fleet.PreflightRelease)
	return ""
}

// F-014 T-19 (AC-15, AC-19; design §3.2): `fairctl preflight -in-cluster`,
// the chart's hook, reads the release the chart carries, connects with the
// pod's service-account token, runs the registry read-only with purpose
// install or upgrade and no overrides, prints the report and exits 1 when
// refused.
func TestPreflightInCluster(t *testing.T) {
	pkg, _ := chartPackage(t)
	c := newCluster(t)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.srv.Certificate().Raw})
	saved, savedDir, savedCA := dialInCluster, inClusterDir, inClusterOpenBaoCA
	t.Cleanup(func() { dialInCluster, inClusterDir, inClusterOpenBaoCA = saved, savedDir, savedCA })
	dialInCluster = func() (scanner.Reader, error) {
		return kube.New(kube.Config{Host: c.srv.URL, CAData: ca, Token: "hook-token", UserAgent: "fairctl-preflight"})
	}
	inClusterOpenBaoCA = filepath.Join(t.TempDir(), "absent", "ca.crt")
	env := map[string]string{"FAIR_PREFLIGHT_PURPOSE": "install", "FAIR_DEPLOYMENT_MODE": "self-hosted"}

	// Kubernetes Secrets, no attestation in-cluster: the cluster does not
	// show Secrets encrypted at rest, so a bare helm install is refused.
	inClusterDir = hookRelease(t, pkg, nil)
	r := fairctl(t, env, "preflight", "-in-cluster")
	noEscapes(t, r)
	if r.code != exitRefused || !strings.Contains(r.stdout, "in-cluster: the chart's hook") || !strings.Contains(r.stdout, "FAIL: secret_store: keystore/secrets-encryption") ||
		!strings.Contains(r.stdout, "purpose: install") || !strings.Contains(r.stdout, "release: v1.2.3") || !strings.Contains(r.stdout, "result: refused") ||
		!strings.Contains(r.stdout, "ok: image_digests") || !strings.Contains(r.stdout, "ok: platform_rbac") || !strings.Contains(r.stdout, "ok: kubernetes_version") {
		t.Fatalf("exit %d\n%s\nstderr: %s", r.code, r.stdout, r.stderr)
	}

	// F-014 T-18d: with fairctl's install decisions (fair-install-decisions,
	// read by name) the hook applies their attestations and overrides: the
	// attested Secrets encryption passes where the bare install refused.
	dec := preflight.InstallDecisionsOf(&installer.Decisions{Mode: "self-hosted", Profile: "enterprise-baseline",
		Attestations: installer.Attestations{SecretsEncryption: &installer.Attestation{Reason: "etcd encryption configured by the platform team"}}}, nil)
	data, err := dec.Data()
	if err != nil {
		t.Fatal(err)
	}
	cm, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": preflight.InstallDecisionsConfigMap,
		"namespace": "fair-platform"}, "data": data})
	cmPath := "/api/v1/namespaces/fair-platform/configmaps/" + preflight.InstallDecisionsConfigMap
	c.mu.Lock()
	c.objects[cmPath] = cm
	c.mu.Unlock()
	r = fairctl(t, env, "preflight", "-in-cluster")
	if r.code != exitOK || !strings.Contains(r.stdout, "with fairctl's install decisions") || !strings.Contains(r.stdout, "result: passed") ||
		!strings.Contains(r.stdout, "profile: enterprise-baseline") {
		t.Fatalf("with install decisions: exit %d\n%s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	// Decisions for another mode are refused.
	other := map[string]string{"FAIR_PREFLIGHT_PURPOSE": "install", "FAIR_DEPLOYMENT_MODE": "air-gapped"}
	if r := fairctl(t, other, "preflight", "-in-cluster"); r.code != exitUsage || !strings.Contains(r.stderr, "is for mode self-hosted") {
		t.Fatalf("another mode's decisions: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	c.mu.Lock()
	delete(c.objects, cmPath)
	c.mu.Unlock()

	// The bundled OpenBao as the key store (not assessed before install):
	// the compliant cluster passes.
	inClusterDir = hookRelease(t, pkg, map[string]any{"keyStore": map[string]any{"kind": "openbao"}, "openbao": map[string]any{"bundled": true}})
	r = fairctl(t, env, "preflight", "-in-cluster")
	if r.code != exitOK || !strings.Contains(r.stdout, "result: passed") || !strings.Contains(r.stdout, "not assessed: secret_store: keystore/openbao") {
		t.Fatalf("exit %d\n%s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	j := fairctl(t, env, "preflight", "-in-cluster", "-output", "json")
	inst, err := jsonschema.UnmarshalJSON(strings.NewReader(j.stdout))
	if err != nil {
		t.Fatalf("%v\n%s", err, j.stdout)
	}
	if err := preflightSchema(t).Validate(inst); err != nil {
		t.Fatalf("%v\n%s", err, j.stdout)
	}
	var doc struct {
		Report struct {
			Purpose   string `json:"purpose"`
			InCluster bool   `json:"in_cluster"`
			Overrides []any  `json:"overrides"`
		} `json:"report"`
	}
	_ = json.Unmarshal([]byte(j.stdout), &doc)
	if j.code != exitOK || !doc.Report.InCluster || doc.Report.Purpose != "install" || len(doc.Report.Overrides) != 0 {
		t.Fatalf("%d %+v", j.code, doc)
	}
	// An upgrade assesses the release's own endpoints and key store: the
	// bundled OpenBao the cluster does not serve refuses.
	up := maps.Clone(env)
	up["FAIR_PREFLIGHT_PURPOSE"] = "upgrade"
	if r := fairctl(t, up, "preflight", "-in-cluster"); r.code != exitRefused || !strings.Contains(r.stdout, "purpose: upgrade") {
		t.Fatalf("upgrade: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	c.mu.Lock()
	methods := maps.Clone(c.methods)
	c.mu.Unlock()
	if len(methods) != 1 || methods[http.MethodGet] == 0 {
		t.Errorf("requests by method: %v (want GET only)", methods)
	}

	// Refusals: what the chart sets is required; no decisions in-cluster.
	for _, tc := range []struct {
		env  map[string]string
		args []string
		msg  string
	}{
		{map[string]string{"FAIR_DEPLOYMENT_MODE": "self-hosted"}, nil, "FAIR_PREFLIGHT_PURPOSE"},
		{map[string]string{"FAIR_PREFLIGHT_PURPOSE": "check", "FAIR_DEPLOYMENT_MODE": "self-hosted"}, nil, "FAIR_PREFLIGHT_PURPOSE"},
		{map[string]string{"FAIR_PREFLIGHT_PURPOSE": "install", "FAIR_DEPLOYMENT_MODE": "saas"}, nil, "FAIR_DEPLOYMENT_MODE"},
		{env, []string{"-mode", "saas"}, "-in-cluster takes no -mode"},
		{env, []string{"-kubeconfig", c.kubeconfig}, "-in-cluster takes no -kubeconfig"},
	} {
		r := fairctl(t, tc.env, append([]string{"preflight", "-in-cluster"}, tc.args...)...)
		if r.code != exitUsage || !strings.Contains(r.stderr, tc.msg) {
			t.Errorf("%v %v: exit %d\n%s%s", tc.env, tc.args, r.code, r.stdout, r.stderr)
		}
	}
	inClusterDir = t.TempDir()
	if r := fairctl(t, env, "preflight", "-in-cluster"); r.code != exitUsage || !strings.Contains(r.stderr, "the hook's release") {
		t.Errorf("no release mounted: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}
