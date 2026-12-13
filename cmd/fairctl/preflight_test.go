package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"helm.sh/helm/v4/pkg/chart/v2/loader"
	chartutil "helm.sh/helm/v4/pkg/chart/v2/util"

	"github.com/rformer/fair-app/internal/chartgate"
	"github.com/rformer/fair-app/internal/fleet"
	"github.com/rformer/fair-app/internal/preflight"
	"github.com/rformer/fair-app/internal/releasemanifest"
	"github.com/rformer/fair-app/internal/releaseverify"
	rt "github.com/rformer/fair-app/internal/releaseverify/releasetest"
	"github.com/rformer/fair-app/internal/scanner/kube"
	"github.com/rformer/fair-app/internal/scanner/objreader"
)

const repo = "../.."

// chartPackage is an air-gap package as T-10 writes it, with the chart
// rendered from the repository's manifests (the chart gate's fixture).
func chartPackage(t *testing.T) (dir, keyFile string) {
	t.Helper()
	k := rt.NewKey(t)
	third, err := fleet.LoadThirdParty(filepath.Join(repo, "deploy/third-party-images.json"))
	if err != nil {
		t.Fatal(err)
	}
	components := []string{"iam", "gateway", "posture", "posture-scanner", "fips-probe", "audit", "risk", "notify", "integrate",
		"engine-gate", "engine", fleet.OpenBaoComponent, fleet.FairctlComponent, "pgbackup", "postgres", "nats", "versitygw", "keycloak"}
	var imgs, mirrors []rt.Image
	for _, c := range components {
		imgs = append(imgs, rt.Image{Component: c, Repository: fleet.DefaultRegistry + "/fair-" + c})
	}
	for _, tp := range third.Images {
		mirrors = append(mirrors, rt.Image{Component: tp.Name, Repository: fleet.DefaultRegistry + "/mirror/" + tp.Name})
	}
	rbac, err := fleet.ReleaseRBAC(fleet.RBACSources{Deploy: []string{filepath.Join(repo, "deploy/k8s")},
		Hooks: filepath.Join(repo, "deploy/k8s/hooks"), Bundled: filepath.Join(repo, "deploy/bundled")})
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	dir = filepath.Join(base, "fair-v1.2.3-airgap")
	w := rt.Build(t, dir, rt.Release{Key: k, Release: "v1.2.3", Images: imgs, Mirrors: mirrors, Amend: func(m *releasemanifest.Manifest) {
		m.RBAC = rbac
		m.EngineValidation = &releasemanifest.EngineValidation{Image: m.Images[releasemanifest.EngineComponent], SuiteVersion: "1",
			EngineVersion: "1", Architecture: "amd64", Passed: true, RunAtUnixMS: 1, RecordSHA256: strings.Repeat("0", 64)}
	}})
	mirror := map[string]string{}
	all := maps.Clone(w.Images)
	for _, tp := range third.Images {
		mirror[tp.Image] = w.Mirrors[tp.Name]
		all[tp.Name] = w.Mirrors[tp.Name]
	}
	src := filepath.Join(t.TempDir(), "chart")
	// The chart carries the release manifest and platforms.json to the
	// in-cluster preflight hook (T-19), as releasegen chart does.
	man, err := os.ReadFile(filepath.Join(dir, releaseverify.ReleaseManifestFile)) // #nosec G304 -- the test's package
	if err != nil {
		t.Fatal(err)
	}
	plat, err := os.ReadFile(filepath.Join(repo, "deploy", "platforms.json"))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := fleet.ManifestDigest(filepath.Join(dir, releaseverify.ReleaseManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := fleet.RenderChart(fleet.ChartOptions{Options: fleet.Options{Release: "v1.2.3", Images: w.Images, Deploy: filepath.Join(repo, "deploy/k8s"),
		Keys: filepath.Join(repo, "deploy/k8s/keys"), Mirror: mirror}, Hooks: filepath.Join(repo, "deploy/k8s/hooks"),
		Bundled: filepath.Join(repo, "deploy/bundled"), ManifestDigest: digest, Manifest: man, Platforms: plat}, src); err != nil {
		t.Fatal(err)
	}
	ch, err := loader.LoadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "chart"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := chartutil.Save(ch, filepath.Join(dir, "chart")); err != nil {
		t.Fatal(err)
	}
	// The supported platforms, as T-10's package carries them.
	pb, err := os.ReadFile(filepath.Join(repo, "deploy", "platforms.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "platforms.json"), pb, 0o600); err != nil { // #nosec G703 -- a test file in t.TempDir()
		t.Fatal(err)
	}
	pm := &releaseverify.PackageManifest{Format: releaseverify.PackageFormat, Release: "v1.2.3", SourceDate: "2026-11-20T10:00:00Z",
		MinorFirstReleased: "2026-11-01", UpgradeFrom: []string{"v1.0.0"}, Files: rt.ListFiles(t, dir)}
	for _, c := range slices.Sorted(maps.Keys(all)) {
		pm.Images = append(pm.Images, releaseverify.PackageImage{Component: c, Image: all[c]})
	}
	rt.WritePackageManifest(t, dir, k, pm)
	keyFile = filepath.Join(base, "release.pub")
	if err := os.WriteFile(keyFile, rt.PublicPEM(t, k), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, keyFile
}

// cluster is a recording API server serving the chart gate's compliant
// cluster, and a kubeconfig for it.
type cluster struct {
	srv        *httptest.Server
	kubeconfig string
	mu         sync.Mutex
	methods    map[string]int
	objects    map[string][]byte // single objects served by path (GET by name)
}

func newCluster(t *testing.T) *cluster {
	t.Helper()
	s := objreader.New()
	s.NotServed(kube.ExternalSecrets) // as the chart gate's compliant cluster
	if err := s.AddYAML(bytes.NewReader(chartgate.CompliantCluster)); err != nil {
		t.Fatal(err)
	}
	// What the cluster checks (T-14) also read: the node's kubelet and
	// heartbeat (the compliant cluster's node, label kept) and a
	// NetworkPolicy-enforcing plugin.
	if err := s.AddYAML(strings.NewReader(`
apiVersion: v1
kind: Node
metadata: { name: node-0, labels: { fair-platform.io/fips: attested } }
status:
  allocatable: { cpu: "64", memory: 256Gi }
  nodeInfo: { kubeletVersion: v1.34.1 }
  conditions: [{ type: Ready, status: "True", lastHeartbeatTime: "2026-01-01T00:00:00Z" }]
---
apiVersion: apps/v1
kind: DaemonSet
metadata: { name: calico-node, namespace: kube-system }
spec: { template: { spec: { containers: [{ name: calico-node, image: quay.io/calico/node:v3.29.1 }] } } }
`)); err != nil {
		t.Fatal(err)
	}
	c := &cluster{methods: map[string]int{}, objects: map[string][]byte{}}
	c.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		c.methods[r.Method]++
		c.mu.Unlock()
		if r.Method != http.MethodGet {
			http.Error(w, "read only", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == "/version" {
			_ = json.NewEncoder(w).Encode(map[string]string{"gitVersion": "v1.34.1", "platform": "linux/amd64"})
			return
		}
		c.mu.Lock()
		obj, ok := c.objects[r.URL.Path]
		c.mu.Unlock()
		if ok {
			_, _ = w.Write(obj)
			return
		}
		for _, res := range objreader.Resources {
			p := "/api/" + res.Version
			if res.Group != "" {
				p = "/apis/" + res.Group + "/" + res.Version
			}
			ns := ""
			if rest, ok := strings.CutPrefix(r.URL.Path, p+"/namespaces/"); ok && res.Namespaced && strings.HasSuffix(rest, "/"+res.Plural) {
				ns = strings.TrimSuffix(rest, "/"+res.Plural)
			} else if r.URL.Path != p+"/"+res.Plural {
				continue
			}
			objs, _, err := s.List(r.Context(), res, ns)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			items := []json.RawMessage{}
			for _, o := range objs {
				items = append(items, o.Raw)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{}, "items": items})
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(c.srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.srv.Certificate().Raw})
	kc := map[string]any{"apiVersion": "v1", "kind": "Config", "current-context": "test",
		"clusters": []any{map[string]any{"name": "test", "cluster": map[string]any{"server": c.srv.URL, "certificate-authority-data": base64.StdEncoding.EncodeToString(ca)}}},
		"users":    []any{map[string]any{"name": "admin", "user": map[string]any{"token": "preflight-test-token"}}},
		"contexts": []any{map[string]any{"name": "test", "context": map[string]any{"cluster": "test", "user": "admin"}}}}
	b, _ := json.Marshal(kc)
	c.kubeconfig = filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(c.kubeconfig, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return c
}

func preflightSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	for _, n := range []string{"fairctl-preflight.schema.json", "fair-preflight-report-v1.schema.json"} {
		b, err := os.ReadFile(filepath.Join(repo, "docs/formats", n)) // #nosec G304 -- a test file
		if err != nil {
			t.Fatal(err)
		}
		sd, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource(n, sd); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile("fairctl-preflight.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// openBaoDecisions are the example decisions with the brought OpenBao at a
// test server answering its health as unsealed and the administrative
// token's lookup, its CA and the credential files where the decisions name
// them, and an audit quota the bundled database holds. Without further
// replacements (more), the PostgreSQL and object store are the bundled
// ones, not assessed before install (T-15).
func openBaoDecisions(t *testing.T, more ...string) string {
	t.Helper()
	quota := []string{"audit_storage_quota: 500Gi", "audit_storage_quota: 20Gi"}
	return keyStoreDecisions(t, len(more) == 0, append(quota, more...)...)
}

// keyStoreDecisions are the example decisions with the brought OpenBao at
// a test server, the PostgreSQL and object store bundled or not, and the
// replacements more.
func keyStoreDecisions(t *testing.T, bundled bool, more ...string) string {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sys/health":
		case r.Method == http.MethodGet && r.URL.Path == "/v1/auth/token/lookup-self" && r.Header.Get("X-Vault-Token") == "preflight-admin-token":
			_, _ = w.Write([]byte(`{"data":{"policies":["root"],"ttl":0}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	// Without the private registry: the chart would re-root the images,
	// which image_digests reports as not the release's (a T-13 open item).
	repl := []string{"https://openbao.example.com:8200", srv.URL, "registry: registry.example.com/fair\n", ""}
	if bundled {
		repl = append(repl, broughtPostgres, "  postgres:\n    bundled: true\n",
			broughtStore, "  object_store:\n    bundled: true\n    audit_bucket: fair-audit\n    report_bucket: fair-reports\n")
	}
	p := decisionsFile(t, strings.NewReplacer(append(repl, more...)...))
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	dir := filepath.Dir(p)
	for _, d := range []string{"certs", "secrets"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for name, b := range map[string][]byte{"certs/openbao-ca.pem": ca, "secrets/openbao-admin-token": []byte("preflight-admin-token\n"),
		"secrets/oidc-client-secret": []byte("not-a-real-client-secret\n")} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// F-014 T-18b (AC-11, AC-17; design §3.7): with the bundled PostgreSQL and
// the chart's default audit quota (200GiB, the decisions name none), the
// chart sizes the database's volume so capacity passes; in mode
// air-gapped the chart narrows notify's and integrate's egress to the
// decisions' internal networks, so no_egress passes without an override.
func TestPreflightBundledDatabaseAndAirGapped(t *testing.T) {
	pkg, key := chartPackage(t)
	c := newCluster(t)
	run := func(t *testing.T, decisions string) result {
		t.Helper()
		r := fairctl(t, nil, "preflight", "-kubeconfig", c.kubeconfig, "-decisions", decisions, "-package", pkg, "-key", key)
		noEscapes(t, r)
		return r
	}
	t.Run("default audit quota", func(t *testing.T) {
		r := run(t, keyStoreDecisions(t, true, "  audit_storage_quota: 500Gi\n", ""))
		if r.code != exitOK || !strings.Contains(r.stdout, "ok: capacity") || strings.Contains(r.stdout, "FAIL") {
			t.Fatalf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
		}
		// The volume is the quota plus the sizing guide's headroom.
		if fleet.DatabaseHeadroomGiB<<30 != int(preflight.Sizing.DatabaseBeyondAudit) {
			t.Fatalf("the chart's headroom %d GiB is not the sizing guide's %v bytes", fleet.DatabaseHeadroomGiB, preflight.Sizing.DatabaseBeyondAudit)
		}
		for quota, want := range map[string]string{"200GiB": "220Gi", "2TiB": "2068Gi", "10GiB": "30Gi"} {
			for _, o := range renderPackageChart(t, pkg, map[string]any{"postgres": map[string]any{"bundled": true}, "audit": map[string]any{"storageQuota": quota}}) {
				if o["kind"] == "Cluster" {
					if got := dig(o, "spec", "storage", "size"); got != want {
						t.Errorf("quota %s: the database volume is %v, want %s", quota, got, want)
					}
				}
			}
		}
	})
	t.Run("air-gapped", func(t *testing.T) {
		ag := []string{"mode: self-hosted", "mode: air-gapped",
			"  api_server_cidr: 10.0.0.0/24\n", "  api_server_cidr: 10.0.0.0/24\n  internal_cidrs: [10.0.0.0/8, 192.168.0.0/16]\n"}
		r := run(t, keyStoreDecisions(t, true, ag...))
		if r.code != exitOK || !strings.Contains(r.stdout, "ok: no_egress") || strings.Contains(r.stdout, "FAIL") {
			t.Fatalf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
		}
		// The same render without the narrowing (as before T-18b) is
		// refused: notify's and integrate's rule to every address.
		objs := renderPackageChart(t, pkg, map[string]any{"mode": "self-hosted"})
		var open []string
		for _, o := range objs {
			if o["kind"] == "NetworkPolicy" && strings.Contains(fmt.Sprint(o["spec"]), "0.0.0.0/0") {
				open = append(open, fmt.Sprint(dig(o, "metadata", "name")))
			}
		}
		slices.Sort(open)
		if !slices.Equal(open, []string{"integrate-egress", "notify-egress"}) {
			t.Errorf("outside air-gapped, the open egress rules are %v", open)
		}
		for _, o := range renderPackageChart(t, pkg, map[string]any{"mode": "air-gapped", "network": map[string]any{"internalCIDRs": []any{"10.0.0.0/8"}}}) {
			if o["kind"] == "NetworkPolicy" && strings.Contains(fmt.Sprint(o["spec"]), "0.0.0.0/0") {
				t.Errorf("air-gapped: %v still allows every address", dig(o, "metadata", "name"))
			}
		}
	})
}

// renderPackageChart renders the package's chart with the chart gate's
// base values and vals over them.
func renderPackageChart(t *testing.T, pkg string, vals map[string]any) []map[string]any {
	t.Helper()
	tgz, err := filepath.Glob(filepath.Join(pkg, "chart", "*.tgz"))
	if err != nil || len(tgz) != 1 {
		t.Fatalf("chart: %v %v", tgz, err)
	}
	v := map[string]any{}
	for p, x := range chartgate.BaseValues {
		setValue(v, p, x)
	}
	maps.Copy(v, vals)
	objs, err := preflight.RenderChart(tgz[0], v, false)
	if err != nil {
		t.Fatal(err)
	}
	return objs
}

func setValue(m map[string]any, path string, v any) {
	parts := strings.Split(path, ".")
	for _, p := range parts[:len(parts)-1] {
		sub, ok := m[p].(map[string]any)
		if !ok {
			sub = map[string]any{}
			m[p] = sub
		}
		m = sub
	}
	m[parts[len(parts)-1]] = v
}

func dig(v any, path ...string) any {
	for _, p := range path {
		m, _ := v.(map[string]any)
		v = m[p]
	}
	return v
}

// The example decisions' brought PostgreSQL and object store.
const (
	broughtPostgres = "  postgres:\n    host: db.example.com\n    port: 5432\n    database: fair\n    admin_user: fair_admin\n" +
		"    admin_password_file: secrets/postgres-admin-password\n    ca_file: certs/postgres-ca.pem\n"
	broughtStore = "  object_store:\n    endpoint: https://s3.example.com\n    region: us-east-1\n    audit_bucket: fair-audit\n" +
		"    report_bucket: fair-reports\n    worm_bucket: fair-audit-worm\n    access_key_file: secrets/s3-access-key\n    secret_key_file: secrets/s3-secret-key\n"
)

// T-13, T-14 (AC-15 to AC-17, AC-21, AC-54): fairctl preflight verifies the
// package, renders its chart with the decisions' values, reads the cluster
// through the kubeconfig with GET requests only, prints the report (plain
// lines or one JSON document) and exits 0 when it passes, 1 when refused.
// Before install the release's own endpoints cannot be reached: they are
// shown as not assessed (design §3.7), so a fresh compliant cluster passes.
func TestPreflightCommand(t *testing.T) {
	pkg, key := chartPackage(t)
	decisions := openBaoDecisions(t)
	c := newCluster(t)
	args := []string{"preflight", "-kubeconfig", c.kubeconfig, "-decisions", decisions, "-package", pkg, "-key", key}

	r := fairctl(t, nil, args...)
	noEscapes(t, r)
	if r.code != exitOK || !strings.Contains(r.stdout, "result: passed") || !strings.Contains(r.stdout, "release: v1.2.3") ||
		!strings.Contains(r.stdout, "ok: pod_security_admission") || !strings.Contains(r.stdout, "not assessed: tls_endpoints: endpoint/") ||
		!strings.Contains(r.stdout, "ok: kubernetes_version") || !strings.Contains(r.stdout, "ok: network_plugin") ||
		!strings.Contains(r.stdout, "ok: secret_store") || !strings.Contains(r.stdout, "ok: keystore_access") || !strings.Contains(r.stdout, "ok: capacity") ||
		!strings.Contains(r.stdout, "not assessed: postgres_tls: postgres/bundled") || !strings.Contains(r.stdout, "not assessed: audit_store: store/bundled") ||
		strings.Contains(r.stdout, "FAIL") {
		t.Fatalf("exit %d\n%s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	t.Logf("%s", r.stdout)
	j := fairctl(t, nil, append(args, "-output", "json")...)
	noEscapes(t, j)
	inst, err := jsonschema.UnmarshalJSON(strings.NewReader(j.stdout))
	if err != nil {
		t.Fatalf("%v\n%s", err, j.stdout)
	}
	if err := preflightSchema(t).Validate(inst); err != nil {
		t.Fatalf("%v\n%s", err, j.stdout)
	}
	var doc struct {
		Report struct {
			Purpose, Mode, Profile, Result string
		} `json:"report"`
	}
	_ = json.Unmarshal([]byte(j.stdout), &doc)
	if j.code != exitOK || doc.Report.Result != "passed" || doc.Report.Purpose != "check" || doc.Report.Mode != "self-hosted" || doc.Report.Profile != "fedramp-moderate" {
		t.Fatalf("%d %+v", j.code, doc)
	}
	c.mu.Lock()
	methods := maps.Clone(c.methods)
	c.mu.Unlock()
	if len(methods) != 1 || methods[http.MethodGet] == 0 {
		t.Errorf("requests by method: %v (want GET only)", methods)
	}

	t.Run("refusals", func(t *testing.T) {
		errSchema := compileSchema(t, "fairctl-error.schema.json")
		check := func(t *testing.T, r result, code int, msg string) {
			t.Helper()
			noEscapes(t, r)
			if r.code != code || !strings.Contains(r.stderr, msg) {
				t.Fatalf("exit %d (want %d)\n%s%s", r.code, code, r.stdout, r.stderr)
			}
		}
		without := func(flag string) []string {
			var out []string
			for i := 0; i < len(args); i++ {
				if args[i] == "-"+flag {
					i++
					continue
				}
				out = append(out, args[i])
			}
			return out
		}
		for _, f := range []string{"package", "key", "decisions"} {
			check(t, fairctl(t, nil, without(f)...), exitUsage, "-"+f+" is required")
		}
		check(t, fairctl(t, nil, append(args, "-in-cluster")...), exitUsage, "-in-cluster takes no -")
		check(t, fairctl(t, nil, append(args, "-mode", "on-prem")...), exitUsage, "-mode must be saas")
		// A package that does not verify: refused before the cluster is read.
		_, otherKey := chartPackage(t)
		check(t, fairctl(t, nil, append(without("key"), "-key", otherKey)...), exitRefused, "does not verify")
		// Decisions the chart refuses (no API server range).
		nocidr := decisionsFile(t, strings.NewReplacer("  api_server_cidr: 10.0.0.0/24\n", ""))
		check(t, fairctl(t, nil, append(without("decisions"), "-decisions", nocidr)...), exitUsage, "do not give the chart's values")
		// A brought key store that cannot be reached: secret_store refuses.
		gone := decisionsFile(t, strings.NewReplacer("https://openbao.example.com:8200", "https://127.0.0.1:1"))
		if err := os.MkdirAll(filepath.Join(filepath.Dir(gone), "certs"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(filepath.Dir(gone), "certs", "openbao-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.srv.Certificate().Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
		if r := fairctl(t, nil, append(without("decisions"), "-decisions", gone)...); r.code != exitRefused || !strings.Contains(r.stdout, "FAIL: secret_store: keystore/openbao") || !strings.Contains(r.stdout, "result: refused") {
			t.Fatalf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
		}
		// A brought PostgreSQL that cannot be reached, and its password file
		// missing (T-15): the dependency checks refuse.
		pg := openBaoDecisions(t, "host: db.example.com", "host: 127.0.0.1", "port: 5432", "port: 1")
		if r := fairctl(t, nil, append(without("decisions"), "-decisions", pg)...); r.code != exitRefused ||
			!strings.Contains(r.stdout, "FAIL: postgres_tls: postgres/127.0.0.1:1") ||
			!strings.Contains(r.stdout, "FAIL: keystore_access: file/dependencies.postgres.admin_password_file") {
			t.Fatalf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
		}
		// The key store's CA file missing: a usage error.
		check(t, fairctl(t, nil, append(without("decisions"), "-decisions", decisionsFile(t, nil))...), exitUsage, "key_store.ca_file")
		// An unreachable cluster: exit 4.
		down := newCluster(t)
		down.srv.Close()
		r := fairctl(t, nil, append(without("kubeconfig"), "-kubeconfig", down.kubeconfig)...)
		check(t, r, 4, "unreachable")
		jr := fairctl(t, nil, append(without("kubeconfig"), "-kubeconfig", down.kubeconfig, "-output", "json")...)
		validateAgainst(t, errSchema, "fairctl-error.schema.json", jr.stdout)
		if !strings.Contains(jr.stdout, `"unreachable"`) || jr.code != 4 {
			t.Fatalf("%d %s", jr.code, jr.stdout)
		}
	})
}
