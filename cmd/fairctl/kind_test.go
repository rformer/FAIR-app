package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	chartloader "helm.sh/helm/v4/pkg/chart/v2/loader"
	chartutil "helm.sh/helm/v4/pkg/chart/v2/util"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/rformer/fair-app/internal/chartgate"
	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/fleet"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/installrun"
	"github.com/rformer/fair-app/internal/preflight"
	provisionpkg "github.com/rformer/fair-app/internal/provision"
	"github.com/rformer/fair-app/internal/releasemanifest"
	rt "github.com/rformer/fair-app/internal/releaseverify/releasetest"
)

// F-014 T-18c (F-014-AC-08 to AC-13; design §3.4, §3.6, §7): the end-to-end
// install on kind, and the kind leg of TestSTRIDEF014NoSecrets
// (internal/credentials). Opt-in: FAIR_TEST_INSTALL_KIND=1 (CI job
// install-kind); needs docker and kind. It creates its own kind cluster,
// named uniquely, with a kubeconfig in its temporary directory (never the
// user's ~/.kube/config or any existing context), deletes it afterwards
// (FAIR_KIND_KEEP=1 keeps it), and:
//
//   - builds every image the chart runs from this checkout (Dockerfile
//     targets), pushes them and the mirrored third-party images to a
//     registry on kind's network, and makes a release of them signed with
//     a throwaway key (the verification kit, the images as OCI layouts with
//     signatures, SPDX and SLSA attestations, the chart, platforms.json, the
//     package manifest), as the release fixture scripts do;
//   - runs fairctl preflight, then fairctl install with every dependency
//     bundled, the bundled OpenBao as the key store, Shamir shares written
//     to temporary custodian files, and an override for each finding kind
//     cannot meet (never the hard floor);
//   - checks: every decision recorded and audited (install.decision_recorded
//     in the trail, install.attested for the attested ones), attested facts
//     shown as "attested, not verified" in the install report, the
//     installation state open, every workload ready, OpenBao's servers
//     unsealed and its shares only in the custodian files, and a later run's
//     token generated from them;
//   - scans for every generated secret (credentials.NeedlesOf over the
//     delivered Secrets and OpenBao entries, and the shares): the commands'
//     output, the install log, every ConfigMap, the Helm release records
//     (decoded), the chart values, the report and every pod's logs.

const (
	kindNodeImage     = "kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5"
	kindRegistryImage = "registry:3.0.0@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e"
	kindCraneImage    = "gcr.io/go-containerregistry/crane:v0.22.1@sha256:1f968817b95790bed063f71175aa6b8ff879fa17064020415f3e18bb6e6a36e1"
	kindRelease       = "v0.0.1"
)

// kindComponents are the Dockerfile targets of the release's images.
var kindComponents = []string{"iam", "gateway", "posture", "posture-scanner", "fips-probe", "audit", "risk", "notify", "integrate",
	"engine-gate", "engine", "fairctl", "openbao", "nats", "versitygw", "postgres", "keycloak", "pgbackup"}

type kindEnv struct {
	t          *testing.T
	cfgFile    string // the kind cluster's configuration (a second cluster uses it too)
	root, tmp  string
	name       string
	kubeconfig string
	regHost    string // the registry from this machine (127.0.0.1:<port>)
	regKind    string // the registry from kind's nodes (<ip>:5000)
	// F-014 T-33: the install matrix's parameters (matrix_test.go).
	p       installParams
	key     *ecdsa.PrivateKey // the release key of every package the test writes (F-014 T-28)
	network string            // the docker network of the registry, crane and brought dependencies
	brought *broughtDeps      // the brought dependencies, when p.Deps is brought
	timings installTiming     // the steps' durations against the NFRs
}

func (k *kindEnv) cmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...) // #nosec G204 -- the test's own tool invocations
	c.Dir = k.root
	c.Env = append(os.Environ(), "KUBECONFIG="+k.kubeconfig, "MSYS_NO_PATHCONV=1")
	out, err := c.CombinedOutput()
	return string(out), err
}

func (k *kindEnv) must(timeout time.Duration, name string, args ...string) string {
	k.t.Helper()
	out, err := k.cmd(timeout, name, args...)
	if err != nil {
		if len(out) > 4000 {
			out = out[len(out)-4000:]
		}
		k.t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(out)
}

func (k *kindEnv) step(what string, start time.Time) {
	k.t.Logf("%-40s %6.0fs", what, time.Since(start).Seconds())
}

func TestInstallKind(t *testing.T) {
	if os.Getenv("FAIR_TEST_INSTALL_KIND") != "1" {
		t.Skip("FAIR_TEST_INSTALL_KIND=1 runs the end-to-end install on kind (needs docker and kind)")
	}
	installKind(t, paramsFromEnv(t))
}

// installKind is TestInstallKind's body for one leg of the install matrix
// (F-014 T-33: Kubernetes minor, bundled or brought dependencies,
// connected or no egress, kind or an existing cluster).
func installKind(t *testing.T, p installParams) *installResult {
	tools := []string{"docker"}
	if p.Cluster == clusterKind {
		tools = append(tools, "kind")
	}
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is required: %v", tool, err)
		}
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	tmp := t.TempDir()
	prefix := p.Prefix
	if prefix == "" {
		prefix = "fair-install-"
	}
	// A run beside others on one machine may name its clusters apart.
	prefix = os.Getenv("FAIR_KIND_NAME_PREFIX") + prefix
	k := &kindEnv{t: t, root: root, tmp: tmp, name: prefix + hex.EncodeToString(suffix), kubeconfig: filepath.Join(tmp, "kubeconfig"),
		p: p, network: "kind"}
	if p.Cluster == clusterExisting {
		// An existing cluster (RKE2, MicroShift: scripts/install-cluster.sh)
		// is the matrix's, never the user's: its kubeconfig is copied here.
		b, err := os.ReadFile(p.Kubeconfig) // #nosec G304 -- the matrix's cluster
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(k.kubeconfig, b, 0o600); err != nil { // #nosec G703 -- the test's own temporary directory
			t.Fatal(err)
		}
		k.network = "bridge"
	}
	// Nothing in this process may fall back to the user's kubeconfig.
	t.Setenv("KUBECONFIG", k.kubeconfig)
	start := time.Now()

	// --- cluster and registry ------------------------------------------------
	reg := k.name + "-registry"
	t.Cleanup(func() {
		if os.Getenv("FAIR_KIND_KEEP") == "1" {
			t.Logf("kept: kind cluster %s (kubeconfig %s), registry %s", k.name, k.kubeconfig, reg)
			return
		}
		if p.Cluster == clusterKind {
			_, _ = k.cmd(5*time.Minute, "kind", "delete", "cluster", "--name", k.name, "--kubeconfig", k.kubeconfig)
		}
		_, _ = k.cmd(time.Minute, "docker", "rm", "-f", reg)
	})
	if p.Cluster == clusterKind {
		cfg := filepath.Join(tmp, "kind.yaml")
		if err := os.WriteFile(cfg, []byte("kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\ncontainerdConfigPatches:\n  - |-\n    [plugins.\"io.containerd.grpc.v1.cri\".registry]\n      config_path = \"/etc/containerd/certs.d\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		k.must(10*time.Minute, "kind", "create", "cluster", "--name", k.name, "--image", p.NodeImage, "--config", cfg, "--kubeconfig", k.kubeconfig, "--wait", "180s")
		k.cfgFile = cfg
		k.must(5*time.Minute, "docker", "run", "-d", "--name", reg, "--network", "kind", "-p", "127.0.0.1::5000", "--restart=no", kindRegistryImage)
		hostPort := k.must(time.Minute, "docker", "port", reg, "5000/tcp")
		if i := strings.Index(hostPort, "\n"); i > 0 {
			hostPort = hostPort[:i]
		}
		_, port, _ := net.SplitHostPort(strings.TrimSpace(hostPort))
		k.regHost = "127.0.0.1:" + port
		ip := k.must(time.Minute, "docker", "inspect", "-f", `{{(index .NetworkSettings.Networks "kind").IPAddress}}`, reg)
		k.regKind = ip + ":5000"
		k.trustRegistry(k.name)
	} else {
		// The registry the cluster's nodes reach at p.Registry (host:port,
		// trusted over HTTP by scripts/install-cluster.sh); published on
		// that port of every address of this host.
		_, port, err := net.SplitHostPort(p.Registry)
		if err != nil {
			t.Fatalf("FAIR_INSTALL_REGISTRY %q: %v", p.Registry, err)
		}
		k.must(5*time.Minute, "docker", "run", "-d", "--name", reg, "-p", port+":5000", "--restart=no", kindRegistryImage)
		k.regHost, k.regKind = "127.0.0.1:"+port, p.Registry
	}
	k.step("cluster "+k.name+" and registry "+k.regKind, start)

	// --- images ----------------------------------------------------------------
	digests := k.images()
	k.step("images built and pushed", start)
	pkg, keyFile := k.release(digests)
	k.step("release package signed", start)

	// --- brought dependencies and the egress block (F-014 T-33) ---------------
	if p.Deps == depsBrought {
		k.brought = k.startBrought()
		k.step("brought dependencies", start)
	}
	if p.Network == networkNoEgress {
		k.blockEgress()
		k.step("egress blocked", start)
	}

	// --- decisions -------------------------------------------------------------
	cust := filepath.Join(tmp, "custodians")
	if err := os.Mkdir(cust, 0o700); err != nil {
		t.Fatal(err)
	}
	node := p.APIServerCIDR
	if p.Cluster == clusterKind {
		node = k.must(time.Minute, "docker", "inspect", "-f", `{{(index .NetworkSettings.Networks "kind").IPAddress}}`, k.name+"-control-plane") + "/32"
	}
	dec := filepath.Join(tmp, "install", "decisions.yaml")
	if err := os.MkdirAll(filepath.Dir(dec), 0o700); err != nil {
		t.Fatal(err)
	}
	writeDecisions := func(overrides []preflight.Override) {
		var ov strings.Builder
		if len(overrides) == 0 {
			ov.WriteString("overrides: []\n")
		} else {
			ov.WriteString("overrides:\n")
			for _, o := range overrides {
				fmt.Fprintf(&ov, "  - check: %s\n    subject: %q\n    reason: %q\n", o.Check, o.Subject, o.Reason)
			}
		}
		doc := `format: fair.install-decisions.v1
operator: Kind Test
mode: ` + k.mode() + `
profile: enterprise-baseline
currency: USD
license_file: licence/fair-license.json
` + k.idpDecisions(filepath.Dir(dec)) + `admin:
  email: admin@example.com
  subject: kind-admin
scanner:
  access: decline
node_fips:
  evidence: attest
  reason: kind test nodes, attested for the end-to-end install test only
attestations:
  secrets_encryption:
    reason: kind test cluster; attested for the end-to-end install test only
  storage_encryption:
    - class: ` + p.StorageClass + `
      reason: the test cluster's local volume class, attested for the end-to-end install test only
break_glass:
  enabled: false
` + ov.String() + `sizes:
  audit_storage_quota: 10Gi
hosts:
  platform: fair.kind.test
  keycloak: id.kind.test
  ingress_cidr: 172.16.0.0/12
  api_server_cidr: ` + node + `
` + k.internalCIDRs() + `registry: ` + k.regKind + `/fair
openshift: ` + strconv.FormatBool(p.Distribution == "openshift") + `
` + k.dependencyDecisions() + `  collector:
    bundled: true
`
		if err := os.WriteFile(dec, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeDecisions(nil)
	writeTestLicense(t, filepath.Dir(dec), k.mode()) // F-014 T-21
	vars := map[string]string{"KUBECONFIG": k.kubeconfig}
	var outputs []string
	keep := func(r result) result { outputs = append(outputs, r.stdout, r.stderr); return r }

	if r := keep(fairctl(t, vars, "verify", "-key", keyFile, pkg)); r.code != 0 {
		t.Fatalf("verify: %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	// Preflight: each finding kind cannot meet becomes an override; a
	// hard-floor finding fails the test.
	began := time.Now()
	r := keep(fairctl(t, vars, "preflight", "-decisions", dec, "-package", pkg, "-key", keyFile, "-kubeconfig", k.kubeconfig, "-output", "json"))
	k.timings.Preflight = time.Since(began)
	var pre preflightOutput
	if err := json.Unmarshal([]byte(r.stdout), &pre); err != nil || pre.Report == nil {
		t.Fatalf("preflight: %d %v\n%s\n%s", r.code, err, r.stdout, r.stderr)
	}
	var overrides []preflight.Override
	for _, c := range pre.Report.Checks {
		if c.Result == preflight.ResultError {
			t.Errorf("preflight check %s: %s", c.ID, c.Error)
		}
		for _, f := range c.Findings {
			switch {
			case f.NotAssessed:
			case f.HardFloor:
				t.Errorf("preflight: hard-floor finding %s %s: %s", c.ID, f.Subject, f.Detail)
			default:
				overrides = append(overrides, preflight.Override{Check: c.ID, Subject: f.Subject,
					Reason: "kind test cluster (" + c.ID + "): the end-to-end install test only"})
			}
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	t.Logf("preflight: %s; overriding %d findings: %v", pre.Report.Result, len(overrides), overrides)
	writeDecisions(overrides)
	k.step("preflight", start)

	// --- install -----------------------------------------------------------------
	logFile := filepath.Join(tmp, "install", installer.LogFile)
	began = time.Now()
	r = keep(fairctl(t, vars, "install", "-decisions", dec, "-package", pkg, "-key", keyFile, "-kubeconfig", k.kubeconfig, "-log", logFile))
	k.timings.Install = time.Since(began)
	k.step("fairctl install", start)
	k.recordTimings()
	t.Logf("install output:\n%s\n%s", r.stdout, r.stderr)
	if r.code != 0 {
		k.diagnose()
		t.Fatalf("install: exit %d", r.code)
	}

	// --- checks --------------------------------------------------------------------
	d, err := installer.LoadDecisions(dec)
	if err != nil {
		t.Fatal(err)
	}
	restCfg, err := clientcmd.BuildConfigFromFlags("", k.kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		t.Fatal(err)
	}
	kube, err := provisionpkg.NewKube(restCfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// The report: every decision, attested ones as attested.
	b, err := os.ReadFile(filepath.Join(tmp, "install", installrun.ReportJSON)) // #nosec G304 -- the test's report
	if err != nil {
		t.Fatal(err)
	}
	var rep installrun.InstallReport
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	want := installrun.Decisions(d)
	reported := map[string]installrun.ReportDecision{}
	for _, x := range rep.Decisions {
		reported[x.Key] = x
	}
	attested := 0
	for _, w := range want {
		got, ok := reported[w.Key]
		switch {
		case !ok:
			t.Errorf("report: decision %s missing", w.Key)
		case w.Attested && (!got.Attested || got.Status != "attested, not verified"):
			t.Errorf("report: %s is attested, shown %q", w.Key, got.Status)
		case w.Attested:
			attested++
		}
	}
	if attested < 3 || len(rep.Attestations) < attested {
		t.Errorf("report: %d attested decisions, %d attestations", attested, len(rep.Attestations))
	}
	for _, a := range rep.Attestations {
		if a.Status != "attested, not verified" {
			t.Errorf("report: attestation %s shown %q", a.Key, a.Status)
		}
	}
	text, _ := os.ReadFile(filepath.Join(tmp, "install", installrun.ReportText)) // #nosec G304 -- the test's report
	if !strings.Contains(string(text), "attested, not verified") {
		t.Error("the text report shows no attested fact as attested")
	}

	// The database: state open, every decision recorded and audited.
	db := k.adminConn(ctx, kube)
	defer func() { _ = db.Close(context.WithoutCancel(ctx)) }()
	var state string
	if err := db.QueryRow(ctx, "SELECT install.state()").Scan(&state); err != nil || state != "open" {
		t.Errorf("install.state() = %q, %v", state, err)
	}
	audited := func(typ, target string) bool {
		var n int
		err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.record WHERE type = $1 AND target = $2)
			+ (SELECT count(*) FROM audit.intake WHERE body->>'type' = $1 AND body->>'target' = $2)`, typ, target).Scan(&n)
		if err != nil {
			t.Fatal(err)
		}
		return n > 0
	}
	for _, w := range want {
		var n int
		if err := db.QueryRow(ctx, "SELECT count(*) FROM install.decision WHERE key = $1", w.Key).Scan(&n); err != nil || n != 1 {
			t.Errorf("decision %s: recorded %d times (%v)", w.Key, n, err)
		}
		if !audited("install.decision_recorded", "install_decision:"+w.Key) {
			t.Errorf("decision %s: no install.decision_recorded in the trail", w.Key)
		}
		if w.Attested && !audited("install.attested", "install_decision:"+w.Key) {
			t.Errorf("decision %s: no install.attested in the trail", w.Key)
		}
	}
	if !audited("install.completed", "installation:"+rep.InstallationID) {
		// The completion's target form is the database's; fall back to the type.
		var n int
		_ = db.QueryRow(ctx, "SELECT count(*) FROM audit.record WHERE type = 'install.completed'").Scan(&n)
		var m int
		_ = db.QueryRow(ctx, "SELECT count(*) FROM audit.intake WHERE body->>'type' = 'install.completed'").Scan(&m)
		if n+m == 0 {
			t.Error("no install.completed in the trail")
		}
	}

	// Every workload ready; OpenBao's three servers unsealed (ready).
	k.ready(ctx, cs)

	objs, err := preflight.RenderChart(filepath.Join(pkg, "chart", chartgate.ChartFile(kindRelease)), installer.ChartValues(d), false)
	if err != nil {
		t.Fatal(err)
	}
	var shares []string
	kv := map[string]map[string]string{}
	// The bundled OpenBao (bundled legs; the brought legs keep their keys in
	// Kubernetes Secrets): the shares are only in the custodian files (0600),
	// and a later run generates its token from them.
	if p.bundledOpenBao() {
		for i := range 3 {
			f := filepath.Join(cust, fmt.Sprintf("share-%d", i+1))
			fi, err := os.Stat(f)
			if err != nil {
				t.Fatalf("custodian file %d: %v", i+1, err)
			}
			if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
				t.Errorf("custodian file %d: mode %04o", i+1, fi.Mode().Perm())
			}
			b, _ := os.ReadFile(f) // #nosec G304 -- the test's custodian file
			shares = append(shares, strings.TrimSpace(string(b)))
		}
		pe := &provisionpkg.Env{Decisions: d, Cluster: kube, Release: objs}
		if err := pe.BundledOpenBaoReady(ctx); err != nil {
			t.Fatalf("a later run's OpenBao: %v", err)
		}
		defer func() { _ = pe.Close(context.WithoutCancel(ctx)) }()
		plan, err := credentials.Plan(d)
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range plan {
			for _, l := range g.Entries {
				if l.Store != credentials.StoreOpenBao {
					continue
				}
				v, ok, err := pe.KV.GetKV(ctx, l.Path)
				if err != nil || !ok {
					t.Errorf("OpenBao entry %s: %v %v", l.Path, ok, err)
					continue
				}
				kv[l.Path] = v
			}
		}
		if _, ok := kv[credentials.PlatformPath("iam-db-migrator")]; !ok {
			t.Error("the migrator's password is not in the bundled OpenBao")
		}
	}
	k.step("checks", start)

	// --- the kind leg of TestSTRIDEF014NoSecrets -----------------------------------------
	k.noSecrets(ctx, cs, d, kv, shares, outputs, logFile)
	k.step("no-secrets scan", start)
	return &installResult{Preflight: pre.Report, Kube: kube, Release: objs, Decisions: d,
		Env: k, Start: start, Tmp: tmp, DecFile: dec, Package: pkg, Vars: vars,
		Digests: digests, KeyFile: keyFile}
}

// trustRegistry lets a kind cluster's nodes pull from the test registry
// over HTTP.
func (k *kindEnv) trustRegistry(cluster string) {
	for _, n := range strings.Fields(k.must(time.Minute, "kind", "get", "nodes", "--name", cluster)) {
		k.must(time.Minute, "docker", "exec", n, "sh", "-c", fmt.Sprintf(`mkdir -p /etc/containerd/certs.d/%[1]s && printf '[host."http://%[1]s"]\n  capabilities = ["pull", "resolve"]\n' > /etc/containerd/certs.d/%[1]s/hosts.toml`, k.regKind))
	}
}

// secondCluster creates another kind cluster beside the first, pulling
// from the same registry (a restore's new cluster, F-014 T-26), deleted
// with the test; it returns its name and kubeconfig.
func (k *kindEnv) secondCluster(suffix string) (name, kubeconfig string) {
	name, kubeconfig = k.name+"-"+suffix, filepath.Join(k.tmp, "kubeconfig-"+suffix)
	k.t.Cleanup(func() {
		if os.Getenv("FAIR_KIND_KEEP") == "1" {
			k.t.Logf("kept: kind cluster %s (kubeconfig %s)", name, kubeconfig)
			return
		}
		_, _ = k.cmd(5*time.Minute, "kind", "delete", "cluster", "--name", name, "--kubeconfig", kubeconfig)
	})
	k.must(10*time.Minute, "kind", "create", "cluster", "--name", name, "--image", k.p.NodeImage, "--config", k.cfgFile, "--kubeconfig", kubeconfig, "--wait", "180s")
	k.trustRegistry(name)
	return name, kubeconfig
}

// images builds every component, pushes it and the mirrored third-party
// images, and returns component -> digest (mirrors by name).
func (k *kindEnv) images() map[string]string {
	t := k.t
	out := map[string]string{}
	// The images go to the registry through crane on kind's network (a
	// Docker Desktop daemon cannot always reach a port published on the
	// host's loopback): saved by docker, pushed by crane.
	work := filepath.Join(k.tmp, "push")
	if err := os.MkdirAll(work, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, c := range kindComponents {
		tag := "fair-kind-" + c + ":kind"
		k.must(60*time.Minute, "docker", "build", "-q", "--provenance=false", "--sbom=false", "--target", c, "-t", tag, ".")
		k.must(10*time.Minute, "docker", "save", "-o", filepath.Join(work, c+".tar"), tag)
		k.must(20*time.Minute, "docker", "run", "--rm", "--user", "0:0", "--network", k.network, "-v", work+":/work", kindCraneImage,
			"push", "--insecure", "/work/"+c+".tar", k.regKind+"/fair/fair-"+c+":kind")
		_ = os.Remove(filepath.Join(work, c+".tar"))
		out[c] = k.digest("fair/fair-"+c, "kind")
	}
	l, err := fleet.LoadThirdParty(filepath.Join(k.root, "deploy", "third-party-images.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range l.Images {
		k.must(20*time.Minute, "docker", "run", "--rm", "--network", k.network, kindCraneImage, "copy", "--insecure", m.Image, k.regKind+"/fair/mirror/"+m.Name+":kind")
		if got := k.digest("fair/mirror/"+m.Name, "kind"); got != m.Digest() {
			t.Fatalf("mirror %s: digest %s, the list names %s", m.Name, got, m.Digest())
		}
		out["mirror/"+m.Name] = m.Digest()
	}
	return out
}

var manifestAccept = strings.Join([]string{"application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json",
	"application/vnd.docker.distribution.manifest.list.v2+json", "application/vnd.docker.distribution.manifest.v2+json"}, ", ")

func (k *kindEnv) get(path string) ([]byte, http.Header) {
	k.t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+k.regHost+"/v2/"+path, nil)
	req.Header.Set("Accept", manifestAccept)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		k.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		k.t.Fatalf("registry GET %s: %d %v", path, resp.StatusCode, err)
	}
	return b, resp.Header
}

func (k *kindEnv) digest(repo, ref string) string {
	_, h := k.get(repo + "/manifests/" + ref)
	return h.Get("Docker-Content-Digest")
}

// layout writes repo@digest into an OCI layout: the manifest, and for an
// image its config and layers, for an index its children (and theirs):
// every one with withChildren, else only linux/amd64's.
func (k *kindEnv) layout(dir, repo, digest string, withChildren bool) {
	t := k.t
	blobs := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobs, 0o750); err != nil {
		t.Fatal(err)
	}
	save := func(d string, b []byte) {
		if err := os.WriteFile(filepath.Join(blobs, strings.TrimPrefix(d, "sha256:")), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var fetch func(d string) (string, int)
	fetch = func(d string) (string, int) {
		b, h := k.get(repo + "/manifests/" + d)
		save(d, b)
		mt := strings.Split(h.Get("Content-Type"), ";")[0]
		var m struct {
			MediaType string `json:"mediaType"`
			Config    struct{ Digest string }
			Layers    []struct{ Digest string }
			Manifests []struct {
				Digest   string
				Platform struct{ OS, Architecture string }
			}
		}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		if m.MediaType != "" {
			mt = m.MediaType
		}
		if len(m.Manifests) > 0 {
			for _, c := range m.Manifests {
				if withChildren || c.Platform.OS == "linux" && c.Platform.Architecture == "amd64" {
					fetch(c.Digest)
				}
			}
			return mt, len(b)
		}
		for _, x := range append([]struct{ Digest string }{m.Config}, m.Layers...) {
			body, _ := k.get(repo + "/blobs/" + x.Digest)
			save(x.Digest, body)
		}
		return mt, len(b)
	}
	mt, size := fetch(digest)
	idx := map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
		"manifests": []any{map[string]any{"mediaType": mt, "digest": digest, "size": size}}}
	b, _ := json.Marshal(idx)
	if err := os.WriteFile(filepath.Join(dir, "index.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion": "1.0.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

// release writes the signed package and the pinned key.
func (k *kindEnv) release(digests map[string]string) (pkg, keyFile string) {
	return k.releaseAs(kindPackage{Version: kindRelease}, digests)
}

// kindPackage is a release package of the kind test's images under a
// version (F-014 T-28: TestUpgradeInstaller re-packages the same images as
// later releases, with their upgrade window, entitlement date and notes).
type kindPackage struct {
	Version            string
	UpgradeFrom        []string // default releasetest's
	MinorFirstReleased string   // default releasetest's
	Notes              string   // notes/<version>.md, when set
}

// releaseAs writes the signed package of a version; every package of one
// test is signed by the same release key (k.key, written to release.pub).
func (k *kindEnv) releaseAs(kp kindPackage, digests map[string]string) (pkg, keyFile string) {
	t := k.t
	if k.key == nil {
		k.key = rt.NewKey(t)
	}
	key, version := k.key, kp.Version
	images := map[string]string{}
	var imgs, mirrors []rt.Image
	src := filepath.Join(k.tmp, "layouts")
	for _, c := range kindComponents {
		repo := fleet.DefaultRegistry + "/fair-" + c
		images[c] = repo + "@" + digests[c]
		dir := filepath.Join(src, c)
		if _, err := os.Stat(filepath.Join(dir, "index.json")); err != nil {
			k.layout(dir, "fair/fair-"+c, digests[c], true)
		}
		imgs = append(imgs, rt.Image{Component: c, Repository: repo, Source: dir, Provenance: rt.DefaultProvenance(version)})
	}
	l, err := fleet.LoadThirdParty(filepath.Join(k.root, "deploy", "third-party-images.json"))
	if err != nil {
		t.Fatal(err)
	}
	mirror := l.Mirror(fleet.DefaultRegistry + "/mirror")
	copies := map[string]fleet.Copy{}
	for _, m := range l.Images {
		dir := filepath.Join(src, "mirror-"+m.Name)
		if _, err := os.Stat(filepath.Join(dir, "index.json")); err != nil {
			k.layout(dir, "fair/mirror/"+m.Name, m.Digest(), false)
		}
		ref := mirror[m.Image]
		mirrors = append(mirrors, rt.Image{Component: m.Name, Repository: strings.Split(ref, "@")[0], Source: dir})
		copies[m.Name] = fleet.Copy{Source: m.Repository() + "@" + m.Digest(), Staging: ref, Release: ref}
	}
	// The engine's validation record, from its image.
	cid := k.must(time.Minute, "docker", "create", "fair-kind-engine:kind")
	rec := filepath.Join(k.tmp, "validation.json")
	k.must(time.Minute, "docker", "cp", cid+":/engine/validation.json", rec)
	_, _ = k.cmd(time.Minute, "docker", "rm", cid)
	record, err := os.ReadFile(rec) // #nosec G304 -- the test's file
	if err != nil {
		t.Fatal(err)
	}
	// The chart, rendered as releasegen chart does, with its hooks (the
	// in-cluster preflight, iam migrate): see kindHooks.
	platforms, err := os.ReadFile(filepath.Join(k.root, "deploy", "platforms.json"))
	if err != nil {
		t.Fatal(err)
	}
	rbac, err := fleet.ReleaseRBAC(fleet.RBACSources{Deploy: []string{filepath.Join(k.root, "deploy", "k8s")},
		Hooks: filepath.Join(k.root, "deploy", "k8s", "hooks"), Bundled: filepath.Join(k.root, "deploy", "bundled")})
	if err != nil {
		t.Fatal(err)
	}
	ms, err := l.ManifestMirrors(copies)
	if err != nil {
		t.Fatal(err)
	}
	// The chart carries the signed release manifest and its SHA-256 for
	// the in-cluster preflight hook (F-014 T-19), so it is rendered from
	// the encoded manifest.
	chart := func(manifest []byte) map[string][]byte {
		sum := sha256.Sum256(manifest)
		chartSrc := filepath.Join(k.tmp, "chart-src-"+version)
		o := fleet.ChartOptions{Options: fleet.Options{Release: version, Images: images, Deploy: filepath.Join(k.root, "deploy", "k8s"),
			Keys: filepath.Join(k.root, "deploy", "k8s", "keys"), Mirror: mirror}, Hooks: kindHooks(k.root),
			Bundled: filepath.Join(k.root, "deploy", "bundled"), Registry: fleet.DefaultRegistry, ManifestDigest: hex.EncodeToString(sum[:]),
			Manifest: manifest, Platforms: platforms}
		if err := fleet.RenderChart(o, chartSrc); err != nil {
			t.Fatal(err)
		}
		ch, err := chartloader.LoadDir(chartSrc)
		if err != nil {
			t.Fatal(err)
		}
		tgzDir := filepath.Join(k.tmp, "chart-tgz-"+version)
		if err := os.MkdirAll(tgzDir, 0o750); err != nil {
			t.Fatal(err)
		}
		tgz, err := chartutil.Save(ch, tgzDir)
		if err != nil {
			t.Fatal(err)
		}
		chartBytes, err := os.ReadFile(tgz) // #nosec G304 -- the test's file
		if err != nil {
			t.Fatal(err)
		}
		return map[string][]byte{"chart/" + chartgate.ChartFile(version): chartBytes}
	}
	files := map[string][]byte{preflight.PlatformsFile: platforms}
	if kp.Notes != "" {
		files["notes/"+version+".md"] = []byte(kp.Notes)
	}
	pkg = filepath.Join(k.tmp, "fair-"+version+"-airgap")
	rt.Build(t, pkg, rt.Release{Key: key, Release: version, UpgradeFrom: kp.UpgradeFrom, MinorFirstReleased: kp.MinorFirstReleased, Images: imgs, Mirrors: mirrors, Package: true,
		Files: files, FilesOf: chart,
		Amend: func(m *releasemanifest.Manifest) {
			m.RBAC, m.Mirrors = rbac, ms
			v, err := releasemanifest.EngineValidationFromRecord(m.Images[releasemanifest.EngineComponent], record)
			if err != nil {
				t.Fatal(err)
			}
			m.EngineValidation = v
		}})
	keyFile = filepath.Join(k.tmp, "release.pub")
	if err := os.WriteFile(keyFile, rt.PublicPEM(t, key), 0o600); err != nil {
		t.Fatal(err)
	}
	return pkg, keyFile
}

// kindHooks are the chart's hook objects for the kind release: the
// in-cluster preflight and the iam-migrate Job (deploy/k8s/hooks). The hook
// applies the install's overrides and attestations from fairctl's
// fair-install-decisions (F-014 T-18d), so it passes where fairctl's own
// preflight passed. FAIR_KIND_PREFLIGHT_HOOK=0 leaves the preflight hook
// out (diagnosis only).
func kindHooks(root string) string {
	if os.Getenv("FAIR_KIND_PREFLIGHT_HOOK") == "0" {
		return ""
	}
	return filepath.Join(root, "deploy", "k8s", "hooks")
}

// superuser connects to the bundled database as its superuser through a
// port-forward (verify-full against its CA).
func (k *kindEnv) superuser(ctx context.Context, kube *provisionpkg.Kube) *pgx.Conn {
	t := k.t
	addr, _, err := kube.Forward(ctx, credentials.NSData, "fair-db-rw", 5432)
	if err != nil {
		t.Fatal(err)
	}
	su, ok, err := kube.GetSecret(ctx, credentials.NSData, "fair-db-superuser")
	if err != nil || !ok {
		t.Fatalf("fair-db-superuser: %v", err)
	}
	ca, ok, err := kube.GetSecret(ctx, credentials.NSData, "fair-db-server-ca")
	if err != nil || !ok {
		t.Fatalf("fair-db-server-ca: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.Data["ca.crt"])
	host, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	cfg, _ := pgx.ParseConfig("")
	cfg.Host, cfg.Port, cfg.User, cfg.Password, cfg.Database = host, uint16(p), string(su.Data["username"]), string(su.Data["password"]), "fair" // #nosec G115 -- a parsed port
	cfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: "localhost"}
	cfg.Fallbacks = nil
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// kindNamespaces are the release's namespaces.
var kindNamespaces = []string{"fair-platform", "fair-data", "fair-objects", "fair-identity", "openbao", "fair-observability", "fair-fips-probe"}

// ready checks every workload of the release.
func (k *kindEnv) ready(ctx context.Context, cs kubernetes.Interface) {
	t := k.t
	for _, ns := range kindNamespaces {
		ds, err := cs.AppsV1().Deployments(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range ds.Items {
			want := int32(1)
			if d.Spec.Replicas != nil {
				want = *d.Spec.Replicas
			}
			if d.Status.AvailableReplicas < want {
				t.Errorf("Deployment %s/%s: %d of %d available", ns, d.Name, d.Status.AvailableReplicas, want)
			}
		}
		ss, err := cs.AppsV1().StatefulSets(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range ss.Items {
			want := int32(1)
			if s.Spec.Replicas != nil {
				want = *s.Spec.Replicas
			}
			if s.Status.ReadyReplicas < want {
				t.Errorf("StatefulSet %s/%s: %d of %d ready", ns, s.Name, s.Status.ReadyReplicas, want)
			}
		}
	}
	if !k.p.bundledOpenBao() {
		return // the brought legs (and KeyStore kubernetes-secrets) keep their keys in Kubernetes Secrets
	}
	if ss, err := cs.AppsV1().StatefulSets("openbao").Get(ctx, "openbao", metav1.GetOptions{}); err != nil || ss.Status.ReadyReplicas != 3 {
		t.Errorf("OpenBao: not every server unsealed (%v)", err)
	}
}

// noSecrets is the kind leg of TestSTRIDEF014NoSecrets.
func (k *kindEnv) noSecrets(ctx context.Context, cs kubernetes.Interface, d *installer.Decisions, kv map[string]map[string]string,
	shares, outputs []string, logFile string) {
	t := k.t
	all, err := cs.CoreV1().Secrets("").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var delivered []credentials.Secret
	var helmRecords []string
	for _, s := range all.Items {
		switch {
		case credentials.ManagedSecret(s.Labels):
			delivered = append(delivered, credentials.Secret{Namespace: s.Namespace, Name: s.Name, Data: s.Data})
		case s.Type == "helm.sh/release.v1":
			rec, err := decodeHelmRecord(s.Data["release"])
			if err != nil {
				t.Fatalf("Helm record %s: %v", s.Name, err)
			}
			helmRecords = append(helmRecords, rec)
		}
	}
	if len(helmRecords) == 0 {
		t.Fatal("no Helm release record found")
	}
	needles := credentials.NeedlesOf(delivered, kv)
	for i, s := range shares {
		needles = append(needles, credentials.Needle{From: fmt.Sprintf("OpenBao unseal share %d", i+1), Value: s})
	}
	if len(needles) < 100 {
		t.Fatalf("only %d secret values found", len(needles))
	}
	places := map[string]string{}
	for i, o := range outputs {
		places[fmt.Sprintf("fairctl output %d", i)] = o
	}
	logText, _ := os.ReadFile(logFile) // #nosec G304 -- the test's install log
	places["install log"] = string(logText)
	for _, n := range []string{installrun.ReportJSON, installrun.ReportText} {
		b, _ := os.ReadFile(filepath.Join(filepath.Dir(logFile), n)) // #nosec G304 -- the test's report
		places["install report "+n] = string(b)
	}
	values, _ := json.Marshal(installer.ChartValues(d))
	places["chart values"] = string(values)
	for i, h := range helmRecords {
		places[fmt.Sprintf("Helm release record %d", i)] = h
	}
	cms, err := cs.CoreV1().ConfigMaps("").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cms.Items {
		b, _ := json.Marshal(c.Data)
		bb, _ := json.Marshal(c.BinaryData)
		places["ConfigMap "+c.Namespace+"/"+c.Name] = string(b) + string(bb)
	}
	for _, cm := range []string{"fair-install", preflight.InstallDecisionsConfigMap} {
		if _, ok := places["ConfigMap fair-platform/"+cm]; !ok {
			t.Errorf("no %s ConfigMap", cm)
		}
	}
	logs := k.podLogs(ctx, cs)
	if len(logs) < 10 {
		t.Errorf("only %d container logs read", len(logs))
	}
	for where, text := range logs {
		places[where] = text
	}
	for where, text := range places {
		if found := credentials.ScanForSecrets(text, needles); found != "" {
			t.Errorf("%s holds a generated secret (%s)", where, found)
		}
	}
	t.Logf("no-secrets scan: %d values (with encodings) from %d Secrets, %d OpenBao entries and %d shares, over %d places (%d container logs, %d ConfigMaps, %d Helm records)",
		len(needles), len(delivered), len(kv), len(shares), len(places), len(logs), len(cms.Items), len(helmRecords))
}

// decodeHelmRecord decodes a Helm release Secret's record: base64 of the
// gzipped JSON release (chart, values, manifest, hooks).
func decodeHelmRecord(b []byte) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(string(b))
	if err != nil {
		return "", err
	}
	if len(raw) > 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return "", err
		}
		raw, err = io.ReadAll(zr)
		if err != nil {
			return "", err
		}
	}
	return string(raw), nil
}

// podLogs reads every container's log (and the previous one's) of the
// release's namespaces.
func (k *kindEnv) podLogs(ctx context.Context, cs kubernetes.Interface) map[string]string {
	out := map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, ns := range kindNamespaces {
		pods, err := cs.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			k.t.Fatal(err)
		}
		for _, p := range pods.Items {
			var names []string
			for _, c := range slices.Concat(p.Spec.InitContainers, p.Spec.Containers) {
				names = append(names, c.Name)
			}
			for _, c := range names {
				for _, prev := range []bool{false, true} {
					wg.Add(1)
					go func() {
						defer wg.Done()
						b, err := cs.CoreV1().Pods(ns).GetLogs(p.Name, &corev1.PodLogOptions{Container: c, Previous: prev}).DoRaw(ctx)
						if err != nil {
							return
						}
						mu.Lock()
						out[fmt.Sprintf("log %s/%s/%s (previous %v)", ns, p.Name, c, prev)] = string(b)
						mu.Unlock()
					}()
				}
			}
		}
	}
	wg.Wait()
	return out
}

// diagnose prints the release's pods and recent events after a failure.
func (k *kindEnv) diagnose() {
	out, _ := k.cmd(time.Minute, "kubectl", "--kubeconfig", k.kubeconfig, "get", "pods,jobs,statefulsets", "-A", "-o", "wide")
	k.t.Logf("cluster:\n%s", out)
	out, _ = k.cmd(time.Minute, "kubectl", "--kubeconfig", k.kubeconfig, "get", "events", "-A", "--sort-by=.lastTimestamp")
	if len(out) > 8000 {
		out = out[len(out)-8000:]
	}
	k.t.Logf("events:\n%s", out)
	// The bundled database's operator and its backup plugin explain a
	// Cluster that never becomes ready.
	if k.p.Deps == depsBundled {
		for _, d := range []string{"cnpg-controller-manager", "pgbackup"} {
			out, _ = k.cmd(time.Minute, "kubectl", "--kubeconfig", k.kubeconfig, "-n", "fair-data", "logs", "deploy/"+d, "--all-containers", "--tail=60")
			k.t.Logf("logs fair-data/%s:\n%s", d, out)
		}
		// A recovery Job's pods carry the plugin's sidecar, whose log
		// says why a restore failed.
		out, _ = k.cmd(time.Minute, "kubectl", "--kubeconfig", k.kubeconfig, "-n", "fair-data", "logs", "-l", "batch.kubernetes.io/job-name", "--all-containers", "--prefix", "--tail=80", "--max-log-requests=20")
		k.t.Logf("logs fair-data jobs:\n%s", out)
	}
}
