package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"helm.sh/helm/v4/pkg/action"
	chartloader "helm.sh/helm/v4/pkg/chart/v2/loader"
	helmkube "helm.sh/helm/v4/pkg/kube"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sschema "k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/restmapper"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/rformer/fair-app/internal/chartgate"
	"github.com/rformer/fair-app/internal/fleet"
	"github.com/rformer/fair-app/internal/preflight"
	"github.com/rformer/fair-app/internal/releasemanifest"
)

// F-014 T-19 (F-014-AC-15, AC-19; design §3.2, §7): TestHelmInstallRefusesInsecure.
// Opt-in: FAIR_TEST_HELM_HOOK=1 (CI job helm-hook); needs docker and kind.
// It creates its own kind cluster, named uniquely, with a kubeconfig in its
// temporary directory (never the user's ~/.kube/config or any existing
// context), deletes it afterwards (FAIR_KIND_KEEP=1 keeps it), and:
//
//   - builds the fairctl image from this checkout and pushes it to a
//     registry on kind's network (the only image the test runs; every other
//     image of the chart is named by a digest never pulled);
//   - renders the chart as releasegen chart does, with the release manifest
//     and platforms.json the hook reads;
//   - runs a bare Helm install (the Helm SDK, as `helm install --namespace
//     fair-platform --create-namespace` does, no fairctl): kind has no
//     signature-verifying admission, no NetworkPolicy-enforcing plugin the
//     checks recognize, no shown Secrets encryption and no restricted pod
//     security beyond what the release would label;
//   - checks the install failed in the pre-install hook, the preflight Job's
//     log holds the refused report (in_cluster, no overrides), the hook's
//     RBAC, ServiceAccount, policy and ConfigMap are gone, and none of the
//     release's own objects exists: nothing else was created.
func TestHelmInstallRefusesInsecure(t *testing.T) {
	if os.Getenv("FAIR_TEST_HELM_HOOK") != "1" {
		t.Skip("FAIR_TEST_HELM_HOOK=1 runs a bare helm install against kind (needs docker and kind)")
	}
	for _, tool := range []string{"docker", "kind"} {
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
	k := &kindEnv{t: t, root: root, tmp: tmp, name: "fair-hook-" + hex.EncodeToString(suffix), kubeconfig: filepath.Join(tmp, "kubeconfig")}
	// Nothing in this process may fall back to the user's kubeconfig.
	t.Setenv("KUBECONFIG", k.kubeconfig)
	start := time.Now()

	// --- cluster and registry (as TestInstallKind) ------------------------------
	reg := k.name + "-registry"
	t.Cleanup(func() {
		if os.Getenv("FAIR_KIND_KEEP") == "1" {
			t.Logf("kept: kind cluster %s (kubeconfig %s), registry %s", k.name, k.kubeconfig, reg)
			return
		}
		_, _ = k.cmd(5*time.Minute, "kind", "delete", "cluster", "--name", k.name, "--kubeconfig", k.kubeconfig)
		_, _ = k.cmd(time.Minute, "docker", "rm", "-f", reg)
	})
	cfg := filepath.Join(tmp, "kind.yaml")
	if err := os.WriteFile(cfg, []byte("kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\ncontainerdConfigPatches:\n  - |-\n    [plugins.\"io.containerd.grpc.v1.cri\".registry]\n      config_path = \"/etc/containerd/certs.d\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	k.must(10*time.Minute, "kind", "create", "cluster", "--name", k.name, "--image", kindNodeImage, "--config", cfg, "--kubeconfig", k.kubeconfig, "--wait", "180s")
	k.must(5*time.Minute, "docker", "run", "-d", "--name", reg, "--network", "kind", "-p", "127.0.0.1::5000", "--restart=no", kindRegistryImage)
	hostPort := k.must(time.Minute, "docker", "port", reg, "5000/tcp")
	if i := strings.Index(hostPort, "\n"); i > 0 {
		hostPort = hostPort[:i]
	}
	_, port, _ := net.SplitHostPort(strings.TrimSpace(hostPort))
	k.regHost = "127.0.0.1:" + port
	ip := k.must(time.Minute, "docker", "inspect", "-f", `{{(index .NetworkSettings.Networks "kind").IPAddress}}`, reg)
	k.regKind = ip + ":5000"
	for _, n := range strings.Fields(k.must(time.Minute, "kind", "get", "nodes", "--name", k.name)) {
		k.must(time.Minute, "docker", "exec", n, "sh", "-c", fmt.Sprintf(`mkdir -p /etc/containerd/certs.d/%[1]s && printf '[host."http://%[1]s"]\n  capabilities = ["pull", "resolve"]\n' > /etc/containerd/certs.d/%[1]s/hosts.toml`, k.regKind))
	}
	node := k.must(time.Minute, "docker", "inspect", "-f", `{{(index .NetworkSettings.Networks "kind").IPAddress}}`, k.name+"-control-plane")
	k.step("cluster "+k.name+" and registry "+k.regKind, start)

	// --- the fairctl image ------------------------------------------------------
	work := filepath.Join(tmp, "push")
	if err := os.MkdirAll(work, 0o750); err != nil {
		t.Fatal(err)
	}
	tag := "fair-hook-fairctl:" + k.name
	k.must(60*time.Minute, "docker", "build", "-q", "--provenance=false", "--sbom=false", "--target", fleet.FairctlComponent, "-t", tag, ".")
	t.Cleanup(func() { _, _ = k.cmd(time.Minute, "docker", "rmi", tag) })
	k.must(10*time.Minute, "docker", "save", "-o", filepath.Join(work, "fairctl.tar"), tag)
	k.must(20*time.Minute, "docker", "run", "--rm", "--user", "0:0", "--network", "kind", "-v", work+":/work", kindCraneImage,
		"push", "--insecure", "/work/fairctl.tar", k.regKind+"/fair/fair-fairctl:kind")
	k.step("fairctl image built and pushed", start)

	// --- the chart ----------------------------------------------------------------
	registry := k.regKind + "/fair"
	images := map[string]string{}
	for i, c := range kindComponents {
		images[c] = fmt.Sprintf("%s/fair-%s@sha256:%064x", registry, c, i+1) // never pulled
	}
	images[fleet.FairctlComponent] = registry + "/fair-fairctl@" + k.digest("fair/fair-fairctl", "kind")
	third, err := fleet.LoadThirdParty(filepath.Join(root, "deploy", "third-party-images.json"))
	if err != nil {
		t.Fatal(err)
	}
	rbac, err := fleet.ReleaseRBAC(fleet.RBACSources{Deploy: []string{filepath.Join(root, "deploy", "k8s")},
		Hooks: filepath.Join(root, "deploy", "k8s", "hooks"), Bundled: filepath.Join(root, "deploy", "bundled")})
	if err != nil {
		t.Fatal(err)
	}
	m := &releasemanifest.Manifest{Format: releasemanifest.Format, Release: kindRelease, Images: images, RBAC: rbac}
	if m.Mirrors, err = third.MirrorsAt(registry + "/mirror"); err != nil {
		t.Fatal(err)
	}
	m.EngineValidation = &releasemanifest.EngineValidation{Image: images[releasemanifest.EngineComponent], SuiteVersion: "1", EngineVersion: "1",
		Architecture: "amd64", Passed: true, RunAtUnixMS: 1, RecordSHA256: strings.Repeat("0", 64)}
	mb, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	manFile := filepath.Join(tmp, "release-manifest.json")
	if err := os.WriteFile(manFile, mb, 0o600); err != nil {
		t.Fatal(err)
	}
	digest, err := fleet.ManifestDigest(manFile)
	if err != nil {
		t.Fatal(err)
	}
	platforms, err := os.ReadFile(filepath.Join(root, "deploy", "platforms.json")) // #nosec G304 -- the repository's own file
	if err != nil {
		t.Fatal(err)
	}
	chartDir := filepath.Join(tmp, "chart")
	if err := fleet.RenderChart(fleet.ChartOptions{Options: fleet.Options{Release: kindRelease, Images: images, Deploy: filepath.Join(root, "deploy", "k8s"),
		Keys: filepath.Join(root, "deploy", "k8s", "keys"), Mirror: third.Mirror(registry + "/mirror")}, Hooks: filepath.Join(root, "deploy", "k8s", "hooks"),
		Bundled: filepath.Join(root, "deploy", "bundled"), Registry: registry, ManifestDigest: digest, Manifest: mb, Platforms: platforms}, chartDir); err != nil {
		t.Fatal(err)
	}
	vals := map[string]any{}
	for p, x := range chartgate.BaseValues {
		setValue(vals, p, x)
	}
	setValue(vals, "apiServer.cidr", node+"/32")
	setValue(vals, "ingress.cidr", "172.16.0.0/12")

	// --- the bare helm install -------------------------------------------------------
	ch, err := chartloader.LoadDir(chartDir)
	if err != nil {
		t.Fatal(err)
	}
	flags := genericclioptions.NewConfigFlags(false)
	kc, ns := k.kubeconfig, "fair-platform"
	flags.KubeConfig, flags.Namespace = &kc, &ns
	ac := action.NewConfiguration()
	ac.SetLogger(slog.DiscardHandler)
	if err := ac.Init(flags, ns, "secret"); err != nil {
		t.Fatal(err)
	}
	in := action.NewInstall(ac)
	in.ReleaseName, in.Namespace, in.CreateNamespace = "fair", ns, true
	in.WaitStrategy, in.Timeout = helmkube.HookOnlyStrategy, 10*time.Minute
	ctx := context.Background()
	_, err = in.RunWithContext(ctx, ch, vals)
	k.step("helm install returned", start)
	if err == nil {
		t.Fatal("a bare helm install on kind succeeded: the in-cluster preflight did not refuse")
	}
	if !strings.Contains(err.Error(), "pre-install") {
		t.Fatalf("helm install failed, not in the pre-install hook: %v", err)
	}
	t.Logf("helm install: %v", err)

	// --- what is left ------------------------------------------------------------------
	rc, err := clientcmd.BuildConfigFromFlags("", k.kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		t.Fatal(err)
	}
	// The Job failed, its log is the refused report.
	job, err := cs.BatchV1().Jobs(ns).Get(ctx, "fair-preflight", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("the failed preflight Job is not kept: %v", err)
	}
	if job.Status.Failed == 0 {
		t.Errorf("the preflight Job did not fail: %+v", job.Status)
	}
	pods, err := cs.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: "job-name=fair-preflight"})
	if err != nil || len(pods.Items) == 0 {
		t.Fatalf("the preflight pod: %v", err)
	}
	logs, err := cs.CoreV1().Pods(ns).GetLogs(pods.Items[0].Name, &corev1.PodLogOptions{}).DoRaw(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the preflight Job's log:\n%s", logs)
	// What kind lacks: signature-verifying admission, a NetworkPolicy
	// plugin the checks recognize (kindnet), Secrets shown encrypted at
	// rest; the hook read the cluster (image and RBAC checks against the
	// manifest the chart carries pass). Pod security passes: the release
	// labels its own namespaces restricted (the overlay).
	for _, want := range []string{"purpose: install", "in-cluster: the chart's hook", "result: refused", "release: " + kindRelease,
		"FAIL: signature_admission", "FAIL: network_plugin", "FAIL: admission_policy: namespace/fair-platform",
		"FAIL: secret_store: keystore/secrets-encryption", "ok: image_digests", "ok: platform_rbac", "ok: kubernetes_version"} {
		if !strings.Contains(string(logs), want) {
			t.Errorf("the Job's log lacks %q", want)
		}
	}
	if strings.Contains(string(logs), "override:") {
		t.Error("the in-cluster preflight applied an override")
	}
	// The hook's other objects are deleted with it.
	gone := func(what string, err error) {
		t.Helper()
		if !apierrors.IsNotFound(err) {
			t.Errorf("%s is left after the failed hook: %v", what, err)
		}
	}
	_, err = cs.RbacV1().ClusterRoles().Get(ctx, "fair-preflight", metav1.GetOptions{})
	gone("ClusterRole fair-preflight", err)
	_, err = cs.RbacV1().ClusterRoleBindings().Get(ctx, "fair-preflight", metav1.GetOptions{})
	gone("ClusterRoleBinding fair-preflight", err)
	_, err = cs.CoreV1().ServiceAccounts(ns).Get(ctx, "fair-preflight", metav1.GetOptions{})
	gone("ServiceAccount fair-preflight", err)
	_, err = cs.NetworkingV1().NetworkPolicies(ns).Get(ctx, "fair-preflight", metav1.GetOptions{})
	gone("NetworkPolicy fair-preflight", err)
	_, err = cs.CoreV1().ConfigMaps(ns).Get(ctx, fleet.PreflightRelease, metav1.GetOptions{})
	gone("ConfigMap "+fleet.PreflightRelease, err)

	// Nothing of the release exists: every object the chart renders (but
	// the namespace Helm itself created for the release, which carries
	// none of the chart's labels).
	objs, err := preflight.RenderChart(chartDir, vals, false)
	if err != nil {
		t.Fatal(err)
	}
	dc, err := discovery.NewDiscoveryClientForConfig(rc)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := restmapper.GetAPIGroupResources(dc)
	if err != nil {
		t.Fatal(err)
	}
	mapper := restmapper.NewDiscoveryRESTMapper(groups)
	dyn, err := dynamic.NewForConfig(rc)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, o := range objs {
		md, _ := o["metadata"].(map[string]any)
		name, _ := md["name"].(string)
		namespace, _ := md["namespace"].(string)
		if ann, _ := md["annotations"].(map[string]any); ann["helm.sh/hook"] != nil {
			continue
		}
		gv, err := k8sschema.ParseGroupVersion(fmt.Sprint(o["apiVersion"]))
		if err != nil {
			t.Fatal(err)
		}
		mapping, err := mapper.RESTMapping(k8sschema.GroupKind{Group: gv.Group, Kind: fmt.Sprint(o["kind"])}, gv.Version)
		if meta.IsNoMatchError(err) {
			continue // the type is not even served (a CRD the release's operator would bring)
		} else if err != nil {
			t.Fatal(err)
		}
		var ri dynamic.ResourceInterface = dyn.Resource(mapping.Resource)
		if mapping.Scope.Name() == meta.RESTScopeNameNamespace {
			ri = dyn.Resource(mapping.Resource).Namespace(namespace)
		}
		got, err := ri.Get(ctx, name, metav1.GetOptions{})
		checked++
		if o["kind"] == "Namespace" && name == ns && err == nil {
			// Helm's --create-namespace: none of the chart's labels.
			for l := range maps.Keys(got.GetLabels()) {
				if strings.HasPrefix(l, "pod-security.kubernetes.io/") || strings.HasPrefix(l, "app.kubernetes.io/") {
					t.Errorf("namespace %s carries the chart's label %s", ns, l)
				}
			}
			continue
		}
		if !apierrors.IsNotFound(err) {
			t.Errorf("%s %s/%s exists after the refused install: %v", o["kind"], namespace, name, err)
		}
	}
	if checked < 50 {
		t.Errorf("only %d of the release's objects checked", checked)
	}
	k.step("checks", start)
}
