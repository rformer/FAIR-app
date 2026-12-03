package preflight

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rformer/fair-app/internal/fleet"
	"github.com/rformer/fair-app/internal/scanner/checks"
)

// F-014 T-19 (AC-15, AC-19; design §3.2): the in-cluster preflight's
// inputs and the hook's read-only RBAC.

// The ConfigMap's keys are internal/fleet's, which renders it.
func TestInClusterKeysMatchChart(t *testing.T) {
	for got, want := range map[string]string{InClusterObjectsKey: fleet.PreflightObjectsKey, InClusterReleaseKey: fleet.PreflightReleaseKey,
		InClusterManifestKey: fleet.PreflightManifestKey, InClusterManifestDigestKey: fleet.PreflightManifestDigestKey,
		InClusterPlatformsKey: fleet.PreflightPlatformsKey} {
		if got != want {
			t.Errorf("key %q, the chart's %q", got, want)
		}
	}
	// The Job mounts the ConfigMap and the OpenBao CA where the command
	// reads them.
	b, err := os.ReadFile(filepath.Join(root, "deploy/k8s/hooks/preflight.yaml")) // #nosec G304 -- the repository's file
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"mountPath: " + InClusterDir, "mountPath: " + filepath.ToSlash(filepath.Dir(InClusterOpenBaoCA)),
		"name: " + fleet.PreflightRelease, `command: ["/fairctl", "preflight", "-in-cluster"]`, fleet.HelmEventPlaceholder} {
		if !strings.Contains(string(b), s) {
			t.Errorf("deploy/k8s/hooks/preflight.yaml lacks %q", s)
		}
	}
}

func writeRelease(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for k, v := range files {
		if err := os.WriteFile(filepath.Join(dir, k), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestReadInClusterRelease(t *testing.T) {
	m := fixtureManifest(t)
	mb, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(mb)
	digest := hex.EncodeToString(sum[:])
	pb, err := os.ReadFile(filepath.Join(root, "deploy", PlatformsFile)) // #nosec G304 -- the repository's file
	if err != nil {
		t.Fatal(err)
	}
	objs := "apiVersion: v1\nkind: Namespace\nmetadata: { name: fair-platform }\n---\napiVersion: v1\nkind: Service\nmetadata: { name: iam, namespace: fair-platform }\n"
	full := map[string]string{InClusterReleaseKey: "1.0.0\n", InClusterObjectsKey: objs, InClusterManifestKey: string(mb),
		InClusterManifestDigestKey: digest, InClusterPlatformsKey: string(pb)}
	r, err := ReadInClusterRelease(writeRelease(t, full))
	if err != nil {
		t.Fatal(err)
	}
	if r.Release != "1.0.0" || len(r.Objects) != 2 || r.Manifest == nil || r.Manifest.Release != "1.0.0" || r.Platforms == nil {
		t.Fatalf("%+v", r)
	}
	// Without the manifest and platforms: read, the checks needing them
	// then fail (never pass).
	bare := map[string]string{InClusterReleaseKey: "1.0.0", InClusterObjectsKey: objs}
	if r, err := ReadInClusterRelease(writeRelease(t, bare)); err != nil || r.Manifest != nil || r.Platforms != nil {
		t.Fatalf("%+v %v", r, err)
	}
	for name, mutate := range map[string]func(map[string]string){
		"no release":       func(f map[string]string) { delete(f, InClusterReleaseKey) },
		"no objects":       func(f map[string]string) { delete(f, InClusterObjectsKey) },
		"empty objects":    func(f map[string]string) { f[InClusterObjectsKey] = "" },
		"digest differs":   func(f map[string]string) { f[InClusterManifestDigestKey] = strings.Repeat("0", 64) },
		"no digest":        func(f map[string]string) { delete(f, InClusterManifestDigestKey) },
		"other release":    func(f map[string]string) { f[InClusterReleaseKey] = "2.0.0" },
		"unknown field":    func(f map[string]string) { f[InClusterManifestKey] = `{"x":1}` },
		"bad platforms":    func(f map[string]string) { f[InClusterPlatformsKey] = "{}" },
		"objects not YAML": func(f map[string]string) { f[InClusterObjectsKey] = "kind: [" },
	} {
		f := map[string]string{}
		for k, v := range full {
			f[k] = v
		}
		mutate(f)
		if r, err := ReadInClusterRelease(writeRelease(t, f)); err == nil {
			t.Errorf("%s: read %+v", name, r)
		}
	}
}

func TestKeyStoreOf(t *testing.T) {
	agent := map[string]any{"kind": "Deployment", "metadata": map[string]any{"name": "iam", "namespace": "fair-platform"},
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"initContainers": []any{map[string]any{"name": "openbao-agent"}}}}}}
	servers := map[string]any{"kind": "StatefulSet", "metadata": map[string]any{"name": "openbao", "namespace": "openbao"}}
	for _, c := range []struct {
		objs []map[string]any
		want KeyStore
	}{
		{nil, KeyStore{Kind: KeyStoreSecrets}},
		{[]map[string]any{servers}, KeyStore{Kind: KeyStoreSecrets}},
		{[]map[string]any{agent}, KeyStore{Kind: KeyStoreOpenBao}},
		{[]map[string]any{agent, servers}, KeyStore{Kind: KeyStoreOpenBao, Bundled: true}},
	} {
		if got := KeyStoreOf(c.objs); fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%d objects: %+v, want %+v", len(c.objs), got, c.want)
		}
	}
}

// hookRule is one rule of the hook's ClusterRole.
type hookRule struct {
	APIGroups []string `json:"apiGroups"`
	Resources []string `json:"resources"`
	Verbs     []string `json:"verbs"`
}

// HookClusterRole reads the hook's ClusterRole rules.
func hookClusterRole(t *testing.T) []hookRule {
	t.Helper()
	for _, d := range yamlFile(t, filepath.Join(root, "deploy/k8s/hooks/preflight.yaml")) {
		if d["kind"] != "ClusterRole" {
			continue
		}
		b, _ := json.Marshal(d["rules"])
		var rules []hookRule
		if err := json.Unmarshal(b, &rules); err != nil {
			t.Fatal(err)
		}
		return rules
	}
	t.Fatal("no ClusterRole in the hook")
	return nil
}

// TestHookRBACCoversReads (F-014 T-19; design §7 "the installer or its
// hooks leave cluster-wide rights behind"): the hook's ClusterRole grants
// exactly what a preflight run reads, over every distribution fixture,
// pass and fail, in every mode and with either key store: each resource the
// run lists is granted get and list, and each granted resource is read by
// some run. Nothing else: no watch, no write, no Secrets.
func TestHookRBACCoversReads(t *testing.T) {
	granted := map[string]bool{}
	for _, r := range hookClusterRole(t) {
		if !slices.Equal(r.Verbs, []string{"get", "list"}) {
			t.Errorf("rule %v: verbs %v, want get and list", r.Resources, r.Verbs)
		}
		for _, g := range r.APIGroups {
			for _, res := range r.Resources {
				granted[g+"/"+res] = true
			}
		}
	}
	read := map[string]bool{}
	noDial := func(context.Context, string) (net.Conn, error) { return nil, errors.New("no route") }
	for _, d := range distributions {
		for _, variant := range []string{"pass", "fail"} {
			f := loadFixture(t, d.name, variant)
			for _, mode := range Modes {
				for _, ks := range []KeyStore{{Kind: KeyStoreSecrets}, {Kind: KeyStoreOpenBao, Bundled: true}} {
					api := newAPIServer(t, set(t, f.all, f.notServed), f.version)
					cl := clusterOptions(t, d.name, variant)
					cl.KeyStore = ks
					if _, err := Run(context.Background(), Options{Live: api.client(t), Objects: f.all, Scope: fixtureScope,
						Config:  checks.Config{Manifest: fixtureManifest(t), PSADefault: d.psaDefault, Dial: noDial},
						Release: "1.0.0", Purpose: PurposeInstall, Mode: mode, Cluster: cl, InCluster: true}); err != nil {
						t.Fatal(err)
					}
					api.readOnly(t)
					for _, req := range api.requests() {
						_, target, _ := strings.Cut(req, " ")
						p, _, _ := strings.Cut(target, "?")
						if p == "/version" {
							continue // every authenticated user's (system:public-info-viewer)
						}
						r, _, ok := resourceOf(p)
						if !ok {
							t.Errorf("%s/%s %s: request %s", d.name, variant, mode, req)
							continue
						}
						k := r.Group + "/" + r.Plural
						read[k] = true
						if !granted[k] {
							t.Errorf("%s/%s %s: reads %s, which the hook's ClusterRole does not grant", d.name, variant, mode, k)
						}
					}
				}
			}
		}
	}
	for k := range granted {
		if !read[k] {
			t.Errorf("the hook's ClusterRole grants %s, which no run reads", k)
		}
	}
}

// The in-cluster run says it ran in-cluster; without fairctl's install
// decisions it has no overrides, with them it applies their overrides as the
// CLI does (F-014 T-18d).
func TestInClusterReport(t *testing.T) {
	f := loadFixture(t, "kind", "fail")
	api := newAPIServer(t, set(t, f.all, f.notServed), f.version)
	o := Options{Live: api.client(t), Objects: f.all, Scope: fixtureScope, Config: checks.Config{Manifest: fixtureManifest(t),
		Dial: func(context.Context, string) (net.Conn, error) { return nil, errors.New("no route") }},
		Release: "1.0.0", Purpose: PurposeInstall, Mode: ModeSelfHosted, InCluster: true}
	rep, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.InCluster || rep.Result != Refused || len(rep.Overrides) != 0 {
		t.Fatalf("in_cluster %v, result %s, overrides %v", rep.InCluster, rep.Result, rep.Overrides)
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"in_cluster":true`) {
		t.Errorf("the report does not say in_cluster: %s", b)
	}
	var subject string
	for _, c := range rep.Checks {
		if c.ID == "network_plugin" && len(c.Findings) > 0 {
			subject = c.Findings[0].Subject
		}
	}
	if subject == "" {
		t.Fatal("kind's fail fixture has no network_plugin finding")
	}
	o.Overrides = []Override{{Check: "network_plugin", Subject: subject, Reason: "the install's recorded override"}}
	rep, err = Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Overrides) != 1 || !rep.Overrides[0].Applied {
		t.Errorf("the install decisions' override in-cluster: %+v", rep.Overrides)
	}
}
