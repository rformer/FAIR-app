package fleet

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"helm.sh/helm/v4/pkg/chart/common"
	chartutil "helm.sh/helm/v4/pkg/chart/common/util"
	"helm.sh/helm/v4/pkg/chart/v2/loader"
	"helm.sh/helm/v4/pkg/engine"
)

// F-014 T-19 (AC-15; design §3.2): the in-cluster preflight's hook
// ConfigMap carries the release manifest (with the SHA-256 Chart.yaml
// records) and platforms.json, and the hook's purpose is Helm's event.
func TestPreflightReleaseHook(t *testing.T) {
	manifest := []byte(`{"format":"test"}` + "\n")
	platforms := []byte(`{"format":"fair.platforms.v1"}` + "\n")
	sum := sha256.Sum256(manifest)
	digest := hex.EncodeToString(sum[:])
	opts := func(d string) ChartOptions {
		return ChartOptions{Options: Options{Release: "v0.0.0-test", Images: chartImages(), Deploy: filepath.Join(root, "deploy/k8s"),
			Keys: filepath.Join(root, "deploy/k8s/keys"), Mirror: chartMirror(t)}, Hooks: filepath.Join(root, "deploy/k8s/hooks"),
			ManifestDigest: d, Manifest: manifest, Platforms: platforms, Bundled: filepath.Join(root, "deploy/bundled")}
	}
	if err := RenderChart(opts(strings.Repeat("a", 64)), filepath.Join(t.TempDir(), "c")); err == nil || !strings.Contains(err.Error(), "not ManifestDigest") {
		t.Fatalf("a manifest unlike its digest: %v", err)
	}
	out := filepath.Join(t.TempDir(), "chart")
	if err := RenderChart(opts(digest), out); err != nil {
		t.Fatal(err)
	}
	vals, _ := exampleValues(t)
	for _, upgrade := range []bool{false, true} {
		ch, err := loader.LoadDir(out)
		if err != nil {
			t.Fatal(err)
		}
		rv, err := chartutil.ToRenderValues(ch, vals, common.ReleaseOptions{Name: "fair", Namespace: "fair-platform", IsInstall: !upgrade, IsUpgrade: upgrade}, nil)
		if err != nil {
			t.Fatal(err)
		}
		files, err := engine.Render(ch, rv)
		if err != nil {
			t.Fatal(err)
		}
		objs := objects{}
		for n, text := range files {
			if !strings.HasSuffix(n, "NOTES.txt") {
				addObjects(t, objs, text, n)
			}
		}
		cm := objs["ConfigMap/fair-platform/"+PreflightRelease]
		for key, want := range map[string]string{PreflightReleaseKey: "v0.0.0-test", PreflightManifestKey: string(manifest),
			PreflightManifestDigestKey: digest, PreflightPlatformsKey: string(platforms)} {
			if got := dig(cm, "data", key); got != want {
				t.Errorf("%s: %q, want %q", key, got, want)
			}
		}
		event := "install"
		if upgrade {
			event = "upgrade"
		}
		job := objs["Job/fair-platform/fair-preflight"]
		c0 := dig(job, "spec", "template", "spec", "containers").([]any)[0]
		found := false
		for _, e := range dig(c0, "env").([]any) {
			if dig(e, "name") == "FAIR_PREFLIGHT_PURPOSE" {
				found = dig(e, "value") == event
			}
		}
		if !found {
			t.Errorf("upgrade %v: FAIR_PREFLIGHT_PURPOSE is not %s: %v", upgrade, event, dig(c0, "env"))
		}
		vols := dig(job, "spec", "template", "spec", "volumes").([]any)
		mounted := false
		for _, v := range vols {
			if dig(v, "configMap", "name") == PreflightRelease {
				mounted = true
			}
		}
		if !mounted {
			t.Errorf("the preflight Job does not mount %s", PreflightRelease)
		}
	}
	// Without hooks, no ConfigMap.
	plain := filepath.Join(t.TempDir(), "plain")
	o := opts(digest)
	o.Hooks = ""
	if err := RenderChart(o, plain); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(plain, "templates", filepath.FromSlash(PreflightReleaseFile))); !os.IsNotExist(err) {
		t.Errorf("a chart without hooks has %s: %v", PreflightReleaseFile, err)
	}
}
