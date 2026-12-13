package fleet

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/kustomize/api/krusty"
	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/filesys"

	yaml "go.yaml.in/yaml/v3"
)

// buildDir runs kustomize over dir without load restrictions (as Flux builds
// inside the fleet repository) and returns the objects, ${VAR}s replaced
// from env.
func buildDir(t *testing.T, dir string, env map[string]string) objects {
	t.Helper()
	o := krusty.MakeDefaultOptions()
	o.LoadRestrictions = types.LoadRestrictionsNone
	m, err := krusty.MakeKustomizer(o).Run(filesys.MakeFsOnDisk(), dir)
	if err != nil {
		t.Fatalf("kustomize %s: %v", dir, err)
	}
	y, err := m.AsYaml()
	if err != nil {
		t.Fatal(err)
	}
	text := varRE.ReplaceAllStringFunc(string(y), func(s string) string {
		v, ok := env[varRE.FindStringSubmatch(s)[1]]
		if !ok {
			t.Errorf("%s: no value for %s", dir, s)
		}
		return v
	})
	objs := objects{}
	addObjects(t, objs, text, dir)
	return objs
}

func envOf(c any) map[string]any {
	out := map[string]any{}
	for _, e := range asList(dig(c, "env")) {
		name, _ := dig(e, "name").(string)
		if v, ok := dig(e, "value").(string); ok {
			out[name] = v
		} else {
			out[name] = dig(e, "valueFrom")
		}
	}
	return out
}

// TestSaaSLicenseDelivery ties F-014 T-34b (OQ16; design §3.18) to the
// fleet: the instance's licence and decisions reach the iam-migrate Job
// as the ConfigMap iam-migrate-saas (the Flux Kustomization fair-license
// over instances/<id>/license, reconciled before fair-migrate, never
// substituted); the release names itself in iam-migrate-release (releasegen
// fleet -manifest); fair-migrate's patch gives the Job mode saas, the
// instance, both files and the release; the chart's Job keeps its mode
// alone and no SaaS input.
func TestSaaSLicenseDelivery(t *testing.T) {
	env := readEnv(t, filepath.Join(root, "deploy/fleet/instances/example/instance.env"))
	digest := strings.Repeat("ab", 32)

	// The release names itself in the migrate directory, only when asked.
	out := filepath.Join(t.TempDir(), "artifact")
	l, err := LoadThirdParty(filepath.Join(root, "deploy/third-party-images.json"))
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Release: "v1.2.3", Images: images(), Deploy: filepath.Join(root, "deploy/k8s"), Keys: filepath.Join(root, "deploy/k8s/keys"),
		Mirror: l.Mirror(mirrorPrefix), ManifestDigest: digest}
	if err := Render(o, out); err != nil {
		t.Fatal(err)
	}
	migrate := buildDir(t, filepath.Join(out, DirMigrate), env)
	cm := migrate["ConfigMap/fair-platform/"+MigrateReleaseConfigMap]
	if dig(cm, "data", "release") != "v1.2.3" || dig(cm, "data", "manifest_sha256") != digest {
		t.Fatalf("%s: %v", MigrateReleaseConfigMap, cm)
	}
	if files := readAll(t, render(t)); files["migrate/"+MigrateReleaseConfigMap+".yaml"] != "" {
		t.Error("the release ConfigMap without a manifest digest")
	}
	bad := o
	bad.ManifestDigest = "not-a-digest"
	if err := Render(bad, filepath.Join(t.TempDir(), "bad")); err == nil {
		t.Error("a malformed manifest digest is accepted")
	}

	// Flux: fair-license after the namespaces, before the migration, from
	// the fleet repository, without substitution.
	ds := fleetDocs(t, "flux")
	lic := named(ds, "Kustomization", "fair-license")
	if lic == nil || dig(lic, "spec", "sourceRef", "kind") != "GitRepository" || dig(lic, "spec", "sourceRef", "name") != "flux-system" ||
		dig(lic, "spec", "postBuild") != nil || dig(lic, "spec", "wait") != true ||
		dig(lic, "spec", "path") != "./instances/REPLACE_WITH_INSTANCE/license" {
		t.Fatalf("fair-license: %v", lic)
	}
	var deps []string
	for _, x := range asList(dig(lic, "spec", "dependsOn")) {
		deps = append(deps, dig(x, "name").(string))
	}
	if !slices.Contains(deps, "fair-namespaces") {
		t.Errorf("fair-license depends on %v", deps)
	}
	mig := named(ds, "Kustomization", "fair-migrate")
	deps = nil
	for _, x := range asList(dig(mig, "spec", "dependsOn")) {
		deps = append(deps, dig(x, "name").(string))
	}
	if !slices.Contains(deps, "fair-license") || !slices.Contains(deps, "fair-secrets") {
		t.Errorf("fair-migrate depends on %v", deps)
	}

	// fair-migrate's patches over the rendered migrate directory, as Flux
	// applies them: the Job reads both files and the release in mode saas.
	patched := filepath.Join(out, "patched")
	if err := os.Mkdir(patched, 0o700); err != nil {
		t.Fatal(err)
	}
	patches := asList(dig(mig, "spec", "patches"))
	k, err := yaml.Marshal(map[string]any{"apiVersion": "kustomize.config.k8s.io/v1beta1", "kind": "Kustomization",
		"resources": []string{"../" + DirMigrate}, "patches": patches})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(patched, "kustomization.yaml"), k, 0o600); err != nil {
		t.Fatal(err)
	}
	job := buildDir(t, patched, env)["Job/fair-platform/iam-migrate"]
	cs := asList(dig(job, "spec", "template", "spec", "containers"))
	if len(cs) != 1 {
		t.Fatalf("the patched Job has %d containers", len(cs))
	}
	e := envOf(cs[0])
	for k, want := range map[string]any{"FAIR_DEPLOYMENT_MODE": "saas", "FAIR_INSTANCE": env["FAIR_INSTANCE"],
		"FAIR_SAAS_LICENSE_FILE": "/saas/license.json", "FAIR_SAAS_DECISIONS_FILE": "/saas/decisions.yaml"} {
		if e[k] != want {
			t.Errorf("%s = %v, want %v", k, e[k], want)
		}
	}
	for k, key := range map[string]string{"FAIR_RELEASE": "release", "FAIR_RELEASE_MANIFEST_SHA256": "manifest_sha256"} {
		if dig(e[k], "configMapKeyRef", "name") != MigrateReleaseConfigMap || dig(e[k], "configMapKeyRef", "key") != key {
			t.Errorf("%s from %v", k, e[k])
		}
	}
	var mounted bool
	for _, m := range asList(dig(cs[0], "volumeMounts")) {
		mounted = mounted || dig(m, "name") == "saas" && dig(m, "mountPath") == "/saas" && dig(m, "readOnly") == true
	}
	var volume bool
	for _, v := range asList(dig(job, "spec", "template", "spec", "volumes")) {
		volume = volume || dig(v, "name") == "saas" && dig(v, "configMap", "name") == "iam-migrate-saas"
	}
	if !mounted || !volume {
		t.Errorf("the Job does not mount iam-migrate-saas at /saas: %v", dig(job, "spec", "template", "spec"))
	}

	// The reference Job (the chart's): its mode, no SaaS input.
	refEnv := map[string]string{}
	for k, v := range env {
		refEnv[k] = v
	}
	refEnv[ModeVariable] = "self-hosted"
	ref := buildDir(t, filepath.Join(out, DirMigrate), refEnv)
	re := envOf(asList(dig(ref["Job/fair-platform/iam-migrate"], "spec", "template", "spec", "containers"))[0])
	if re["FAIR_DEPLOYMENT_MODE"] != "self-hosted" || re["FAIR_INSTANCE"] != nil || re["FAIR_SAAS_LICENSE_FILE"] != nil {
		t.Errorf("the reference Job's env: %v", re)
	}

	// The example instance: fair-license reads instances/example/license,
	// which turns license.json and preflight.yaml into iam-migrate-saas.
	inst := buildDir(t, filepath.Join(root, "deploy/fleet/instances/example"), env)
	if p := dig(inst["Kustomization/flux-system/fair-license"], "spec", "path"); p != "./instances/example/license" {
		t.Errorf("the example's fair-license path: %v", p)
	}
	ex := filepath.Join(t.TempDir(), "example")
	if err := os.CopyFS(ex, os.DirFS(filepath.Join(root, "deploy/fleet/instances/example"))); err != nil {
		t.Fatal(err)
	}
	licence := `{"format": "fair.license-file.v1", "license": {}}` + "\n"
	if err := os.WriteFile(filepath.Join(ex, "license.json"), []byte(licence), 0o600); err != nil {
		t.Fatal(err)
	}
	pre, err := os.ReadFile(filepath.Join(ex, "preflight.yaml")) // #nosec G304 -- the test's copy
	if err != nil {
		t.Fatal(err)
	}
	got := buildDir(t, filepath.Join(ex, "license"), map[string]string{})
	saas := got["ConfigMap/fair-platform/iam-migrate-saas"]
	if len(got) != 1 || dig(saas, "data", "license.json") != licence || dig(saas, "data", "decisions.yaml") != string(pre) {
		t.Fatalf("the instance's licence ConfigMap: %v", got)
	}
	if !strings.Contains(string(pre), "mode: saas") {
		t.Error("the example's decisions are not mode saas")
	}
}
