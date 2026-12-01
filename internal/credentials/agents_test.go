package credentials

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rformer/fair-app/internal/installer"

	yaml "go.yaml.in/yaml/v3"
)

var openbaoDir = filepath.Join("..", "..", "deploy", "k8s", "keys", "openbao")

// TestOpenBaoAgentFiles (F-014 T-18b; design §3.6): the files of
// deploy/k8s/keys/openbao are Agents' (FAIR_UPDATE_GOLDEN=1 rewrites them),
// and nothing else is there but the generated files.
func TestOpenBaoAgentFiles(t *testing.T) {
	want := OpenBaoFiles()
	update := os.Getenv("FAIR_UPDATE_GOLDEN") == "1"
	for name, text := range want {
		p := filepath.Join(openbaoDir, name)
		if update {
			if err := os.WriteFile(p, []byte(text), 0o644); err != nil { // #nosec G306 -- a repository file
				t.Fatal(err)
			}
			continue
		}
		b, err := os.ReadFile(p) // #nosec G304 -- the repository's own files
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if strings.ReplaceAll(string(b), "\r\n", "\n") != text {
			t.Errorf("%s differs from internal/credentials.Agents (FAIR_UPDATE_GOLDEN=1 rewrites it)", name)
		}
	}
	entries, err := os.ReadDir(openbaoDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if _, ok := want[e.Name()]; !ok {
			if update {
				_ = os.Remove(filepath.Join(openbaoDir, e.Name()))
				continue
			}
			t.Errorf("%s is not generated from Agents", e.Name())
		}
	}
}

func readYAMLDocs(t *testing.T, p string) []map[string]any {
	t.Helper()
	b, err := os.ReadFile(p) // #nosec G304 -- the repository's own files
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	var out []map[string]any
	for {
		var d map[string]any
		if err := dec.Decode(&d); err != nil {
			if err.Error() == "EOF" {
				return out
			}
			t.Fatalf("%s: %v", p, err)
		}
		if d != nil {
			out = append(out, d)
		}
	}
}

func at(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[k]
		case int:
			l, _ := v.([]any)
			if k >= len(l) {
				return nil
			}
			v = l[k]
		}
	}
	return v
}

func named(list any, name string) map[string]any {
	l, _ := list.([]any)
	for _, x := range l {
		if m, ok := x.(map[string]any); ok && m["name"] == name {
			return m
		}
	}
	return nil
}

// TestAgentsMatchManifests (F-014 T-18b; design §3.6): every platform
// credential a reference pod mounts as a Secret is rendered by its agent
// (and nothing else is), from the entry Plan delivers it to with the
// OpenBao key store; each role reads exactly its agents' entries; the
// policies' roles are bound to the pods' ServiceAccounts.
func TestAgentsMatchManifests(t *testing.T) {
	var ref []map[string]any
	files, _ := filepath.Glob(filepath.Join("..", "..", "deploy", "k8s", "*.yaml"))
	for _, f := range files {
		if filepath.Base(f) == "breakglass-emergency.yaml" { // run by hand, outside the chart (F-001 T-35)
			continue
		}
		ref = append(ref, readYAMLDocs(t, f)...)
	}
	// The credentials the plan puts in OpenBao with an OpenBao key store.
	d := decisions(t, exampleDoc(t))
	d.Scanner.Access = "grant"
	plan, err := Plan(d)
	if err != nil {
		t.Fatal(err)
	}
	inKV := map[string]bool{}
	asSecret := map[string]bool{}
	for _, g := range plan {
		for _, l := range g.Entries {
			if l.Store == StoreOpenBao {
				inKV[l.Path] = true
			} else if l.Namespace == NSPlatform {
				asSecret[l.Name] = true
			}
		}
	}
	for _, s := range PlatformSecrets() {
		if !inKV[PlatformPath(s)] || asSecret[s] {
			t.Errorf("%s: not delivered to OpenBao with the OpenBao key store", s)
		}
	}
	// What fairctl delivers to fair-platform with Kubernetes Secrets.
	sd := decisions(t, bundledDoc(t))
	sd.Scanner.Access = "grant"
	splan, err := Plan(sd)
	if err != nil {
		t.Fatal(err)
	}
	planned := map[string]bool{}
	for _, g := range splan {
		for _, l := range g.Entries {
			if l.Store == StoreSecret && l.Namespace == NSPlatform {
				planned[l.Name] = true
			}
		}
	}
	covered := map[string]bool{}
	for _, a := range Agents {
		kind, name, _ := strings.Cut(a.Workload, "/")
		covered[a.Workload] = true
		var w map[string]any
		for _, o := range ref {
			if o["kind"] == kind && at(o, "metadata", "name") == name {
				w = o
			}
		}
		if w == nil {
			t.Errorf("%s: no reference manifest", a.Workload)
			continue
		}
		spec := at(w, "spec", "template", "spec")
		if at(spec, "serviceAccountName") != a.ServiceAccount {
			t.Errorf("%s: ServiceAccount %v, the agent's role binds %s", a.Workload, at(spec, "serviceAccountName"), a.ServiceAccount)
		}
		var want []PlatformVolume
		for _, v := range at(spec, "volumes").([]any) {
			sn, _ := at(v, "secret", "secretName").(string)
			switch {
			case sn == "" || sn == "fair-notify-smtp": // not a Secret; the operator's optional relay credentials (F-009)
			case planned[sn]:
				want = append(want, PlatformVolume{at(v, "name").(string), sn})
			default:
				t.Errorf("%s: Secret volume %s (%s) is no credential fairctl delivers", a.Workload, at(v, "name"), sn)
			}
		}
		if !slices.Equal(want, a.Platform) {
			t.Errorf("%s: mounts %v as Secrets, the agent renders %v", a.Workload, want, a.Platform)
		}
	}
	// Every reference pod mounting a platform credential has an agent.
	for _, o := range ref {
		vols, _ := at(o, "spec", "template", "spec", "volumes").([]any)
		for _, v := range vols {
			if sn, _ := at(v, "secret", "secretName").(string); slices.Contains(PlatformSecrets(), sn) && !covered[o["kind"].(string)+"/"+at(o, "metadata", "name").(string)] {
				t.Errorf("%s/%v mounts %s without an agent", o["kind"], at(o, "metadata", "name"), sn)
			}
		}
	}
	// The sidecars swap each of those volumes for the agent's render.
	for _, p := range readYAMLDocs(t, filepath.Join(openbaoDir, "sidecars.yaml")) {
		if p["kind"] == "NetworkPolicy" {
			continue
		}
		wl := p["kind"].(string) + "/" + at(p, "metadata", "name").(string)
		i := slices.IndexFunc(Agents, func(a Agent) bool { return a.Workload == wl })
		if i < 0 {
			t.Errorf("sidecars.yaml patches %s, which has no agent", wl)
			continue
		}
		spec := at(p, "spec", "template", "spec")
		agent := named(at(spec, "initContainers"), "openbao-agent")
		for _, pv := range Agents[i].Platform {
			v := named(at(spec, "volumes"), pv.Volume)
			if _, null := v["secret"]; !null || v["secret"] != nil || at(v, "emptyDir", "medium") != "Memory" {
				t.Errorf("%s: volume %s is not replaced by an in-memory emptyDir: %v", wl, pv.Volume, v)
			}
			if !slices.ContainsFunc(at(agent, "volumeMounts").([]any), func(m any) bool {
				return at(m, "name") == pv.Volume && at(m, "mountPath") == RenderRoot+"/"+pv.Volume
			}) {
				t.Errorf("%s: the agent does not mount %s", wl, pv.Volume)
			}
		}
	}
	// Roles: each reads exactly its agents' entries.
	for _, r := range Roles() {
		paths := RolePaths(r.Name)
		for _, a := range Agents {
			if a.Role != r.Name {
				continue
			}
			for _, v := range a.Platform {
				if !slices.Contains(paths, PlatformPath(v.Secret)) {
					t.Errorf("role %s cannot read %s", r.Name, v.Secret)
				}
			}
		}
		if pol := Policy(r.Name); strings.Count(pol, "path ") != len(paths) || strings.Contains(pol, "*") || strings.Contains(pol, "+") {
			t.Errorf("policy %s:\n%s", r.Name, pol)
		}
	}
}

// The first IdP's client secret is in iam's secrets directory
// (installrun.IDPClientSecretPath): the decisions' file for OIDC, the
// bundled Keycloak's client secret (the same value) otherwise.
func TestIDPClientSecret(t *testing.T) {
	ctx := context.Background()
	m := NewMemoryStore()
	kd := decisions(t, bundledDoc(t))
	kd.IDP = installer.IDP{Kind: "keycloak", Name: "Bundled"}
	deliver(t, Stores{Secrets: m}, kd)
	iam, _, _ := m.GetSecret(ctx, NSPlatform, "fair-iam-secrets")
	kc, _, _ := m.GetSecret(ctx, NSIdentity, "keycloak-client")
	if len(iam.Data[IDPClientSecret]) < 32 || string(iam.Data[IDPClientSecret]) != string(kc.Data["client-secret"]) {
		t.Fatal("iam's copy is not the bundled Keycloak's client secret")
	}
	m = NewMemoryStore()
	deliver(t, Stores{Secrets: m, KV: m}, decisions(t, exampleDoc(t)))
	if got := m.KVList()["fair/iam/secrets"][IDPClientSecret]; got != "brought-oidc-client-secret" {
		t.Fatalf("OIDC client secret %q", got)
	}
}

// With the OpenBao key store the database step reads the role passwords
// from OpenBao.
func TestRolePasswordsFromOpenBao(t *testing.T) {
	m := NewMemoryStore()
	deliver(t, Stores{Secrets: m, KV: m}, decisions(t, exampleDoc(t)))
	pw, err := RolePasswords(context.Background(), Stores{Secrets: m, KV: m})
	if err != nil {
		t.Fatal(err)
	}
	kv := m.KVList()
	if pw["app_rw"] == "" || kv[PlatformPath("iam-db-app")]["password"] != pw["app_rw"] {
		t.Fatal("app_rw's password is not OpenBao's")
	}
	if _, ok, _ := m.GetSecret(context.Background(), NSPlatform, "iam-db-app"); ok {
		t.Error("a role password Secret with the OpenBao key store")
	}
}
