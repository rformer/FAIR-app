package credentials

import (
	"context"
	"fmt"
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
	ref := referenceObjects(t)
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
	for _, a := range append(slices.Clone(Agents), EmergencyAgent) {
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
	patches := readYAMLDocs(t, filepath.Join(openbaoDir, "sidecars.yaml"))
	patches = append(patches, readYAMLDocs(t, filepath.Join(openbaoDir, "breakglass-emergency.yaml"))...)
	all := append(slices.Clone(Agents), EmergencyAgent)
	for _, p := range patches {
		if p["kind"] == "NetworkPolicy" {
			continue
		}
		wl := p["kind"].(string) + "/" + at(p, "metadata", "name").(string)
		i := slices.IndexFunc(all, func(a Agent) bool { return a.Workload == wl })
		if i < 0 {
			t.Errorf("sidecars.yaml patches %s, which has no agent", wl)
			continue
		}
		spec := at(p, "spec", "template", "spec")
		agent := named(at(spec, "initContainers"), "openbao-agent")
		if !slices.Contains(at(agent, "command").([]any), any("-config=/etc/openbao/"+all[i].Config+".hcl")) {
			t.Errorf("%s: the agent does not run %s.hcl", wl, all[i].Config)
		}
		for _, pv := range all[i].Platform {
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

// referenceObjects are deploy/k8s's objects, the hand-run emergency
// break-glass Job included.
func referenceObjects(t *testing.T) []map[string]any {
	t.Helper()
	var ref []map[string]any
	files, _ := filepath.Glob(filepath.Join("..", "..", "deploy", "k8s", "*.yaml"))
	for _, f := range files {
		ref = append(ref, readYAMLDocs(t, f)...)
	}
	return ref
}

// TestMigratorOnlyForJobs (F-014 T-18c; design §3.6 "Migrator
// credentials"): the database migrator's password (iam-db-migrator) is
// readable only by the migration's role and ServiceAccount, which only the
// iam-migrate and emergency break-glass Jobs run as. No long-running pod's
// OpenBao role reads it, no long-running pod mounts it (as a Secret volume,
// a projected source or an environment reference), and no long-running pod
// runs as the migration's ServiceAccount.
func TestMigratorOnlyForJobs(t *testing.T) {
	const migrator = "iam-db-migrator"
	migratorPath := PlatformPath(migrator)
	all := append(slices.Clone(Agents), EmergencyAgent)
	for _, a := range all {
		reads := slices.Contains(RolePaths(a.Role), migratorPath)
		switch {
		case a.LongRunning() && reads:
			t.Errorf("%s (long-running) runs as role fair-%s, which reads %s", a.Workload, a.Role, migratorPath)
		case a.LongRunning() && a.ServiceAccount == MigratorRole:
			t.Errorf("%s (long-running) runs as the migration's ServiceAccount", a.Workload)
		case !a.LongRunning() && slices.ContainsFunc(a.Platform, func(v PlatformVolume) bool { return v.Secret == migrator }) && a.Role != MigratorRole:
			t.Errorf("%s renders the migrator's password as role fair-%s", a.Workload, a.Role)
		}
	}
	// Only the migration's role reads it, and that role is bound to the
	// migration's ServiceAccount alone.
	for _, r := range Roles() {
		if slices.Contains(RolePaths(r.Name), migratorPath) != (r.Name == MigratorRole) {
			t.Errorf("role fair-%s: reads %s = %v", r.Name, migratorPath, r.Name != MigratorRole)
		}
		if r.Name == MigratorRole && r.ServiceAccount != MigratorRole {
			t.Errorf("role fair-%s is bound to ServiceAccount %s", r.Name, r.ServiceAccount)
		}
		if r.Name != MigratorRole && r.ServiceAccount == MigratorRole {
			t.Errorf("role fair-%s is bound to the migration's ServiceAccount", r.Name)
		}
	}
	if !strings.Contains(Policy(MigratorRole), migratorPath) {
		t.Errorf("policy fair-%s does not read %s", MigratorRole, migratorPath)
	}
	for _, r := range Roles() {
		if r.Name != MigratorRole && strings.Contains(Policy(r.Name), migrator) {
			t.Errorf("policy fair-%s names %s", r.Name, migrator)
		}
	}
	// The reference manifests (Kubernetes Secrets): only Jobs mount it, and
	// only pods of the migration's ServiceAccount.
	jobs := 0
	for _, o := range referenceObjects(t) {
		kind, _ := o["kind"].(string)
		spec := at(o, "spec", "template", "spec")
		if spec == nil {
			continue
		}
		name := kind + "/" + at(o, "metadata", "name").(string)
		sa, _ := at(spec, "serviceAccountName").(string)
		mounts := mountsSecret(spec, migrator)
		switch {
		case kind != "Job" && mounts:
			t.Errorf("%s (long-running) mounts %s", name, migrator)
		case kind != "Job" && sa == MigratorRole:
			t.Errorf("%s (long-running) runs as ServiceAccount %s", name, MigratorRole)
		case kind == "Job" && mounts && sa != MigratorRole:
			t.Errorf("%s mounts %s as ServiceAccount %s", name, migrator, sa)
		case kind == "Job" && mounts:
			jobs++
		}
	}
	if jobs != 2 {
		t.Errorf("%d Jobs mount %s, want the migration and the emergency break-glass", jobs, migrator)
	}
	// The OpenBao patches: only the Jobs' render it.
	patches := readYAMLDocs(t, filepath.Join(openbaoDir, "sidecars.yaml"))
	patches = append(patches, readYAMLDocs(t, filepath.Join(openbaoDir, "breakglass-emergency.yaml"))...)
	for _, p := range patches {
		if kind := p["kind"]; kind != "NetworkPolicy" && kind != "Job" && strings.Contains(fmt.Sprint(p), migrator) {
			t.Errorf("%s/%v renders %s", kind, at(p, "metadata", "name"), migrator)
		}
	}
}

// mountsSecret reports whether a pod spec reaches a Secret: a volume, a
// projected source, or an environment reference.
func mountsSecret(spec any, secret string) bool {
	vols, _ := at(spec, "volumes").([]any)
	for _, v := range vols {
		if at(v, "secret", "secretName") == secret {
			return true
		}
		srcs, _ := at(v, "projected", "sources").([]any)
		for _, s := range srcs {
			if at(s, "secret", "name") == secret {
				return true
			}
		}
	}
	for _, list := range []string{"containers", "initContainers"} {
		cs, _ := at(spec, list).([]any)
		for _, c := range cs {
			envs, _ := at(c, "env").([]any)
			for _, e := range envs {
				if at(e, "valueFrom", "secretKeyRef", "name") == secret {
					return true
				}
			}
			froms, _ := at(c, "envFrom").([]any)
			for _, f := range froms {
				if at(f, "secretRef", "name") == secret {
					return true
				}
			}
		}
	}
	return false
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
