package keys

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

var deployDir = filepath.Join("..", "..", "deploy", "k8s", "keys")

func docs(t *testing.T, file string) []map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(deployDir, file)) // #nosec G304 -- the repository's own manifests
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var out []map[string]any
	for {
		var d map[string]any
		if err := dec.Decode(&d); errors.Is(err, io.EOF) {
			return out
		} else if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		out = append(out, d)
	}
}

// at walks a decoded document: string keys and int indexes.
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
		if m, _ := x.(map[string]any); m["name"] == name {
			return m
		}
	}
	return nil
}

func serviceEnv(svc string) map[string]string {
	env := map[string]string{}
	for _, m := range Mounts {
		if m.Service == svc {
			maps.Copy(env, m.Env)
		}
	}
	return env
}

func serviceDirs(svc string) []string {
	var dirs []string
	for _, m := range Mounts {
		if m.Service == svc {
			dirs = append(dirs, m.Dir)
		}
	}
	return dirs
}

// deploymentOf names the Deployment holding a service's container: the
// gate runs in the engine's pod (F-005 T-10).
func deploymentOf(svc string) string {
	if svc == EngineGate {
		return "engine"
	}
	return svc
}

func deployment(t *testing.T, ds []map[string]any, svc string) map[string]any {
	t.Helper()
	for _, d := range ds {
		if d["kind"] == "Deployment" && at(d, "metadata", "name") == deploymentOf(svc) {
			return d
		}
	}
	t.Fatalf("no Deployment %s", svc)
	return nil
}

// checkEnv: the service's container has exactly the key environment of
// Mounts, and every path under MountRoot.
func checkEnv(t *testing.T, file string, d map[string]any, svc string) {
	t.Helper()
	c := named(at(d, "spec", "template", "spec", "containers"), svc)
	got := map[string]string{}
	for _, e := range at(c, "env").([]any) {
		m := e.(map[string]any)
		got[m["name"].(string)] = fmt.Sprint(m["value"])
	}
	if !maps.Equal(got, serviceEnv(svc)) {
		t.Errorf("%s %s: env %v, want %v", file, svc, got, serviceEnv(svc))
	}
	if at(d, "spec", "template", "spec", "securityContext", "fsGroup") != 65532 {
		t.Errorf("%s %s: fsGroup is not the services' group", file, svc)
	}
}

// TestDeployManifests ties deploy/k8s/keys to the layout (F-001 T-41):
// every mode delivers the same directories at the same paths.
func TestDeployManifests(t *testing.T) {
	services := []string{Gateway, IAM, Posture, Audit, Risk, Notify, Integrate, EngineGate}

	// F-014 T-04: every Deployment the key stores patch is a reference
	// manifest of deploy/k8s, hardened alike, and takes its keys only from
	// the store (the patches add the key environment).
	t.Run("reference workloads", func(t *testing.T) {
		var ref []map[string]any
		files, err := filepath.Glob(filepath.Join(deployDir, "..", "*.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			ref = append(ref, docs(t, filepath.Join("..", filepath.Base(f)))...)
		}
		keyEnv := map[string]bool{}
		for _, m := range Mounts {
			for k := range m.Env {
				keyEnv[k] = true
			}
		}
		for _, svc := range services {
			d := deployment(t, ref, svc)
			spec := at(d, "spec", "template", "spec")
			psc := at(spec, "securityContext")
			if at(spec, "automountServiceAccountToken") != false || at(psc, "runAsNonRoot") != true || at(psc, "runAsUser") != 65532 ||
				at(psc, "seccompProfile", "type") != "RuntimeDefault" {
				t.Errorf("%s: pod security %v, token automount %v", svc, psc, at(spec, "automountServiceAccountToken"))
			}
			sa, _ := at(spec, "serviceAccountName").(string)
			if !slices.ContainsFunc(ref, func(o map[string]any) bool {
				return o["kind"] == "ServiceAccount" && at(o, "metadata", "name") == sa && at(o, "automountServiceAccountToken") == false
			}) {
				t.Errorf("%s: ServiceAccount %q missing or mounting its token", svc, sa)
			}
			c := named(at(spec, "containers"), svc)
			if c == nil {
				t.Errorf("%s: no container %s in Deployment %s", svc, svc, deploymentOf(svc))
				continue
			}
			sc := at(c, "securityContext")
			if at(sc, "allowPrivilegeEscalation") != false || at(sc, "readOnlyRootFilesystem") != true || fmt.Sprint(at(sc, "capabilities", "drop")) != "[ALL]" {
				t.Errorf("%s: container security %v", svc, sc)
			}
			if img, _ := at(c, "image").(string); img != "ghcr.io/rformer/fair-"+svc+":REPLACE_WITH_DIGEST" {
				t.Errorf("%s: image %q is not the release's placeholder", svc, img)
			}
			if at(c, "livenessProbe", "httpGet", "path") != "/healthz" || at(c, "readinessProbe", "httpGet", "path") != "/readyz" {
				t.Errorf("%s: probes %v %v", svc, at(c, "livenessProbe"), at(c, "readinessProbe"))
			}
			if at(c, "resources", "limits", "memory") == nil {
				t.Errorf("%s: no memory limit", svc)
			}
			env, _ := at(c, "env").([]any)
			for _, e := range env {
				if n, _ := at(e, "name").(string); keyEnv[n] {
					t.Errorf("%s: the reference manifest sets %s, which the key store provides", svc, n)
				}
			}
			if svc == EngineGate {
				continue
			}
			for _, e := range []string{"FAIR_ENV", "FAIR_DEPLOYMENT_MODE", "FAIR_TLS_CERT_FILE", "FAIR_TLS_KEY_FILE"} {
				if named(env, e) == nil {
					t.Errorf("%s: no %s", svc, e)
				}
			}
			// Only the gateway is reached from outside the namespace; every
			// other service from the gateway (and, for posture, its scanner).
			for _, np := range ref {
				if np["kind"] != "NetworkPolicy" || at(np, "spec", "podSelector", "matchLabels", "app.kubernetes.io/name") != svc {
					continue
				}
				rules, _ := at(np, "spec", "ingress").([]any)
				for _, r := range rules {
					from, _ := at(r, "from").([]any)
					for _, f := range from {
						peer := at(f, "podSelector", "matchLabels", "app.kubernetes.io/name")
						switch {
						case svc == Gateway && (at(f, "ipBlock") != nil || peer == Integrate):
						case svc == Posture && peer == "posture-scanner":
						case svc != Gateway && peer == Gateway:
						default:
							t.Errorf("%s: NetworkPolicy %v admits %v", svc, at(np, "metadata", "name"), f)
						}
					}
				}
			}
		}
	})

	t.Run("secret-mounts", func(t *testing.T) {
		ds := docs(t, "secret-mounts.yaml")
		for _, svc := range services {
			d := deployment(t, ds, svc)
			checkEnv(t, "secret-mounts", d, svc)
			c := named(at(d, "spec", "template", "spec", "containers"), svc)
			for _, dir := range serviceDirs(svc) {
				vol := named(at(d, "spec", "template", "spec", "volumes"), "keys-"+dir)
				mode, _ := at(vol, "secret", "defaultMode").(int)
				if at(vol, "secret", "secretName") != "fair-"+svc+"-"+dir || mode == 0 || mode&0o007 != 0 || mode&0o222 != 0 {
					t.Errorf("%s %s: volume %v", svc, dir, vol)
				}
				vm := named(at(c, "volumeMounts"), "keys-"+dir)
				if at(vm, "mountPath") != MountRoot+"/"+dir || at(vm, "readOnly") != true {
					t.Errorf("%s %s: mount %v", svc, dir, vm)
				}
			}
		}
	})

	t.Run("saas", func(t *testing.T) {
		ds := docs(t, filepath.Join("saas", "external-secrets.yaml"))
		want := map[string]bool{}
		for _, m := range Mounts {
			want["fair-"+m.Service+"-"+m.Dir] = true
		}
		for _, d := range ds {
			switch d["kind"] {
			case "SecretStore":
				// Workload identity only: no static cloud credentials.
				b, _ := yaml.Marshal(d)
				if strings.Contains(string(b), "secretRef") || strings.Contains(string(b), "SecretRef") {
					t.Errorf("the SecretStore uses static credentials: %s", b)
				}
				if p, _ := at(d, "spec", "provider").(map[string]any); len(p) != 1 || !slices.ContainsFunc([]string{"aws", "gcpsm", "azurekv"}, func(k string) bool { return p[k] != nil }) {
					t.Errorf("the SecretStore is not a KMS-backed cloud secret manager: %v", p)
				}
			case "ExternalSecret":
				name := at(d, "metadata", "name").(string)
				if !want[name] {
					t.Errorf("unexpected ExternalSecret %s", name)
					continue
				}
				delete(want, name)
				key, _ := at(d, "spec", "dataFrom", 0, "extract", "key").(string)
				var svc, dir string
				for _, m := range Mounts {
					if "fair-"+m.Service+"-"+m.Dir == name {
						svc, dir = m.Service, m.Dir
					}
				}
				if !strings.HasSuffix(key, "/"+svc+"/"+dir) || at(d, "spec", "target", "name") != name || at(d, "spec", "data") != nil ||
					at(d, "spec", "target", "template", "data") != nil {
					t.Errorf("ExternalSecret %s: %v", name, d["spec"])
				}
			default:
				t.Errorf("unexpected %v", d["kind"])
			}
		}
		if len(want) > 0 {
			t.Errorf("no ExternalSecret for %v", slices.Sorted(maps.Keys(want)))
		}
	})

	t.Run("openbao", func(t *testing.T) {
		ds := docs(t, filepath.Join("openbao", "sidecars.yaml"))
		kust, _ := os.ReadFile(filepath.Join(deployDir, "openbao", "kustomization.yaml")) // #nosec G304 -- the repository's own file
		for _, svc := range services {
			d := deployment(t, ds, svc)
			checkEnv(t, "sidecars", d, svc)
			spec := at(d, "spec", "template", "spec")
			agent := named(at(spec, "initContainers"), "openbao-agent")
			img, _ := at(agent, "image").(string)
			sc := at(agent, "securityContext")
			if at(agent, "restartPolicy") != "Always" || !strings.Contains(img, "@sha256:") || at(sc, "runAsNonRoot") != true ||
				at(sc, "readOnlyRootFilesystem") != true || at(sc, "allowPrivilegeEscalation") != false || at(sc, "runAsUser") != 65532 ||
				fmt.Sprint(at(sc, "capabilities", "drop")) != "[ALL]" {
				t.Errorf("%s: agent sidecar %v", svc, agent)
			}
			// The first render happens before the service starts: an init
			// agent that renders once and exits (F-014 T-18c).
			first := named(at(spec, "initContainers"), "openbao-agent-init")
			if first == nil || at(first, "restartPolicy") != nil || !strings.Contains(fmt.Sprint(at(first, "command")), "-exit-after-auth") ||
				at(first, "securityContext", "readOnlyRootFilesystem") != true {
				t.Errorf("%s: no first-render agent %v", svc, first)
			}
			if c := fmt.Sprint(at(agent, "command")); !strings.Contains(c, "/etc/openbao/"+svc+".hcl") {
				t.Errorf("%s: agent command %s", svc, c)
			}
			if at(named(at(spec, "volumes"), "keys"), "emptyDir", "medium") != "Memory" {
				t.Errorf("%s: keys are not in memory", svc)
			}
			if at(named(at(named(at(spec, "containers"), svc), "volumeMounts"), "keys"), "readOnly") != true {
				t.Errorf("%s: the service can write its keys", svc)
			}
			if at(named(at(spec, "volumes"), "openbao-token"), "projected", "sources", 0, "serviceAccountToken", "audience") != "openbao" {
				t.Errorf("%s: the agent's token is not for OpenBao's audience", svc)
			}

			hcl := read(t, "openbao", svc+".hcl")
			for _, want := range []string{`method "kubernetes"`, `role       = "fair-` + svc + `"`, `source      = "/etc/openbao/` + svc + `.ctmpl"`,
				`perms       = "0640"`, `address = "https://`} {
				if !strings.Contains(hcl, want) {
					t.Errorf("%s.hcl lacks %s", svc, want)
				}
			}
			// The template reads exactly the service's entries and writes
			// each only into its own directory, guarded, private.
			// (The platform credentials, fair/platform/<name> into
			// /render/<volume>, are internal/credentials' to check:
			// TestAgentsMatchManifests.)
			var keyLines []string
			for _, l := range strings.Split(read(t, "openbao", svc+".ctmpl"), "\n") {
				if !strings.Contains(l, "secret/data/fair/platform/") {
					keyLines = append(keyLines, l)
				}
			}
			tmpl := strings.Join(keyLines, "\n")
			reads := regexp.MustCompile(`secret "secret/data/fair/([a-z-]+)/([a-z-]+)"`).FindAllStringSubmatch(tmpl, -1)
			writes := regexp.MustCompile(`printf "/keys/([a-z-]+)/%s"`).FindAllStringSubmatch(tmpl, -1)
			var got []string
			for i, r := range reads {
				if r[1] != svc || i >= len(writes) || writes[i][1] != r[2] {
					t.Errorf("%s.ctmpl: entry %v written to %v", svc, r, writes)
				}
				got = append(got, r[2])
			}
			if !slices.Equal(got, serviceDirs(svc)) || strings.Count(tmpl, "regexMatch") != len(got) || strings.Count(tmpl, `"0640"`) != len(got) {
				t.Errorf("%s.ctmpl: reads %v, want %v, each guarded and 0640", svc, got, serviceDirs(svc))
			}
			// The policy grants read on exactly those entries.
			pol := read(t, "openbao", "policy-"+svc+".hcl")
			paths := regexp.MustCompile(`path "secret/data/fair/([a-z-]+)/([a-z-]+)"`).FindAllStringSubmatch(pol, -1)
			platform := 0
			paths = slices.DeleteFunc(paths, func(p []string) bool {
				if p[1] == "platform" {
					platform++
					return true
				}
				return false
			})
			var pd []string
			for _, p := range paths {
				if p[1] != svc {
					t.Errorf("policy-%s grants %s", svc, p[0])
				}
				pd = append(pd, p[2])
			}
			if !slices.Equal(pd, serviceDirs(svc)) || strings.Count(pol, `capabilities = ["read"]`) != len(pd)+platform {
				t.Errorf("policy-%s: %v, want read on %v", svc, pd, serviceDirs(svc))
			}
			for _, f := range []string{svc + ".hcl", svc + ".ctmpl"} {
				if !strings.Contains(string(kust), f) {
					t.Errorf("kustomization.yaml does not ship %s", f)
				}
			}
		}
	})
}

func read(t *testing.T, p ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{deployDir}, p...)...)) // #nosec G304 -- the repository's own files
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
