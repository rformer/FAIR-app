package credentials

import (
	"fmt"
	"slices"
	"strings"

	"github.com/rformer/fair-app/internal/keys"
)

// The OpenBao key store's agents (F-001 T-41; F-014 T-18b, design §3.6
// "Platform credentials in the OpenBao store"). Every platform pod that
// mounts keys or platform credentials runs an OpenBao Agent sidecar
// (deploy/k8s/keys/openbao/sidecars.yaml) authenticating as its
// ServiceAccount's role and rendering, from KV v2:
//
//   - its service's key directories (keys.Mounts) into /keys/<dir>, and
//   - the platform credentials its reference manifest mounts as Secret
//     volumes (role passwords, TLS, store and NATS credentials, the export
//     key, CA certificates) into /render/<volume>: with OpenBao the patch
//     turns each of those volumes into an in-memory emptyDir the agent
//     writes, so the service reads the same files at the same paths.
//
// Agents is the authority: the agent configurations, templates and
// policies in deploy/k8s/keys/openbao are generated from it (OpenBaoFiles;
// TestOpenBaoAgentFiles), Plan delivers each platform credential to its
// PlatformPath, and fairctl writes the policies and the roles binding them
// to the ServiceAccounts (internal/provision).

// PlatformVolume is a pod volume holding a platform credential: the
// reference manifest's Secret volume of that name.
type PlatformVolume struct {
	Volume string // the pod's volume name
	Secret string // the Secret the reference manifest mounts (its planned name)
}

// Agent is one OpenBao Agent configuration (<Config>.hcl, <Config>.ctmpl).
type Agent struct {
	Config         string // file names in deploy/k8s/keys/openbao
	Workload       string // the patched object: Deployment/<name> or Job/<name>
	Role           string // OpenBao role and policy: fair-<Role>
	ServiceAccount string // the pod's ServiceAccount in fair-platform
	KeysService    string // keys.Mounts service whose directories it renders ("" for none)
	Platform       []PlatformVolume
}

// RenderRoot is where an agent writes the platform credentials: one
// emptyDir per volume, mounted at RenderRoot/<volume> in the agent.
const RenderRoot = "/render"

// PlatformPath is a platform credential's KV v2 path under the mount.
func PlatformPath(secret string) string { return "fair/platform/" + secret }

// Agents are the platform's agents.
var Agents = []Agent{
	{Config: "gateway", Workload: "Deployment/gateway", Role: "gateway", ServiceAccount: "gateway", KeysService: keys.Gateway,
		Platform: []PlatformVolume{{"tls", "gateway-tls"}, {"db", "gateway-db-app"}, {"db-ca", "db-ca"}}},
	{Config: "iam", Workload: "Deployment/iam", Role: "iam", ServiceAccount: "iam", KeysService: keys.IAM,
		Platform: []PlatformVolume{{"tls", "iam-tls"}, {"db", "iam-db-app"}, {"db-ca", "db-ca"}}},
	{Config: "iam-worker", Workload: "Deployment/iam-worker", Role: "iam", ServiceAccount: "iam",
		Platform: []PlatformVolume{{"db", "iam-db-app"}, {"nats", "iam-worker-nats"}, {"db-ca", "db-ca"}}},
	{Config: "iam-migrate", Workload: "Job/iam-migrate", Role: MigratorRole, ServiceAccount: MigratorRole,
		Platform: []PlatformVolume{{"migrator", "iam-db-migrator"}, {"db-ca", "db-ca"}}},
	{Config: "posture", Workload: "Deployment/posture", Role: "posture", ServiceAccount: "posture", KeysService: keys.Posture,
		Platform: []PlatformVolume{{"tls", "posture-tls"}, {"db", "posture-db-app"}, {"db-ca", "db-ca"}, {"nats", "posture-nats"}, {"export-key", "posture-export-key"}}},
	{Config: "posture-scanner", Workload: "Deployment/posture-scanner", Role: "posture-scanner", ServiceAccount: "posture-scanner",
		Platform: []PlatformVolume{{"tls", "posture-scanner-tls"}}},
	{Config: "audit", Workload: "Deployment/audit", Role: "audit", ServiceAccount: "audit", KeysService: keys.Audit,
		Platform: []PlatformVolume{{"store", "audit-store"}, {"tls", "audit-tls"}, {"db", "audit-db-app"}, {"db-ca", "db-ca"}}},
	{Config: "risk", Workload: "Deployment/risk", Role: "risk", ServiceAccount: "risk", KeysService: keys.Risk,
		Platform: []PlatformVolume{{"tls", "risk-tls"}, {"db", "risk-db-app"}, {"db-ca", "db-ca"}, {"report-store", "report-store"}}},
	{Config: "notify", Workload: "Deployment/notify", Role: "notify", ServiceAccount: "notify", KeysService: keys.Notify,
		Platform: []PlatformVolume{{"tls", "notify-tls"}, {"db", "notify-db-app"}, {"db-ca", "db-ca"}}},
	{Config: "integrate", Workload: "Deployment/integrate", Role: "integrate", ServiceAccount: "integrate", KeysService: keys.Integrate,
		Platform: []PlatformVolume{{"tls", "integrate-tls"}, {"db", "integrate-db-app"}, {"db-ca", "db-ca"}, {"gateway-ca", "gateway-ca"}}},
	{Config: "engine-gate", Workload: "Deployment/engine", Role: "engine-gate", ServiceAccount: "engine", KeysService: keys.EngineGate},
}

// MigratorRole is the migration's OpenBao role and ServiceAccount (F-014
// T-18c; design §3.6 "Migrator credentials"): the iam-migrate Job and the
// emergency break-glass Job (EmergencyAgent) run as it, and only its policy
// reads the migrator's password; the long-running iam and iam-worker pods
// run as iam.
const MigratorRole = "iam-migrate"

// EmergencyAgent is the agent of the emergency break-glass Job
// (deploy/k8s/breakglass-emergency.yaml, F-001 T-35), applied by hand
// outside the chart: with the OpenBao key store it renders the migrator's
// password with the migration's configuration and role. Its patch is
// deploy/k8s/keys/openbao/breakglass-emergency.yaml, not part of
// sidecars.yaml (the chart has no such Job).
var EmergencyAgent = Agent{Config: "iam-migrate", Workload: "Job/iam-breakglass-emergency", Role: MigratorRole, ServiceAccount: MigratorRole,
	Platform: []PlatformVolume{{"migrator", "iam-db-migrator"}, {"db-ca", "db-ca"}}}

// LongRunning reports whether an agent's workload runs continuously (a
// Deployment), unlike a Job that runs once.
func (a Agent) LongRunning() bool { return !strings.HasPrefix(a.Workload, "Job/") }

// Role is an OpenBao role the agents authenticate as: bound to one
// ServiceAccount of fair-platform, its policy fair-<Name>.
type Role struct {
	Name, ServiceAccount string
}

// Roles returns every role once, in Agents' order.
func Roles() []Role {
	var out []Role
	for _, a := range Agents {
		if !slices.ContainsFunc(out, func(r Role) bool { return r.Name == a.Role }) {
			out = append(out, Role{a.Role, a.ServiceAccount})
		}
	}
	return out
}

// keyDirs are the key directories an agent renders.
func (a Agent) keyDirs() []string {
	var out []string
	for _, m := range keys.Mounts {
		if a.KeysService != "" && m.Service == a.KeysService {
			out = append(out, m.Dir)
		}
	}
	return out
}

// PlatformSecrets are the platform credentials the agents render (their
// planned names), sorted.
func PlatformSecrets() []string {
	var out []string
	for _, a := range Agents {
		for _, p := range a.Platform {
			if !slices.Contains(out, p.Secret) {
				out = append(out, p.Secret)
			}
		}
	}
	slices.Sort(out)
	return out
}

// RolePaths are the KV v2 paths (under the mount) a role may read: its
// agents' key directories, then their platform credentials, sorted.
func RolePaths(role string) []string {
	var kd, pl []string
	for _, a := range Agents {
		if a.Role != role {
			continue
		}
		for _, d := range a.keyDirs() {
			if p := "fair/" + a.KeysService + "/" + d; !slices.Contains(kd, p) {
				kd = append(kd, p)
			}
		}
		for _, v := range a.Platform {
			if p := PlatformPath(v.Secret); !slices.Contains(pl, p) {
				pl = append(pl, p)
			}
		}
	}
	slices.Sort(pl)
	return append(kd, pl...)
}

const nameGuard = `^[A-Za-z0-9_-][A-Za-z0-9_.-]*$`

func renderLine(path, dir string) string {
	return fmt.Sprintf(`{{- with secret "%s/data/%s" }}{{ range $name, $value := .Data.data }}{{ if regexMatch "%s" $name }}{{ writeToFile (printf "%s/%%s" $name) "65532" "65532" "0640" $value }}{{ end }}{{ end }}{{ end }}`,
		KVMount, path, nameGuard, dir)
}

// Template is an agent's template: each entry written file by file into
// its directory (only names a key directory can hold), then the readiness
// marker.
func (a Agent) Template() string {
	var b strings.Builder
	b.WriteString("{{- /* Generated from internal/credentials.Agents (F-001 T-41, F-014 T-18b): renders " + a.Workload + "'s\n")
	b.WriteString("     entries from OpenBao, the service keys into " + keys.MountRoot + "/<dir>/<file> and the platform\n")
	b.WriteString("     credentials into " + RenderRoot + "/<volume>/<file>, mode 0640, owned by the services' user: the\n")
	b.WriteString("     agent rewrites them on every refresh, the containers read them through\n")
	b.WriteString("     read-only mounts. Only names a key directory can hold are written. The\n")
	b.WriteString("     output below is the readiness marker. */ -}}\n")
	for _, d := range a.keyDirs() {
		b.WriteString(renderLine("fair/"+a.KeysService+"/"+d, keys.MountRoot+"/"+d) + "\n")
	}
	for _, p := range a.Platform {
		b.WriteString(renderLine(PlatformPath(p.Secret), RenderRoot+"/"+p.Volume) + "\n")
	}
	b.WriteString("rendered\n")
	return b.String()
}

// HCL is an agent's configuration: the JWT auth method fairctl mounts at
// auth/kubernetes (design §3.3: OpenBao validates the projected tokens
// offline with the cluster's issuer keys, with no TokenReview right), the
// template, and a refresh every minute.
func (a Agent) HCL() string {
	return `# Generated from internal/credentials.Agents (F-001 T-41, F-014 T-18b): the OpenBao Agent of
# ` + a.Workload + ` (self-hosted). It logs in at auth/kubernetes (a JWT auth method
# fairctl configures to validate the projected ServiceAccount token, audience
# openbao, offline) as role fair-` + a.Role + `, renders the entries into the pod's
# memory and refreshes them every minute.
vault {
  address = "https://openbao.openbao.svc:8200"
  ca_cert = "/etc/openbao/ca/ca.crt"
}
auto_auth {
  method "kubernetes" {
    mount_path = "auth/kubernetes"
    config = {
      role       = "fair-` + a.Role + `"
      token_path = "/var/run/secrets/openbao/token"
    }
  }
}
template_config {
  static_secret_render_interval = "1m"
  exit_on_retry_failure         = true
}
template {
  source      = "/etc/openbao/` + a.Config + `.ctmpl"
  destination = "` + keys.MountRoot + `/.rendered"
  perms       = "0640"
}
`
}

// Policy is a role's policy: read on its paths and nothing else.
func Policy(role string) string {
	var b strings.Builder
	b.WriteString("# Generated from internal/credentials.Agents (F-001 T-41, F-014 T-18b): role fair-" + role + "\n")
	b.WriteString("# reads its service's keys and the platform credentials its pods mount, and\n# nothing else.\n")
	for _, p := range RolePaths(role) {
		fmt.Fprintf(&b, "path \"%s/data/%s\" {\n  capabilities = [\"read\"]\n}\n", KVMount, p)
	}
	return b.String()
}

// OpenBaoFiles are the generated files of deploy/k8s/keys/openbao, by name.
func OpenBaoFiles() map[string]string {
	out := map[string]string{}
	for _, a := range Agents {
		out[a.Config+".hcl"] = a.HCL()
		out[a.Config+".ctmpl"] = a.Template()
	}
	for _, r := range Roles() {
		out["policy-"+r.Name+".hcl"] = Policy(r.Name)
	}
	out["sidecars.yaml"] = SidecarsYAML()
	out["breakglass-emergency.yaml"] = emergencyHeader + EmergencyAgent.patch(emergencyAgentImage)
	out["kustomization.yaml"] = Kustomization()
	return out
}

// agentImage is the agent image the sidecars name; the chart and fleet
// renders replace it with the release's OpenBao image (built from source
// with the FIPS module, F-014 T-07).
const agentImage = "quay.io/openbao/openbao:2.2.0@sha256:19612d67a4a95d05a7b77c6ebc6c2ac5dac67a8712d8df2e4c31ad28bee7edaa"

const sidecarsHeader = `# Generated from internal/credentials.Agents (F-001 T-41; F-014 T-18b, design
# §3.6; TestOpenBaoAgentFiles): the OpenBao Agent as a native sidecar
# (Kubernetes 1.29+) of every platform pod that mounts keys or platform
# credentials. It authenticates with a projected token for OpenBao's
# audience (the containers themselves have none), renders the service's keys
# into an in-memory /keys shared read-only with the service, and the
# platform credentials into the volumes the reference manifest mounts as
# Secrets, which these patches turn into in-memory emptyDirs (secret: null),
# so the containers read the same files at the same paths; it refreshes
# them every minute. The containers start once the first render is done
# (the init container openbao-agent-init renders once and exits; F-014
# T-18c). A pod restart drops entries removed from OpenBao. The
# service's environment is the same as with secret-mounts.yaml.
# Strategic-merge patches, as there. Each pod's egress to OpenBao is its
# own policy (*-egress-openbao); the migration Job's is a hook like the Job.
`

const emergencyHeader = `# Generated from internal/credentials.EmergencyAgent (F-014 T-18c; design
# §3.6 "Migrator credentials"): the OpenBao Agent of the emergency
# break-glass Job (deploy/k8s/breakglass-emergency.yaml, F-001 T-35), a
# strategic-merge patch applied by hand with the Job, outside the chart:
#
#   kubectl patch --local -f deploy/k8s/breakglass-emergency.yaml --type strategic \
#     --patch-file deploy/k8s/keys/openbao/breakglass-emergency.yaml -o yaml \
#     | kubectl -n fair-platform create -f -
#
# It runs the migration's agent configuration (iam-migrate.hcl, role
# fair-iam-migrate, ServiceAccount iam-migrate), which renders the
# migrator's password and the database CA; the Job's pods carry the
# migration's label, so iam-migrate-egress-openbao lets them reach OpenBao.
# The agent is the release's OpenBao image, like the Job's own image a
# placeholder filled in by hand (the digest the release's iam-migrate Job's
# agent runs).
`

// emergencyAgentImage is the emergency Job's agent image placeholder.
const emergencyAgentImage = "ghcr.io/rformer/fair-openbao:REPLACE_WITH_DIGEST"

// SidecarsYAML is deploy/k8s/keys/openbao/sidecars.yaml.
func SidecarsYAML() string {
	var b strings.Builder
	b.WriteString(sidecarsHeader)
	for i, a := range Agents {
		if i > 0 {
			b.WriteString("---\n")
		}
		b.WriteString(a.patch(agentImage))
	}
	// Egress to OpenBao: DNS and OpenBao's port, one policy per pod.
	for _, a := range Agents {
		_, name, _ := strings.Cut(a.Workload, "/")
		b.WriteString("---\n")
		if strings.HasPrefix(a.Workload, "Job/") {
			b.WriteString("# The chart creates this one as a hook, with the Job and its other egress\n# policy, before the release's objects exist.\n")
		}
		fmt.Fprintf(&b, `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: %s-egress-openbao
  namespace: fair-platform
spec:
  podSelector:
    matchLabels: { app.kubernetes.io/name: %s }
  policyTypes: [Egress]
  egress:
    - to:
        - namespaceSelector:
            matchLabels: { kubernetes.io/metadata.name: openbao }
      ports: [{ port: 8200, protocol: TCP }]
    - ports: [{ port: 53, protocol: UDP }, { port: 53, protocol: TCP }]
`, name, name)
	}
	return b.String()
}

// patch is an agent's strategic-merge patch of its workload: the sidecar,
// the in-memory volumes it renders into, the service's key environment.
func (a Agent) patch(image string) string {
	var b strings.Builder
	{
		kind, name, _ := strings.Cut(a.Workload, "/")
		api := "apps/v1"
		if kind == "Job" {
			api = "batch/v1"
		}
		fmt.Fprintf(&b, `apiVersion: %s
kind: %s
metadata:
  name: %s
  namespace: fair-platform
spec:
  template:
    spec:
      securityContext:
        fsGroup: 65532
      initContainers:
`, api, kind, name)
		// The first render, then the sidecar keeping it current. The
		// release's OpenBao image holds /bao only (no shell, no test for a
		// probe): the init container renders once and exits
		// (-exit-after-auth), so the service starts with its files.
		for _, c := range []struct{ name, restart, flag string }{
			{"openbao-agent-init", "", `, "-exit-after-auth"`},
			{"openbao-agent", "\n          restartPolicy: Always", ""},
		} {
			fmt.Fprintf(&b, `        - name: %s
          image: %s%s
          command: ["/bao", "agent", "-config=/etc/openbao/%s.hcl"%s]
          securityContext:
            runAsNonRoot: true
            runAsUser: 65532
            runAsGroup: 65532
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: ["ALL"] }
            seccompProfile: { type: RuntimeDefault }
          resources:
            requests: { cpu: 10m, memory: 32Mi }
            limits: { memory: 64Mi }
          volumeMounts:
            - { name: keys, mountPath: %s }
`, c.name, image, c.restart, a.Config, c.flag, keys.MountRoot)
			for _, p := range a.Platform {
				fmt.Fprintf(&b, "            - { name: %s, mountPath: %s/%s }\n", p.Volume, RenderRoot, p.Volume)
			}
			b.WriteString(`            - { name: openbao-agent, mountPath: /etc/openbao, readOnly: true }
            - { name: openbao-ca, mountPath: /etc/openbao/ca, readOnly: true }
            - { name: openbao-token, mountPath: /var/run/secrets/openbao, readOnly: true }
`)
		}
		if a.KeysService != "" {
			fmt.Fprintf(&b, "      containers:\n        - name: %s\n          env:\n", a.container())
			for _, m := range keys.Mounts {
				if m.Service != a.KeysService {
					continue
				}
				names := make([]string, 0, len(m.Env))
				for k := range m.Env {
					names = append(names, k)
				}
				slices.Sort(names)
				for _, k := range names {
					fmt.Fprintf(&b, "            - { name: %s, value: %s }\n", k, m.Env[k])
				}
			}
			fmt.Fprintf(&b, "          volumeMounts:\n            - { name: keys, mountPath: %s, readOnly: true }\n", keys.MountRoot)
		}
		b.WriteString("      volumes:\n        - name: keys\n          emptyDir: { medium: Memory, sizeLimit: 1Mi }\n")
		for _, p := range a.Platform {
			fmt.Fprintf(&b, "        - name: %s # %s, rendered from OpenBao\n          secret: null\n          emptyDir: { medium: Memory, sizeLimit: 1Mi }\n", p.Volume, PlatformPath(p.Secret))
		}
		b.WriteString(`        - name: openbao-agent
          configMap: { name: fair-openbao-agent }
        - name: openbao-ca
          configMap: { name: openbao-ca }
        - name: openbao-token
          projected:
            sources:
              - serviceAccountToken: { audience: openbao, expirationSeconds: 600, path: token }
`)
	}
	return b.String()
}

// container is the container an agent's keys are for.
func (a Agent) container() string {
	if a.KeysService == keys.EngineGate {
		return "engine-gate"
	}
	return a.KeysService
}

// Kustomization is deploy/k8s/keys/openbao/kustomization.yaml.
func Kustomization() string {
	var files []string
	for _, a := range Agents {
		files = append(files, a.Config+".hcl", a.Config+".ctmpl")
	}
	return `# Generated from internal/credentials.Agents (F-001 T-41, F-014 T-18b): the
# OpenBao Agent configuration for the platform's pods (kubectl apply -k
# deploy/k8s/keys/openbao). sidecars.yaml patches the Deployments and the
# migration Job; fairctl loads policy-*.hcl into OpenBao and binds each role
# to its ServiceAccount (docs/install/keys.md).
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: fair-platform
generatorOptions:
  disableNameSuffixHash: true
configMapGenerator:
  - name: fair-openbao-agent
    files: [` + strings.Join(files, ", ") + `]
`
}
