package pgbackup

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/cloudnative-pg/cnpg-i/pkg/identity"
	"github.com/cloudnative-pg/cnpg-i/pkg/lifecycle"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// Version is the plugin's version (the release's; cmd/pgbackup sets it).
var Version = "dev"

func metadata() *identity.GetPluginMetadataResponse {
	return &identity.GetPluginMetadataResponse{
		Name:        PluginName,
		Version:     Version,
		DisplayName: "FAIR platform backups",
		Description: "Encrypted WAL archiving and base backups in the fair.backup.v1 format (F-014 T-24)",
		ProjectUrl:  "https://github.com/rformer/fair-app",
		License:     "Proprietary",
		Maturity:    "stable",
		Vendor:      "FAIR platform",
	}
}

func capability(t identity.PluginCapability_Service_Type) *identity.PluginCapability {
	return &identity.PluginCapability{Type: &identity.PluginCapability_Service_{Service: &identity.PluginCapability_Service{Type: t}}}
}

// operatorIdentity is the operator process's identity: the lifecycle hook,
// and the sidecar injection the instance manager waits for.
type operatorIdentity struct {
	identity.UnimplementedIdentityServer
}

func (operatorIdentity) GetPluginMetadata(context.Context, *identity.GetPluginMetadataRequest) (*identity.GetPluginMetadataResponse, error) {
	return metadata(), nil
}

func (operatorIdentity) GetPluginCapabilities(context.Context, *identity.GetPluginCapabilitiesRequest) (*identity.GetPluginCapabilitiesResponse, error) {
	return &identity.GetPluginCapabilitiesResponse{Capabilities: []*identity.PluginCapability{
		capability(identity.PluginCapability_Service_TYPE_LIFECYCLE_SERVICE),
		capability(identity.PluginCapability_Service_TYPE_INSTANCE_SIDECAR_INJECTION),
	}}, nil
}

func (operatorIdentity) Probe(context.Context, *identity.ProbeRequest) (*identity.ProbeResponse, error) {
	return &identity.ProbeResponse{Ready: true}, nil
}

// Operator is the lifecycle hook: it injects the sidecar into the Cluster's
// instance pods.
type Operator struct {
	lifecycle.UnimplementedOperatorLifecycleServer
	// Sidecar describes the injected container.
	Sidecar Sidecar
}

// Sidecar is what the injected container needs.
type Sidecar struct {
	Image string
	// Env are the destination's settings (EnvStore*), copied in.
	Env map[string]string
}

// GetCapabilities lists the lifecycle hooks: pods, when created and when the operator evaluates
// whether a running pod is current (the same patch, so a pod with the
// sidecar is never seen as outdated).
func (o *Operator) GetCapabilities(context.Context, *lifecycle.OperatorLifecycleCapabilitiesRequest) (*lifecycle.OperatorLifecycleCapabilitiesResponse, error) {
	return &lifecycle.OperatorLifecycleCapabilitiesResponse{LifecycleCapabilities: []*lifecycle.OperatorLifecycleCapabilities{{
		Kind: "Pod",
		OperationTypes: []*lifecycle.OperatorOperationType{
			{Type: lifecycle.OperatorOperationType_TYPE_CREATE},
			{Type: lifecycle.OperatorOperationType_TYPE_EVALUATE},
		},
	}, {
		// The full-recovery Job of a Cluster restored from this plugin
		// (F-014 T-26): its pod runs the restore through the sidecar.
		Group:          "batch",
		Kind:           "Job",
		OperationTypes: []*lifecycle.OperatorOperationType{{Type: lifecycle.OperatorOperationType_TYPE_CREATE}},
	}}}, nil
}

// RecoveryJobRole is the job role (label cnpg.io/jobRole) of
// CloudNativePG's recovery Job, and its main container's name.
const RecoveryJobRole = "full-recovery"

// jobRole is a Job's CloudNativePG role (its pod template's .../jobRole
// label).
func jobRole(job map[string]any) string {
	labels, _ := dig(job, "spec", "template", "metadata", "labels").(map[string]any)
	for k, v := range labels {
		if strings.HasSuffix(k, "/jobRole") {
			s, _ := v.(string)
			return s
		}
	}
	return ""
}

func dig(v any, path ...string) any {
	for _, p := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[p]
	}
	return v
}

// LifecycleHook returns the JSON patch (RFC 6902) of an instance pod.
func (o *Operator) LifecycleHook(_ context.Context, r *lifecycle.OperatorLifecycleRequest) (*lifecycle.OperatorLifecycleResponse, error) {
	var obj map[string]any
	if err := json.Unmarshal(r.GetObjectDefinition(), &obj); err != nil {
		return nil, fmt.Errorf("pgbackup: the object: %w", err)
	}
	s := o.Sidecar
	s.Env = map[string]string{}
	for k, v := range o.Sidecar.Env {
		s.Env[k] = v
	}
	s.Env[EnvDatabase] = bootstrapDatabase(r.GetClusterDefinition())
	var patch []byte
	var err error
	switch obj["kind"] {
	case "Pod":
		if !usesPlugin(r.GetClusterDefinition()) {
			return &lifecycle.OperatorLifecycleResponse{}, nil
		}
		patch, err = s.PodPatch(obj)
	case "Job":
		if _, ok := RecoveryParams(r.GetClusterDefinition()); !ok || jobRole(obj) != RecoveryJobRole {
			return &lifecycle.OperatorLifecycleResponse{}, nil
		}
		patch, err = s.JobPatch(obj)
	default:
		return &lifecycle.OperatorLifecycleResponse{}, nil
	}
	if err != nil {
		return nil, err
	}
	if patch == nil {
		return &lifecycle.OperatorLifecycleResponse{}, nil
	}
	return &lifecycle.OperatorLifecycleResponse{JsonPatch: patch}, nil
}

// bootstrapDatabase is the database a Cluster was bootstrapped with (initdb
// or recovery), CloudNativePG's default "app" when it names none.
func bootstrapDatabase(cluster []byte) string {
	var c struct {
		Spec struct {
			Bootstrap struct {
				InitDB   *struct{ Database string } `json:"initdb"`
				Recovery *struct{ Database string } `json:"recovery"`
			} `json:"bootstrap"`
		} `json:"spec"`
	}
	if json.Unmarshal(cluster, &c) == nil {
		if b := c.Spec.Bootstrap.InitDB; b != nil && b.Database != "" {
			return b.Database
		}
		if b := c.Spec.Bootstrap.Recovery; b != nil && b.Database != "" {
			return b.Database
		}
	}
	return "app"
}

// usesPlugin reports whether a Cluster enables this plugin.
func usesPlugin(cluster []byte) bool {
	var c struct {
		Spec struct {
			Plugins []struct {
				Name    string `json:"name"`
				Enabled *bool  `json:"enabled"`
			} `json:"plugins"`
		} `json:"spec"`
	}
	if json.Unmarshal(cluster, &c) != nil {
		return false
	}
	for _, p := range c.Spec.Plugins {
		if p.Name == PluginName && (p.Enabled == nil || *p.Enabled) {
			return true
		}
	}
	return false
}

type patchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

// PodPatch is the patch injecting the sidecar into an instance pod (the
// postgres container's): the shared socket directory /plugins, the
// projected configuration volume, and the sidecar as a restartable init
// container with every mount and the environment of the postgres
// container (PGDATA, PGHOST), hardened as the operator hardens its own.
func (s Sidecar) PodPatch(pod map[string]any) ([]byte, error) {
	spec, _ := pod["spec"].(map[string]any)
	return s.specPatch(spec, "/spec", "postgres")
}

// JobPatch is the same patch for CloudNativePG's full-recovery Job (F-014
// T-26): its pod template, the sidecar beside the full-recovery container,
// which runs the instance manager's restore.
func (s Sidecar) JobPatch(job map[string]any) ([]byte, error) {
	spec, _ := dig(job, "spec", "template", "spec").(map[string]any)
	return s.specPatch(spec, "/spec/template/spec", RecoveryJobRole)
}

func (s Sidecar) specPatch(spec map[string]any, at, mainName string) ([]byte, error) {
	if s.Image == "" {
		return nil, errors.New("pgbackup: no sidecar image")
	}
	if spec == nil {
		return nil, errors.New("pgbackup: the pod has no spec")
	}
	containers, _ := spec["containers"].([]any)
	main := -1
	for i, c := range containers {
		if m, _ := c.(map[string]any); m != nil && m["name"] == mainName {
			main = i
		}
	}
	if main < 0 {
		return nil, fmt.Errorf("pgbackup: the pod has no %s container", mainName)
	}
	pg := containers[main].(map[string]any)
	var ops []patchOp
	volumes, _ := spec["volumes"].([]any)
	hasVolume := func(name string) bool {
		for _, v := range volumes {
			if m, _ := v.(map[string]any); m != nil && m["name"] == name {
				return true
			}
		}
		return false
	}
	_, haveVolumes := spec["volumes"]
	addVolume := func(v map[string]any) {
		if !haveVolumes {
			ops = append(ops, patchOp{Op: "add", Path: at + "/volumes", Value: []any{v}})
			volumes, haveVolumes = []any{v}, true
			return
		}
		ops = append(ops, patchOp{Op: "add", Path: at + "/volumes/-", Value: v})
		volumes = append(volumes, v)
	}
	if !hasVolume("plugins") {
		addVolume(map[string]any{"name": "plugins", "emptyDir": map[string]any{}})
	}
	if hasVolume("pgbackup") {
		// The operator may ask again for a pod it has already patched
		// (seen on kind: every new instance pod). An injected pod needs
		// nothing more; any other pgbackup volume is refused.
		inits, _ := spec["initContainers"].([]any)
		for _, c := range inits {
			if m, _ := c.(map[string]any); m != nil && m["name"] == SidecarName {
				return nil, nil
			}
		}
		return nil, errors.New("pgbackup: the pod already has a volume named pgbackup")
	}
	addVolume(map[string]any{"name": "pgbackup", "projected": map[string]any{
		"defaultMode": 0o440,
		"sources": []any{
			map[string]any{"secret": map[string]any{"name": "pgbackup-key"}},
			map[string]any{"secret": map[string]any{"name": "pgbackup-signing"}},
			map[string]any{"secret": map[string]any{"name": "backup-store"}},
		},
	}})
	mounts, _ := pg["volumeMounts"].([]any)
	hasPlugins := false
	for _, m := range mounts {
		if mm, _ := m.(map[string]any); mm != nil && mm["name"] == "plugins" {
			hasPlugins = true
		}
	}
	if !hasPlugins {
		m := map[string]any{"name": "plugins", "mountPath": SocketDir}
		if mounts == nil {
			ops = append(ops, patchOp{Op: "add", Path: fmt.Sprintf("%s/containers/%d/volumeMounts", at, main), Value: []any{m}})
		} else {
			ops = append(ops, patchOp{Op: "add", Path: fmt.Sprintf("%s/containers/%d/volumeMounts/-", at, main), Value: m})
		}
		mounts = append(mounts, m)
	}
	sideMounts := append([]any{}, mounts...)
	sideMounts = append(sideMounts, map[string]any{"name": "pgbackup", "mountPath": ConfigDir, "readOnly": true})
	var env []any
	seen := map[string]bool{}
	for _, k := range sortedKeys(s.Env) {
		env = append(env, map[string]any{"name": k, "value": s.Env[k]})
		seen[k] = true
	}
	if pe, _ := pg["env"].([]any); pe != nil {
		for _, e := range pe {
			if m, _ := e.(map[string]any); m != nil {
				if n, _ := m["name"].(string); n != "" && !seen[n] {
					env = append(env, m)
					seen[n] = true
				}
			}
		}
	}
	f := false
	t := true
	sidecar := map[string]any{
		"name":          SidecarName,
		"image":         s.Image,
		"args":          []any{"instance"},
		"restartPolicy": "Always",
		"env":           env,
		"volumeMounts":  sideMounts,
		"startupProbe": map[string]any{
			"exec":             map[string]any{"command": []any{"/pgbackup", "healthcheck"}},
			"periodSeconds":    2,
			"failureThreshold": 30,
			"timeoutSeconds":   5,
		},
		"securityContext": map[string]any{
			"allowPrivilegeEscalation": f,
			"privileged":               f,
			"runAsNonRoot":             t,
			"readOnlyRootFilesystem":   t,
			"capabilities":             map[string]any{"drop": []any{"ALL"}},
			"seccompProfile":           map[string]any{"type": "RuntimeDefault"},
		},
		"resources": map[string]any{
			"requests": map[string]any{"cpu": "50m", "memory": "64Mi"},
			"limits":   map[string]any{"memory": "512Mi"},
		},
	}
	if p, ok := pg["imagePullPolicy"]; ok {
		sidecar["imagePullPolicy"] = p
	}
	inits, _ := spec["initContainers"].([]any)
	for i, c := range inits {
		if m, _ := c.(map[string]any); m != nil && m["name"] == SidecarName {
			ops = append(ops, patchOp{Op: "replace", Path: fmt.Sprintf("%s/initContainers/%d", at, i), Value: sidecar})
			return json.Marshal(ops)
		}
	}
	if inits == nil {
		ops = append(ops, patchOp{Op: "add", Path: at + "/initContainers", Value: []any{sidecar}})
	} else {
		ops = append(ops, patchOp{Op: "add", Path: at + "/initContainers/-", Value: sidecar})
	}
	return json.Marshal(ops)
}

func sortedKeys(m map[string]string) []string {
	return slices.Sorted(maps.Keys(m))
}

// OperatorTLS is the operator process's server side: TLS 1.3, its
// certificate (Secret pgbackup-tls), and only the CloudNativePG operator's
// client certificate (Secret pgbackup-client-tls's tls.crt) accepted,
// byte for byte (CloudNativePG pins the server certificate the same way).
func OperatorTLS(certFile, keyFile, clientCertFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("pgbackup: server certificate: %w", err)
	}
	b, err := os.ReadFile(clientCertFile) // #nosec G304 -- the mounted client certificate
	if err != nil {
		return nil, fmt.Errorf("pgbackup: client certificate: %w", err)
	}
	var pinned [][]byte
	for rest := b; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
				return nil, fmt.Errorf("pgbackup: client certificate: %w", err)
			}
			pinned = append(pinned, blk.Bytes)
		}
	}
	if len(pinned) == 0 {
		return nil, errors.New("pgbackup: the client certificate file holds no certificate")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAnyClientCert,
		// VerifyConnection runs on every handshake, resumed ones too.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("pgbackup: no client certificate")
			}
			for _, p := range pinned {
				if bytes.Equal(cs.PeerCertificates[0].Raw, p) {
					return nil
				}
			}
			return errors.New("pgbackup: the client certificate is not the operator's")
		},
	}, nil
}

// NewOperatorServer is the operator process's gRPC server.
func NewOperatorServer(conf *tls.Config, o *Operator) *grpc.Server {
	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(conf)))
	identity.RegisterIdentityServer(s, operatorIdentity{})
	lifecycle.RegisterOperatorLifecycleServer(s, o)
	return s
}

// SidecarEnv picks the destination's settings from an environment.
func SidecarEnv(getenv func(string) string) map[string]string {
	out := map[string]string{}
	for _, k := range []string{EnvStoreEndpoint, EnvStoreBucket, EnvStoreRegion} {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			out[k] = v
		}
	}
	return out
}
