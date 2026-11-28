package preflight

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"
)

// The install-time network probe pair (D-OQ6, design §3.7): read-only runs
// recognize the network plugin by its DaemonSet; an install, given write
// access, also proves enforcement. In its own namespace it starts a server
// pod under a default-deny ingress policy, checks a client pod cannot reach
// it, allows that client by a second policy and checks it then can; in
// air-gapped mode a further client tries an address outside the cluster,
// which it must not reach (no_egress). Every object it creates is deleted
// afterwards, whatever happened. Only RunNetworkProbe writes, and Run calls
// it only for purpose install with ClusterOptions.NetworkProbe set: the
// preflight alone (purpose check) and upgrades never create anything.

// ProbeCluster is the write access the probe needs: create and delete its
// own objects and read its pods' state. fairctl install provides it (T-18);
// the read-only preflight never has one.
type ProbeCluster interface {
	Create(ctx context.Context, obj map[string]any) error
	Delete(ctx context.Context, kind, namespace, name string) error
	Pod(ctx context.Context, namespace, name string) (PodState, error)
}

// PodState is a pod's phase and address.
type PodState struct {
	Phase string // Pending, Running, Succeeded, Failed
	IP    string
}

// ProbeOptions configure the probe.
type ProbeOptions struct {
	Cluster ProbeCluster
	// Image runs both ends (the release's fairctl image, by digest).
	Image string
	// Serve is the server's command: listen on ProbePort until stopped.
	Serve []string
	// Connect is a client's command for an address: exit 0 when it
	// connects (within its own short timeout), non-zero when it cannot.
	Connect func(addr string) []string
	// EgressTarget is a host:port outside the cluster the air-gapped
	// client must not reach ("": that step is skipped).
	EgressTarget string
	// Namespace is the probe's own namespace (default DefaultProbeNS); it
	// must not exist.
	Namespace string
	// Poll and Timeout pace waiting for each pod (defaults 2 s, 2 min).
	Poll, Timeout time.Duration
}

// ProbePort is the probe server's port.
const ProbePort = 8443

// DefaultProbeNS is the probe's namespace.
const DefaultProbeNS = "fair-netprobe"

// ProbeResult is the probe's outcome.
type ProbeResult struct {
	DenyEnforced  bool     // the client could not reach the server under default deny
	AllowWorks    bool     // with the allow policy, it could
	EgressTried   bool     // air-gapped with a target
	EgressTarget  string   //
	EgressReached bool     // the egress client connected out
	Steps         []string // what the probe did, in order
	Leftovers     []string // objects the cleanup could not delete
}

// Probe object names.
const (
	probeServer      = "netprobe-server"
	probeDenyClient  = "netprobe-client-deny"
	probeAllowClient = "netprobe-client-allow"
	probeEgress      = "netprobe-egress"
	probeDenyPolicy  = "netprobe-default-deny"
	probeAllowPolicy = "netprobe-allow-client"
	probeRoleLabel   = "fair-platform.io/netprobe-role"
)

// ProbePlan returns the objects the probe creates, in creation order
// (the clients' commands name the server's address, known once it runs:
// serverIP). The namespace enforces the restricted pod security standard
// and every pod is restricted-compliant.
func ProbePlan(o ProbeOptions, mode, serverIP string) []map[string]any {
	ns := o.namespace()
	labels := func(role string) map[string]any {
		return map[string]any{"app.kubernetes.io/name": "fair-netprobe", "app.kubernetes.io/part-of": "fair-platform", probeRoleLabel: role}
	}
	pod := func(name, role string, command []string) map[string]any {
		cmd := make([]any, len(command))
		for i, c := range command {
			cmd[i] = c
		}
		return map[string]any{"apiVersion": "v1", "kind": "Pod",
			"metadata": map[string]any{"name": name, "namespace": ns, "labels": labels(role)},
			"spec": map[string]any{
				"restartPolicy": "Never", "automountServiceAccountToken": false, "enableServiceLinks": false,
				"activeDeadlineSeconds": int64(o.timeout() / time.Second),
				"securityContext": map[string]any{"runAsNonRoot": true, "runAsUser": int64(65532), "runAsGroup": int64(65532),
					"seccompProfile": map[string]any{"type": "RuntimeDefault"}},
				"containers": []any{map[string]any{"name": "probe", "image": o.Image, "command": cmd,
					"securityContext": map[string]any{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
						"capabilities": map[string]any{"drop": []any{"ALL"}}},
					"resources": map[string]any{"requests": map[string]any{"cpu": "10m", "memory": "16Mi"}, "limits": map[string]any{"memory": "64Mi"}}}},
			}}
	}
	policy := func(name string, spec map[string]any) map[string]any {
		return map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
			"metadata": map[string]any{"name": name, "namespace": ns, "labels": labels("policy")}, "spec": spec}
	}
	server := net.JoinHostPort(serverIP, strconv.Itoa(ProbePort))
	plan := []map[string]any{
		{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": ns, "labels": map[string]any{
			"app.kubernetes.io/part-of": "fair-platform", "pod-security.kubernetes.io/enforce": "restricted",
			"pod-security.kubernetes.io/warn": "restricted", "pod-security.kubernetes.io/audit": "restricted"}}},
		policy(probeDenyPolicy, map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Ingress"}}),
		pod(probeServer, "server", o.Serve),
		pod(probeDenyClient, "client-deny", o.Connect(server)),
		policy(probeAllowPolicy, map[string]any{
			"podSelector": map[string]any{"matchLabels": map[string]any{probeRoleLabel: "server"}},
			"policyTypes": []any{"Ingress"},
			"ingress": []any{map[string]any{
				"from":  []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{probeRoleLabel: "client-allow"}}}},
				"ports": []any{map[string]any{"port": int64(ProbePort), "protocol": "TCP"}}}}}),
		pod(probeAllowClient, "client-allow", o.Connect(server)),
	}
	if mode == ModeAirGapped && o.EgressTarget != "" {
		plan = append(plan, pod(probeEgress, "egress", o.Connect(o.EgressTarget)))
	}
	return plan
}

func (o ProbeOptions) namespace() string {
	if o.Namespace != "" {
		return o.Namespace
	}
	return DefaultProbeNS
}

func (o ProbeOptions) timeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return 2 * time.Minute
}

func (o ProbeOptions) poll() time.Duration {
	if o.Poll > 0 {
		return o.Poll
	}
	return 2 * time.Second
}

// RunNetworkProbe runs the probe pair (ProbePlan) and deletes everything it
// created, in reverse order, even when ctx ends or a step fails. An error
// means the probe could not run (network_plugin then reports it, never
// passes).
func RunNetworkProbe(ctx context.Context, o ProbeOptions, mode string) (res *ProbeResult, err error) {
	if o.Cluster == nil || o.Image == "" || len(o.Serve) == 0 || o.Connect == nil {
		return nil, errors.New("the network probe needs write access, an image, and the server's and client's commands")
	}
	res = &ProbeResult{}
	ns := o.namespace()
	var created [][3]string // kind, namespace, name
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		for i := len(created) - 1; i >= 0; i-- {
			c := created[i] // the namespace, created first, is deleted last
			if derr := o.Cluster.Delete(cctx, c[0], c[1], c[2]); derr != nil {
				res.Leftovers = append(res.Leftovers, c[0]+"/"+c[1]+"/"+c[2])
			}
		}
		res.Steps = append(res.Steps, fmt.Sprintf("deleted %d of %d objects", len(created)-len(res.Leftovers), len(created)))
	}()
	create := func(obj map[string]any) error {
		kind, name := fmt.Sprint(obj["kind"]), str(obj, "metadata", "name")
		if err := o.Cluster.Create(ctx, obj); err != nil {
			return fmt.Errorf("creating %s %s: %w", kind, name, err)
		}
		created = append(created, [3]string{kind, str(obj, "metadata", "namespace"), name})
		res.Steps = append(res.Steps, "created "+kind+" "+name)
		return nil
	}
	byName := func(plan []map[string]any, name string) map[string]any {
		for _, obj := range plan {
			if str(obj, "metadata", "name") == name {
				return obj
			}
		}
		return nil
	}
	// The server first: the clients' commands need its address.
	plan := ProbePlan(o, mode, "0.0.0.0")
	for _, name := range []string{ns, probeDenyPolicy, probeServer} {
		if err := create(byName(plan, name)); err != nil {
			return res, err
		}
	}
	st, err := o.wait(ctx, probeServer, func(s PodState) bool { return s.Phase == "Running" && s.IP != "" })
	if err != nil {
		return res, fmt.Errorf("the probe server: %w", err)
	}
	plan = ProbePlan(o, mode, st.IP)
	client := func(name string) (bool, error) {
		if err := create(byName(plan, name)); err != nil {
			return false, err
		}
		st, err := o.wait(ctx, name, func(s PodState) bool { return s.Phase == "Succeeded" || s.Phase == "Failed" })
		if err != nil {
			return false, fmt.Errorf("%s: %w", name, err)
		}
		res.Steps = append(res.Steps, name+" "+st.Phase)
		return st.Phase == "Succeeded", nil
	}
	reached, err := client(probeDenyClient)
	if err != nil {
		return res, err
	}
	res.DenyEnforced = !reached
	if err := create(byName(plan, probeAllowPolicy)); err != nil {
		return res, err
	}
	if res.AllowWorks, err = client(probeAllowClient); err != nil {
		return res, err
	}
	if byName(plan, probeEgress) != nil {
		res.EgressTried, res.EgressTarget = true, o.EgressTarget
		if res.EgressReached, err = client(probeEgress); err != nil {
			return res, err
		}
	}
	return res, nil
}

// wait polls a pod of the probe until done says so or the timeout passes.
func (o ProbeOptions) wait(ctx context.Context, name string, done func(PodState) bool) (PodState, error) {
	ctx, cancel := context.WithTimeout(ctx, o.timeout())
	defer cancel()
	t := time.NewTicker(o.poll())
	defer t.Stop()
	for {
		st, err := o.Cluster.Pod(ctx, o.namespace(), name)
		if err == nil && done(st) {
			return st, nil
		}
		select {
		case <-ctx.Done():
			if err != nil {
				return st, fmt.Errorf("%w (last error: %w)", ctx.Err(), err)
			}
			return st, fmt.Errorf("%w (phase %q)", ctx.Err(), st.Phase)
		case <-t.C:
		}
	}
}
