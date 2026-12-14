// Package provision is fairctl install's provisioning (F-014 T-18b; design
// §3.4 steps 4 to 7, §3.3, §3.6, §3.7; F-014-AC-08, AC-11): what an install
// creates before and with the chart, each step idempotent and resumable.
//
//   - Env.Credentials (step 4): the release's namespaces; the credentials of
//     internal/credentials delivered in two passes (first those in
//     Kubernetes Secrets: the bundled dependencies run below the key store,
//     design §3.6); the bundled dependencies themselves (the CloudNativePG
//     CRDs and cluster-scoped residue, the bundled objects of the render,
//     the Keycloak BCFKS key store built by a Job in the Keycloak image);
//     with the OpenBao key store its KV mount, the agents' policies and the
//     JWT auth method validating the projected tokens offline (Agents), the
//     openbao-ca ConfigMap; then every credential, the platform's in
//     OpenBao.
//   - Env.Database (step 5): the role bootstrap (internal/dbbootstrap) over
//     the administrator's connection (the bundled database through a
//     port-forward as its superuser).
//   - Env.Provision (step 6): the buckets (objstore.CreateBucket: Object
//     Lock for the audit store and WORM copy, versioning for the report
//     store; the bundled versitygw's per-bucket accounts), the JetStream
//     streams of fair-nats-streams.
//   - Env.Chart (step 7): helm install or upgrade with the Helm SDK (its
//     hooks: the in-cluster preflight, iam migrate), then the release
//     manifest ConfigMap (after the chart: the chart's object is empty and
//     would otherwise overwrite it).
//
// Nothing here prints, records or logs a credential: steps record names
// and states, and the output says what was created where.
package provision

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/preflight"
)

// Env is what the provisioning steps run with. T-18a's install wiring
// builds it: Cluster from the administrator's kubeconfig (NewKube), Release
// from the verified package's chart rendered with installer.ChartValues
// (preflight.RenderChart), the clients below from their constructors.
type Env struct {
	Decisions *installer.Decisions
	Cluster   Cluster
	// Release is the chart's objects for the install's values, hooks
	// included (what helm install will apply).
	Release []map[string]any
	// KV and OpenBao are the OpenBao key store's clients (key_store.kind
	// openbao): credentials.NewOpenBao and NewBaoAdmin with the decisions'
	// address, CA and administrative token. Nil otherwise, and nil for the
	// bundled OpenBao, whose clients the steps make once it is initialized
	// and unsealed (baoinit.go).
	KV      credentials.KV
	OpenBao OpenBaoAdmin
	// BaoServers and BaoClients reach the bundled OpenBao through a
	// port-forward (nil: HTTPS; tests use fakes).
	BaoServers func(addr string, ca []byte) (BaoServer, error)
	BaoClients func(addr string, ca []byte, token string) (credentials.KV, OpenBaoAdmin, error)
	// Stores opens object-store clients; nil: the real ones (objstore).
	Stores StoreClients
	// NATS connects to JetStream; nil: the real client (nats.go).
	NATS NATSDialer
	// DB connects to PostgreSQL as its administrator; nil: pgx.
	DB DBDialer
	// Helm installs the chart.
	Helm ReleaseInstaller
	// ChartPath and Values are the chart and the install's values.
	ChartPath string
	Values    map[string]any
	// ReleaseManifest is the verified package's release-manifest.json, its
	// signature and the release public key (the fair-release-manifest
	// ConfigMap, read by posture-scanner).
	ReleaseManifest map[string][]byte
	// HookDecisions are the install's recorded overrides and attestations
	// for the chart's in-cluster preflight hook (F-014 T-18d): written to
	// the ConfigMap fair-install-decisions before the chart; nil writes
	// none.
	HookDecisions *preflight.InstallDecisions
	// Restore makes the credentials step a restore's (F-014 T-26); nil
	// for an install.
	Restore *Restore
	Out     *installer.Output
	Now     func() time.Time
	// Poll and Timeout pace waiting for workloads (defaults 2 s, 10 min).
	Poll, Timeout time.Duration

	// The bundled OpenBao while this run holds it: its root token (in
	// memory only, revoked by Close), CA and forward.
	baoToken string
	baoCA    []byte
	baoStop  func()
}

func (e *Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Env) poll() time.Duration {
	if e.Poll > 0 {
		return e.Poll
	}
	return 2 * time.Second
}

func (e *Env) timeout() time.Duration {
	if e.Timeout > 0 {
		return e.Timeout
	}
	return 10 * time.Minute
}

func (e *Env) fact(what, v string) {
	if e.Out != nil {
		e.Out.Fact(what, v)
	}
}

func (e *Env) check() error {
	switch {
	case e.Decisions == nil:
		return errors.New("provision: no decisions")
	case e.Cluster == nil:
		return errors.New("provision: no cluster client")
	case len(e.Release) == 0:
		return errors.New("provision: no rendered release")
	case e.Decisions.KeyStore.Kind == "openbao" && !e.Decisions.Dependencies.OpenBao.Bundled && (e.KV == nil || e.OpenBao == nil):
		return errors.New("provision: the OpenBao key store needs its KV and administrative clients")
	}
	return nil
}

// openBao makes the bundled OpenBao's clients for a step that reads the
// key store (a resumed install starts with none); nothing otherwise.
func (e *Env) openBao(ctx context.Context) error {
	if !e.Decisions.Dependencies.OpenBao.Bundled {
		return nil
	}
	return e.bundledOpenBao(ctx, false)
}

// --- objects of the render ------------------------------------------------

func str(v any, path ...string) string {
	for _, p := range path {
		m, _ := v.(map[string]any)
		v = m[p]
	}
	s, _ := v.(string)
	return s
}

func dig(v any, path ...string) any {
	for _, p := range path {
		m, _ := v.(map[string]any)
		v = m[p]
	}
	return v
}

func kindOf(o map[string]any) string { return str(o, "kind") }
func nameOf(o map[string]any) string { return str(o, "metadata", "name") }
func nsOf(o map[string]any) string   { return str(o, "metadata", "namespace") }
func isHook(o map[string]any) bool   { return str(o, "metadata", "annotations", "helm.sh/hook") != "" }
func key(o map[string]any) string    { return kindOf(o) + "/" + nsOf(o) + "/" + nameOf(o) }

// find returns the release's object of kind, namespace and name.
func find(objs []map[string]any, kind, ns, name string) map[string]any {
	for _, o := range objs {
		if kindOf(o) == kind && nsOf(o) == ns && nameOf(o) == name {
			return o
		}
	}
	return nil
}

// containerImage is the image of a workload's container in the render.
func containerImage(objs []map[string]any, kind, ns, name, container string) (string, error) {
	o := find(objs, kind, ns, name)
	if o == nil {
		return "", fmt.Errorf("provision: the release has no %s %s/%s", kind, ns, name)
	}
	cs, _ := dig(o, "spec", "template", "spec", "containers").([]any)
	for _, c := range cs {
		if str(c, "name") == container {
			return str(c, "image"), nil
		}
	}
	return "", fmt.Errorf("provision: %s %s/%s has no container %s", kind, ns, name, container)
}

// --- waiting ---------------------------------------------------------------

// Ready reports whether a workload object is ready, and a reason when it
// has failed for good.
func Ready(o map[string]any) (ready bool, failed string) {
	asInt := func(v any) int {
		switch n := v.(type) {
		case int64:
			return int(n)
		case float64:
			return int(n)
		case int:
			return n
		}
		return 0
	}
	switch kindOf(o) {
	case "Deployment", "StatefulSet":
		want := 1
		if r, ok := dig(o, "spec", "replicas").(int64); ok {
			want = int(r)
		} else if r, ok := dig(o, "spec", "replicas").(float64); ok {
			want = int(r)
		}
		field := "availableReplicas"
		if kindOf(o) == "StatefulSet" {
			field = "readyReplicas"
		}
		obs, gen := asInt(dig(o, "status", "observedGeneration")), asInt(dig(o, "metadata", "generation"))
		return obs >= gen && asInt(dig(o, "status", field)) >= want, ""
	case "Job":
		conds, _ := dig(o, "status", "conditions").([]any)
		for _, c := range conds {
			if str(c, "status") != "True" {
				continue
			}
			switch str(c, "type") {
			case "Complete":
				return true, ""
			case "Failed":
				return false, "the Job failed: " + str(c, "reason")
			}
		}
		return false, ""
	case "Cluster": // CloudNativePG
		return str(o, "status", "phase") == "Cluster in healthy state", ""
	case "Pod":
		return str(o, "status", "phase") == "Running", ""
	}
	return true, ""
}

// waitReady polls an object until Ready says so.
func (e *Env) waitReady(ctx context.Context, apiVersion, kind, ns, name string) error {
	ctx, cancel := context.WithTimeout(ctx, e.timeout())
	defer cancel()
	t := time.NewTicker(e.poll())
	defer t.Stop()
	for {
		o, found, err := e.Cluster.Get(ctx, apiVersion, kind, ns, name)
		if err == nil && found {
			ok, failed := Ready(o)
			if failed != "" {
				return fmt.Errorf("provision: %s %s/%s: %s", kind, ns, name, failed)
			}
			if ok {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("provision: waiting for %s %s/%s: %w", kind, ns, name, ctx.Err())
		case <-t.C:
		}
	}
}

// secretData reads a Secret's key.
func secretData(ctx context.Context, c credentials.Secrets, ns, name, k string) ([]byte, error) {
	s, ok, err := c.GetSecret(ctx, ns, name)
	if err != nil {
		return nil, err
	}
	if !ok || len(s.Data[k]) == 0 {
		return nil, fmt.Errorf("provision: Secret %s/%s holds no %s (run the credentials step first)", ns, name, k)
	}
	return s.Data[k], nil
}

// entry reads a delivered credential from its store (Secret or OpenBao).
func (e *Env) entry(ctx context.Context, ns, name string) (map[string][]byte, error) {
	if e.KV != nil && ns == credentials.NSPlatform && slices.Contains(credentials.PlatformSecrets(), name) {
		d, ok, err := e.KV.GetKV(ctx, credentials.PlatformPath(name))
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("provision: %s is not in OpenBao (run the credentials step first)", credentials.PlatformPath(name))
		}
		out := map[string][]byte{}
		for k, v := range d {
			out[k] = []byte(v)
		}
		return out, nil
	}
	s, ok, err := e.Cluster.GetSecret(ctx, ns, name)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("provision: Secret %s/%s is missing (run the credentials step first)", ns, name)
	}
	return s.Data, nil
}

// trim is a file's content as a one-line value.
func trim(b []byte) string { return strings.TrimSpace(string(b)) }
