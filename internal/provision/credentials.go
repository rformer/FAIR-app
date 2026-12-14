package provision

import (
	"bytes"
	"context"
	_ "embed" // the CloudNativePG residue
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	yaml "go.yaml.in/yaml/v3"

	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/installer"
	cnpgpin "github.com/rformer/fair-app/third_party/cnpg"
)

// residue is deploy/bundled/postgres/cluster/cluster-scoped.yaml: the
// CloudNativePG operator's cluster-scoped reads and webhook configurations
// fairctl applies with cluster administration (design §3.3; a copy held
// equal by TestResidueIsTheBundledOne).
//
//go:embed residue/cnpg-cluster-scoped.yaml
var residue []byte

// bundledNamespaces are the namespaces whose objects are a bundled
// dependency's, by the decision that switches them on.
func bundledNamespaces(d *installer.Decisions) []string {
	var out []string
	dep := d.Dependencies
	if dep.Postgres.Bundled {
		out = append(out, credentials.NSData)
	}
	if dep.ObjectStore.Bundled {
		out = append(out, credentials.NSObjects)
	}
	return out
}

// bundledNATS reports whether an object is the bundled NATS's (in
// fair-platform: nats, nats-headless, nats-config, nats-ingress, ...).
func bundledNATS(o map[string]any) bool {
	n := nameOf(o)
	return nsOf(o) == credentials.NSPlatform && (n == "nats" || strings.HasPrefix(n, "nats-"))
}

// Credentials is install step 4's body (design §3.4, §3.6): the
// namespaces, the credentials below the key store, the bundled
// dependencies, the OpenBao key store's configuration, then every
// credential. Its summary (names, states, public facts) is printed and
// goes into the install report. Idempotent: what exists is kept.
func (e *Env) Credentials(ctx context.Context) (credentials.Summary, error) {
	sum, err := e.credentials(ctx)
	if err == nil && e.Out != nil {
		sum.Print(e.Out)
	}
	return sum, err
}

func (e *Env) credentials(ctx context.Context) (credentials.Summary, error) {
	if err := e.check(); err != nil {
		return credentials.Summary{}, err
	}
	if err := e.restoreCheck(); err != nil {
		return credentials.Summary{}, err
	}
	d := e.Decisions
	if d.Dependencies.OpenBao.Bundled {
		// The custodian paths are refused before anything is generated.
		if err := e.checkBundledOpenBao(ctx); err != nil {
			return credentials.Summary{}, err
		}
	}
	if err := e.namespaces(ctx); err != nil {
		return credentials.Summary{}, err
	}
	if err := e.restoreSecrets(ctx, credentials.StoreSecret); err != nil {
		return credentials.Summary{}, err
	}
	plan, err := credentials.Plan(d)
	if err != nil {
		return credentials.Summary{}, err
	}
	// Pass 1: what lives in Kubernetes Secrets (the bundled dependencies'
	// credentials and server keys, design §3.6, and with Kubernetes Secrets
	// as the key store everything).
	var first []credentials.Group
	for _, g := range plan {
		all := true
		for _, l := range g.Entries {
			all = all && l.Store == credentials.StoreSecret
		}
		// The bundled Keycloak's client secret is iam's copy (the IdP's
		// client secret in iam's secrets directory, OpenBao's with that key
		// store): it waits for pass 2, after the key store (F-014 T-18c).
		// Keycloak itself starts with the chart, after both passes.
		if g.Name == "keycloak-client" && d.KeyStore.Kind == "openbao" && d.IDP.Kind == "keycloak" {
			all = false
		}
		if all {
			first = append(first, g)
		}
	}
	created := map[string]string{}
	s1, err := credentials.Deliver(ctx, credentials.Stores{Secrets: e.Cluster}, d, first, e.now())
	if err != nil {
		return credentials.Summary{}, err
	}
	for _, g := range s1.Groups {
		created[g.Name] = g.State
	}
	if err := e.dependencies(ctx); err != nil {
		return credentials.Summary{}, err
	}
	if d.KeyStore.Kind == "openbao" {
		if err := e.configureOpenBao(ctx); err != nil {
			return credentials.Summary{}, err
		}
		if err := e.restoreSecrets(ctx, credentials.StoreOpenBao); err != nil {
			return credentials.Summary{}, err
		}
	}
	// Pass 2: everything (pass 1's groups exist and are kept).
	sum, err := credentials.Deliver(ctx, credentials.Stores{Secrets: e.Cluster, KV: e.KV}, d, plan, e.now())
	if err != nil {
		return sum, err
	}
	for i, g := range sum.Groups {
		if st, ok := created[g.Name]; ok {
			sum.Groups[i].State = st
		}
	}
	if err := e.recoverPostgres(ctx); err != nil {
		return sum, err
	}
	return sum, nil
}

// namespaces applies the release's namespaces and their default-deny
// policies (the credentials step writes Secrets into them before the chart
// exists; helm install adopts them).
func (e *Env) namespaces(ctx context.Context) error {
	var objs []map[string]any
	for _, o := range e.Release {
		if !isHook(o) && (kindOf(o) == "Namespace" || kindOf(o) == "NetworkPolicy" && nameOf(o) == "default-deny") {
			objs = append(objs, o)
		}
	}
	if len(objs) == 0 {
		return errors.New("provision: the release holds no namespace")
	}
	if err := e.Cluster.Apply(ctx, objs); err != nil {
		return err
	}
	e.fact("namespaces", fmt.Sprintf("%d applied with their default-deny policies", len(objs)/2))
	return nil
}

// dependencies brings up the bundled dependencies the later steps reach
// before the chart (design §3.6: they run below, or are, the key store):
// the bundled PostgreSQL (the CRDs and residue, the operator, then the
// Cluster), the object store and NATS; and builds the Keycloak key store.
// helm install adopts their objects (the render is the chart's).
func (e *Env) dependencies(ctx context.Context) error {
	d := e.Decisions
	dep := d.Dependencies
	if dep.Postgres.Bundled {
		crds, err := decodeYAML(cnpgpin.CRDs)
		if err != nil {
			return fmt.Errorf("provision: the CloudNativePG CRDs: %w", err)
		}
		if err := e.Cluster.Apply(ctx, crds); err != nil {
			return err
		}
		res, err := decodeYAML(residue)
		if err != nil {
			return err
		}
		var rbac, hooks []map[string]any
		for _, o := range res {
			if strings.HasSuffix(kindOf(o), "WebhookConfiguration") {
				hooks = append(hooks, o)
			} else {
				rbac = append(rbac, o)
			}
		}
		if err := e.Cluster.Apply(ctx, rbac); err != nil {
			return err
		}
		e.fact("cloudnative-pg", fmt.Sprintf("%d CRDs and %d cluster-scoped reads applied (residue)", len(crds), len(rbac)))
		var cluster []map[string]any
		var rest []map[string]any
		for _, o := range e.Release {
			if isHook(o) || nsOf(o) != credentials.NSData {
				continue
			}
			if kindOf(o) == "Cluster" {
				cluster = append(cluster, o)
				continue
			}
			rest = append(rest, o)
		}
		if err := e.Cluster.Apply(ctx, rest); err != nil {
			return err
		}
		if err := e.waitReady(ctx, "apps/v1", "Deployment", credentials.NSData, "cnpg-controller-manager"); err != nil {
			return err
		}
		ca, err := secretData(ctx, e.Cluster, credentials.NSData, "cnpg-webhook-cert", "ca.crt")
		if err != nil {
			return err
		}
		for _, h := range hooks {
			ws, _ := h["webhooks"].([]any)
			for _, w := range ws {
				if cc, ok := dig(w, "clientConfig").(map[string]any); ok {
					cc["caBundle"] = base64.StdEncoding.EncodeToString(ca)
				}
			}
		}
		if err := e.Cluster.Apply(ctx, hooks); err != nil {
			return err
		}
		if len(cluster) != 1 {
			return errors.New("provision: the release's bundled PostgreSQL has no Cluster")
		}
		if e.Restore != nil {
			// A restore recovers it once the buckets and keys exist
			// (recoverPostgres).
			e.Restore.cluster = cluster[0]
			e.fact("postgres", "the bundled PostgreSQL's operator and webhooks applied; its Cluster waits for the recovery")
		} else {
			if err := e.applyThroughWebhook(ctx, cluster); err != nil {
				return err
			}
			e.fact("postgres", "the bundled PostgreSQL's operator, webhooks and Cluster applied")
		}
	}
	for _, ns := range bundledNamespaces(d) {
		if ns == credentials.NSData {
			continue
		}
		var objs []map[string]any
		for _, o := range e.Release {
			if !isHook(o) && nsOf(o) == ns {
				objs = append(objs, o)
			}
		}
		if err := e.Cluster.Apply(ctx, objs); err != nil {
			return err
		}
		e.fact("namespace "+ns, fmt.Sprintf("%d bundled objects applied", len(objs)))
	}
	if dep.NATS.Bundled {
		var objs []map[string]any
		for _, o := range e.Release {
			if !isHook(o) && bundledNATS(o) {
				objs = append(objs, o)
			}
		}
		if err := e.Cluster.Apply(ctx, objs); err != nil {
			return err
		}
		e.fact("nats", fmt.Sprintf("%d bundled objects applied", len(objs)))
	}
	if dep.Keycloak.Bundled {
		if err := e.keystore(ctx); err != nil {
			return err
		}
	}
	if dep.OpenBao.Bundled {
		if err := e.bundledOpenBao(ctx, true); err != nil {
			return err
		}
	}
	return nil
}

// decodeYAML decodes YAML documents into objects (empty ones skipped).
func decodeYAML(b []byte) ([]map[string]any, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var out []map[string]any
	for {
		var o map[string]any
		if err := dec.Decode(&o); err != nil {
			if err.Error() == "EOF" {
				return out, nil
			}
			return nil, err
		}
		if o != nil {
			out = append(out, normalize(o).(map[string]any))
		}
	}
}

// normalize turns YAML's decoded values into JSON's (map[string]any, []any,
// int64), as the API and the render use.
func normalize(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, c := range x {
			x[k] = normalize(c)
		}
		return x
	case []any:
		for i, c := range x {
			x[i] = normalize(c)
		}
		return x
	case int:
		return int64(x)
	}
	return v
}

// readDecisionFile reads a file the decisions name (relative to them).
func readDecisionFile(d *installer.Decisions, p string) ([]byte, error) {
	b, err := os.ReadFile(d.Path(p)) // #nosec G304 -- a file the operator's decisions name
	if err != nil {
		return nil, fmt.Errorf("provision: %s: %w", p, err)
	}
	return b, nil
}

// applyThroughWebhook applies objects the operator's webhooks admit. A
// ready operator Deployment can still refuse connections for a moment while
// its Service's endpoints catch up (seen on kind), so a refused webhook call
// is retried until the step's timeout.
func (e *Env) applyThroughWebhook(ctx context.Context, objs []map[string]any) error {
	ctx, cancel := context.WithTimeout(ctx, e.timeout())
	defer cancel()
	for {
		err := e.Cluster.Apply(ctx, objs)
		if err == nil || !strings.Contains(err.Error(), "failed calling webhook") {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(e.poll()):
		}
	}
}
