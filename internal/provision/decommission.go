package provision

import (
	"context"
	"crypto/ecdsa"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"helm.sh/helm/v4/pkg/action"
	"helm.sh/helm/v4/pkg/kube"
	"helm.sh/helm/v4/pkg/storage/driver"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/rformer/fair-app/internal/backup"
	"github.com/rformer/fair-app/internal/backuprun"
	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/keys"
)

// F-014 T-30 (design §3.14; AC-47, AC-49): what fairctl uninstall and
// fairctl decommission destroy do in the cluster, the database and the
// key store.

// ReleaseUninstaller removes the chart's release.
type ReleaseUninstaller interface {
	// Uninstall removes the release; info is what Helm kept (objects with
	// helm.sh/resource-policy: keep). A missing release is not an error.
	Uninstall(ctx context.Context) (info string, err error)
}

// Uninstall implements ReleaseUninstaller: helm uninstall, waiting for the
// workloads to go. Objects marked helm.sh/resource-policy: keep (the
// namespaces, the bundled database's Cluster and volumes) stay.
func (h *Helm) Uninstall(_ context.Context) (string, error) {
	if h.Getter == nil {
		return "", errors.New("provision: no Kubernetes configuration for Helm")
	}
	cfg := action.NewConfiguration()
	if h.Logger != nil {
		cfg.SetLogger(h.Logger.Handler())
	} else {
		cfg.SetLogger(slog.DiscardHandler)
	}
	if err := cfg.Init(h.Getter, credentials.NSPlatform, "secret"); err != nil {
		return "", fmt.Errorf("provision: Helm: %w", err)
	}
	timeout := h.Timeout
	if timeout == 0 {
		timeout = 15 * time.Minute
	}
	u := action.NewUninstall(cfg)
	u.IgnoreNotFound, u.WaitStrategy, u.Timeout = true, kube.StatusWatcherStrategy, timeout
	resp, err := u.Run(ReleaseName)
	if errors.Is(err, driver.ErrReleaseNotFound) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("provision: helm uninstall: %w", err)
	}
	if resp == nil {
		return "", nil
	}
	return resp.Info, nil
}

// ClusterObject names an object fairctl created outside the chart.
type ClusterObject struct{ Kind, Namespace, Name string }

// FairctlObjects are what fairctl uninstall deletes beside the release:
// the in-cluster preflight hook's leftovers (a failed hook keeps its Job
// and RBAC), the hook's decisions ConfigMap and the backup CronJob. The
// install's progress (ConfigMap fair-install), the credentials and the
// bundled database's cluster-scoped residue (its CustomResourceDefinitions:
// deleting them deletes the database) are kept.
var FairctlObjects = []ClusterObject{
	{"Job", credentials.NSPlatform, "fair-preflight"},
	{"NetworkPolicy", credentials.NSPlatform, "fair-preflight"},
	{"RoleBinding", credentials.NSPlatform, "fair-preflight-decisions"},
	{"Role", credentials.NSPlatform, "fair-preflight-decisions"},
	{"ClusterRoleBinding", "", "fair-preflight"},
	{"ClusterRole", "", "fair-preflight"},
	{"ServiceAccount", credentials.NSPlatform, "fair-preflight"},
	{"ConfigMap", credentials.NSPlatform, "fair-preflight-release"},
	{"ConfigMap", credentials.NSPlatform, preflightDecisionsConfigMap},
	{"CronJob", backuprun.CronJobNamespace, backuprun.CronJobName},
}

// preflightDecisionsConfigMap is fair-install-decisions (T-18d).
const preflightDecisionsConfigMap = "fair-install-decisions"

// Kept is something uninstall kept, and where.
type Kept struct {
	What  string `json:"what"`
	Where string `json:"where"`
	Note  string `json:"note,omitempty"`
}

// KeptOnUninstall lists what fairctl uninstall keeps (AC-47), from the
// decisions: never a credential, only where each thing is.
func KeptOnUninstall(d *installer.Decisions) ([]Kept, error) {
	var out []Kept
	pg := d.Dependencies.Postgres
	if pg.Bundled {
		out = append(out, Kept{What: "the database", Where: "the bundled PostgreSQL Cluster " + credentials.NSData + "/fair-db and its volumes",
			Note: "kept by helm.sh/resource-policy: keep, with the CloudNativePG CustomResourceDefinitions"})
	} else {
		out = append(out, Kept{What: "the database", Where: fmt.Sprintf("database %s on %s", pg.Database, pg.Host)})
	}
	st := d.Dependencies.ObjectStore
	where := st.Endpoint
	if st.Bundled {
		where = "the bundled object store (" + credentials.NSObjects + "/versitygw and its volume)"
	}
	for _, b := range bucketsOf(d) {
		what := map[string]string{"audit-store": "the audit store", "audit-worm": "the audit WORM copy", "report-store": "the report store",
			"backup-store": "the backups"}[b.secret]
		out = append(out, Kept{What: what, Where: "bucket " + b.bucket + " at " + where})
	}
	plan, err := credentials.Plan(d)
	if err != nil {
		return nil, err
	}
	n := 0
	for _, g := range plan {
		n += len(g.Entries)
	}
	ks := "Kubernetes Secrets"
	if d.KeyStore.Kind == "openbao" {
		ks = "OpenBao (" + d.KeyStore.Address + ") and Kubernetes Secrets"
	}
	out = append(out, Kept{What: "the keys and credentials", Where: fmt.Sprintf("%d entries in %s", n, ks)},
		Kept{What: "the install record", Where: "ConfigMap " + credentials.NSPlatform + "/" + installer.StepConfigMap + " and the platform's namespaces"})
	if d.NodeFIPS.Evidence == "attest" || len(d.Attestations.StorageEncryption) > 0 {
		out = append(out, Kept{What: "the attestation labels and annotations", Where: "nodes and storage classes",
			Note: "left in place: remove them by hand if nothing else relies on them"})
	}
	return out, nil
}

// Uninstall removes the release and fairctl's objects (AC-47); it keeps
// the data, the stores, the keys and the backups.
func (e *Env) Uninstall(ctx context.Context, u ReleaseUninstaller) (string, error) {
	info, err := u.Uninstall(ctx)
	if err != nil {
		return "", err
	}
	for _, o := range FairctlObjects {
		if err := e.Cluster.Delete(ctx, o.Kind, o.Namespace, o.Name); err != nil {
			return info, fmt.Errorf("provision: deleting %s %s/%s: %w", o.Kind, o.Namespace, o.Name, err)
		}
	}
	return info, nil
}

// WorkloadScaler stops workloads (Kube's).
type WorkloadScaler interface {
	// ScaleDeployments scales every Deployment in namespace to zero and
	// waits until their pods are gone; it returns their names.
	ScaleDeployments(ctx context.Context, namespace string) ([]string, error)
}

// ScaleDeployments implements WorkloadScaler.
func (k *Kube) ScaleDeployments(ctx context.Context, namespace string) ([]string, error) {
	l, err := k.cs.AppsV1().Deployments(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	var names []string
	for _, d := range l.Items {
		names = append(names, d.Name)
		if d.Spec.Replicas != nil && *d.Spec.Replicas == 0 {
			continue
		}
		sc := &autoscalingv1.Scale{ObjectMeta: metav1.ObjectMeta{Name: d.Name, Namespace: namespace}, Spec: autoscalingv1.ScaleSpec{Replicas: 0}}
		if _, err := k.cs.AppsV1().Deployments(namespace).UpdateScale(ctx, d.Name, sc, metav1.UpdateOptions{}); err != nil {
			return nil, fmt.Errorf("provision: scaling %s: %w", d.Name, err)
		}
	}
	for {
		l, err := k.cs.AppsV1().Deployments(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(l.Items, func(d appsv1.Deployment) bool { return d.Status.Replicas > 0 }) {
			return names, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// StopWriters stops every workload of the platform (fair-platform's
// Deployments) and the backup CronJob, so nothing writes to the trail
// during the final run; the bundled dependencies keep running.
func (e *Env) StopWriters(ctx context.Context) error {
	s, ok := e.Cluster.(WorkloadScaler)
	if !ok {
		return errors.New("provision: this cluster client cannot scale workloads")
	}
	if err := e.Cluster.Delete(ctx, "CronJob", backuprun.CronJobNamespace, backuprun.CronJobName); err != nil {
		return err
	}
	_, err := s.ScaleDeployments(ctx, credentials.NSPlatform)
	return err
}

// ExportKey reads the posture export signing key (credentials group
// posture-export-key), which signs the decommissioning record.
func (e *Env) ExportKey(ctx context.Context) (*ecdsa.PrivateKey, credentials.Location, error) {
	l, err := e.groupEntry("posture-export-key")
	if err != nil {
		return nil, l, err
	}
	m, err := e.entryAt(ctx, l)
	if err != nil {
		return nil, l, err
	}
	k, err := backup.ParseSigningKey(m["export-signing.pem"])
	return k, l, err
}

// BackupSigningPublic reads the backup signing key's public half.
func (e *Env) BackupSigningPublic(ctx context.Context) (*ecdsa.PublicKey, error) {
	l, err := e.groupEntry("backup-signing")
	if err != nil {
		return nil, err
	}
	m, err := e.entryAt(ctx, l)
	if err != nil {
		return nil, err
	}
	k, err := backup.ParseSigningKey(m["backup-signing.pem"])
	if err != nil {
		return nil, err
	}
	return &k.PublicKey, nil
}

func (e *Env) groupEntry(group string) (credentials.Location, error) {
	plan, err := credentials.Plan(e.Decisions)
	if err != nil {
		return credentials.Location{}, err
	}
	for _, g := range plan {
		if g.Name == group && len(g.Entries) > 0 {
			return g.Entries[0], nil
		}
	}
	return credentials.Location{}, fmt.Errorf("provision: the plan has no %s", group)
}

func (e *Env) entryAt(ctx context.Context, l credentials.Location) (map[string][]byte, error) {
	if err := e.openBao(ctx); err != nil {
		return nil, err
	}
	m, ok, err := credentials.Stores{Secrets: e.Cluster, KV: e.KV}.Get(ctx, l)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("provision: %s is not delivered", l)
	}
	return m, nil
}

// KeyLocation is one key store entry to destroy.
type KeyLocation struct {
	Group    string
	Location credentials.Location
}

// KeyLocations are every entry of the credentials plan, once each.
func (e *Env) KeyLocations() ([]KeyLocation, error) {
	plan, err := credentials.Plan(e.Decisions)
	if err != nil {
		return nil, err
	}
	var out []KeyLocation
	seen := map[string]bool{}
	for _, g := range plan {
		for _, l := range g.Entries {
			if seen[l.String()] {
				continue
			}
			seen[l.String()] = true
			out = append(out, KeyLocation{Group: g.Name, Location: l})
		}
	}
	return out, nil
}

// DestroyKey destroys one key store entry.
func (e *Env) DestroyKey(ctx context.Context, l credentials.Location) error {
	if err := e.openBao(ctx); err != nil {
		return err
	}
	return credentials.Stores{Secrets: e.Cluster, KV: e.KV}.Remove(ctx, l)
}

// DropDatabase destroys the platform's database (AC-49): the bundled
// Cluster fair-data/fair-db with its volumes, or the brought database by
// DROP DATABASE as its administrator (the decisions' administrator
// credentials). It returns where it was.
func (e *Env) DropDatabase(ctx context.Context) (string, error) {
	pg := e.Decisions.Dependencies.Postgres
	if pg.Bundled {
		if err := e.Cluster.Delete(ctx, "Cluster", credentials.NSData, "fair-db"); err != nil {
			return "", err
		}
		// The volumes: CloudNativePG names them after the instances.
		if s, ok := e.Cluster.(interface {
			DeleteVolumes(ctx context.Context, namespace, selector string) error
		}); ok {
			if err := s.DeleteVolumes(ctx, credentials.NSData, "cnpg.io/cluster=fair-db"); err != nil {
				return "", err
			}
		}
		return "the bundled PostgreSQL Cluster " + credentials.NSData + "/fair-db and its volumes", nil
	}
	pw, err := readDecisionFile(e.Decisions, pg.AdminPasswordFile)
	if err != nil {
		return "", err
	}
	addr, _, server, ca, err := e.dbTarget(ctx)
	if err != nil {
		return "", err
	}
	cfg, err := connConfig(addr, pg.AdminUser, trim(pw), "postgres", ca, server)
	if err != nil {
		return "", err
	}
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return "", fmt.Errorf("provision: connecting to PostgreSQL as its administrator: %w", err)
	}
	defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
	if _, err := c.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{pg.Database}.Sanitize()+" WITH (FORCE)"); err != nil {
		return "", fmt.Errorf("provision: dropping the database: %w", err)
	}
	return fmt.Sprintf("database %s on %s", pg.Database, pg.Host), nil
}

// DeleteVolumes deletes the PersistentVolumeClaims a selector matches.
func (k *Kube) DeleteVolumes(ctx context.Context, namespace, selector string) error {
	return k.cs.CoreV1().PersistentVolumeClaims(namespace).DeleteCollection(ctx, metav1.DeleteOptions{}, metav1.ListOptions{LabelSelector: selector})
}

// Pool is a connection pool as one of the platform's login roles
// (RoleConfig's connection).
func (e *Env) Pool(ctx context.Context, role string) (*pgxpool.Pool, error) {
	cc, err := e.RoleConfig(ctx, role)
	if err != nil {
		return nil, err
	}
	pc, err := pgxpool.ParseConfig("")
	if err != nil {
		return nil, err
	}
	pc.ConnConfig, pc.MaxConns = cc, 4
	p, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, fmt.Errorf("provision: connecting to PostgreSQL as %s: %w", role, err)
	}
	if err := p.Ping(ctx); err != nil {
		p.Close()
		return nil, fmt.Errorf("provision: connecting to PostgreSQL as %s: %w", role, err)
	}
	return p, nil
}

// CheckpointKey reads the audit trail's checkpoint signing key from the key
// store (audit/checkpoint: the one private key, keys.CheckpointKey's
// rule), in memory only.
func (e *Env) CheckpointKey(ctx context.Context) (*ecdsa.PrivateKey, error) {
	plan, err := credentials.Plan(e.Decisions)
	if err != nil {
		return nil, err
	}
	var loc *credentials.Location
	for _, g := range plan {
		if g.Name != "service-keys" {
			continue
		}
		for i, m := range keys.Mounts {
			if m.Service == keys.Audit && m.Dir == keys.CheckpointDir && i < len(g.Entries) {
				loc = &g.Entries[i]
			}
		}
	}
	if loc == nil {
		return nil, errors.New("provision: the plan has no checkpoint key")
	}
	m, err := e.entryAt(ctx, *loc)
	if err != nil {
		return nil, err
	}
	var found []*ecdsa.PrivateKey
	for name, b := range m {
		if !strings.HasSuffix(name, ".pem") {
			continue
		}
		blk, _ := pem.Decode(b)
		if blk == nil || (blk.Type != "PRIVATE KEY" && blk.Type != "EC PRIVATE KEY") {
			continue
		}
		k, err := backup.ParseSigningKey(b)
		if err != nil {
			return nil, fmt.Errorf("provision: the checkpoint key %s: %w", name, err)
		}
		found = append(found, k)
	}
	if len(found) != 1 {
		return nil, fmt.Errorf("provision: want exactly one checkpoint private key, found %d", len(found))
	}
	return found[0], nil
}
