package backuprun

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/pgbackup"
)

// Objects is what a base backup needs of the cluster (provision.Kube):
// the fair-backup ServiceAccount may create, patch and get Backups in
// fair-data, nothing else (deploy/bundled/postgres/pgbackup.yaml).
type Objects interface {
	Apply(ctx context.Context, objs []map[string]any) error
	Get(ctx context.Context, apiVersion, kind, namespace, name string) (map[string]any, bool, error)
}

// The bundled database (deploy/bundled/postgres).
const (
	DataNamespace = "fair-data"
	ClusterName   = "fair-db"
	backupAPI     = "postgresql.cnpg.io/v1"
)

// BaseBackup asks CloudNativePG for a base backup of fair-db through the
// pgbackup plugin (a Backup, method plugin, on the primary) and waits for
// it, returning the base set's id (the Backup's backupId, the plugin's
// set id).
func BaseBackup(k Objects, now func() time.Time, poll, timeout time.Duration) func(ctx context.Context) (string, error) {
	if now == nil {
		now = time.Now
	}
	if poll <= 0 {
		poll = 2 * time.Second
	}
	if timeout <= 0 {
		timeout = 30 * time.Minute
	}
	return func(ctx context.Context) (string, error) {
		name := "fair-backup-" + strings.ToLower(now().UTC().Format("20060102t150405"))
		obj := map[string]any{
			"apiVersion": backupAPI, "kind": "Backup",
			"metadata": map[string]any{"name": name, "namespace": DataNamespace,
				"labels": map[string]any{"app.kubernetes.io/name": "fair-backup", "app.kubernetes.io/part-of": "fair-platform"}},
			"spec": map[string]any{"cluster": map[string]any{"name": ClusterName}, "method": "plugin", "target": "primary",
				"pluginConfiguration": map[string]any{"name": pgbackup.PluginName}},
		}
		if err := k.Apply(ctx, []map[string]any{obj}); err != nil {
			return "", err
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		t := time.NewTicker(poll)
		defer t.Stop()
		for {
			o, found, err := k.Get(ctx, backupAPI, "Backup", DataNamespace, name)
			if err != nil {
				return "", err
			}
			if found {
				st, _ := o["status"].(map[string]any)
				phase, _ := st["phase"].(string)
				switch phase {
				case "completed":
					id, _ := st["backupId"].(string)
					if md, ok := st["pluginMetadata"].(map[string]any); ok {
						if s, ok := md[pgbackup.MetaSetID].(string); ok && s != "" {
							id = s
						}
					}
					if id == "" {
						return "", fmt.Errorf("backuprun: Backup %s completed without a set id", name)
					}
					return id, nil
				case "failed":
					msg, _ := st["error"].(string)
					return "", fmt.Errorf("backuprun: Backup %s failed: %s", name, msg)
				}
			}
			select {
			case <-ctx.Done():
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return "", fmt.Errorf("backuprun: Backup %s did not complete within %s", name, timeout)
				}
				return "", ctx.Err()
			case <-t.C:
			}
		}
	}
}
