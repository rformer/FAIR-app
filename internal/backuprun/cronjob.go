package backuprun

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/backup"
	"github.com/rformer/fair-app/internal/objstore"
)

// The fair-backup CronJob (`fairctl backup schedule`, design §3.11): image
// fairctl, running `fairctl backup run -in-cluster` as the ServiceAccount
// fair-backup with the backup key, the signing key, the migrator's
// connection and the stores' accounts as Secret volumes; never the
// key-escrow key.
const (
	CronJobName      = "fair-backup"
	CronJobNamespace = "fair-platform"
	DefaultSchedule  = "0 2 * * *"

	// Files and environment of the in-cluster run.
	EnvKeyFile        = "FAIR_BACKUP_KEY_FILE"
	EnvSigningFile    = "FAIR_BACKUP_SIGNING_KEY_FILE"
	EnvMigratorFile   = "FAIR_MIGRATOR_PASSWORD_FILE"
	EnvStoreEndpoint  = "FAIR_BACKUP_STORE_ENDPOINT"
	EnvStoreRegion    = "FAIR_BACKUP_STORE_REGION"
	EnvBuckets        = "FAIR_BACKUP_BUCKETS"
	EnvStoresDir      = "FAIR_BACKUP_STORES_DIR"
	EnvBundledPG      = "FAIR_BACKUP_BUNDLED_POSTGRES"
	storesDir         = "/secrets/stores"
	keyMount          = "/secrets/backup-key"
	signingMount      = "/secrets/backup-signing"
	migratorMount     = "/secrets/migrator"
	dbCAMount         = "/db-ca"
	backupStoreSecret = "backup-store"
)

// CronJobSpec is what the CronJob needs to know.
type CronJobSpec struct {
	Schedule string
	Image    string
	// DBHost is the database's in-cluster host (fair-db-rw.fair-data.svc
	// when bundled).
	DBHost, Database string
	// StoreEndpoint, StoreRegion: the stores' in-cluster endpoint.
	StoreEndpoint, StoreRegion string
	// Buckets maps each store's Secret to its bucket (backup-store
	// included).
	Buckets map[string]string
	// BundledPostgres asks CloudNativePG for the base backup.
	BundledPostgres bool
}

var (
	cronRE  = regexp.MustCompile(`^(@(hourly|daily|weekly|monthly)|\S+( \S+){4})$`)
	imageRE = regexp.MustCompile(`^[a-z0-9.:/_-]+@sha256:[0-9a-f]{64}$`)
)

// CronJob is the fair-backup CronJob.
func CronJob(s CronJobSpec) (map[string]any, error) {
	if s.Schedule == "" {
		s.Schedule = DefaultSchedule
	}
	if !cronRE.MatchString(s.Schedule) {
		return nil, fmt.Errorf("backuprun: %q is not a schedule (five cron fields)", s.Schedule)
	}
	if !imageRE.MatchString(s.Image) {
		return nil, fmt.Errorf("backuprun: the image %q is not pinned by digest", s.Image)
	}
	if s.DBHost == "" || s.StoreEndpoint == "" || s.Buckets[backupStoreSecret] == "" {
		return nil, errors.New("backuprun: the database host, the store endpoint and the backup bucket are required")
	}
	if s.Database == "" {
		s.Database = "fair"
	}
	secret := func(name, secretName string, optional bool) map[string]any {
		v := map[string]any{"secretName": secretName, "defaultMode": 0o440}
		if optional {
			v["optional"] = true
		}
		return map[string]any{"name": name, "secret": v}
	}
	vols := []any{secret("migrator", "iam-db-migrator", false), secret("db-ca", "db-ca", false),
		secret("backup-key", "fair-backup-key", false), secret("backup-signing", "fair-backup-signing", false)}
	mounts := []any{
		map[string]any{"name": "migrator", "mountPath": migratorMount, "readOnly": true},
		map[string]any{"name": "db-ca", "mountPath": dbCAMount, "readOnly": true},
		map[string]any{"name": "backup-key", "mountPath": keyMount, "readOnly": true},
		map[string]any{"name": "backup-signing", "mountPath": signingMount, "readOnly": true},
	}
	var pairs []string
	names := make([]string, 0, len(s.Buckets))
	for k := range s.Buckets {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, n := range names {
		pairs = append(pairs, n+"="+s.Buckets[n])
		vols = append(vols, secret("store-"+n, n, false))
		mounts = append(mounts, map[string]any{"name": "store-" + n, "mountPath": storesDir + "/" + n, "readOnly": true})
	}
	env := []any{
		map[string]any{"name": "FAIR_ENV", "value": "production"},
		map[string]any{"name": "PGHOST", "value": s.DBHost},
		map[string]any{"name": "PGDATABASE", "value": s.Database},
		map[string]any{"name": "PGSSLMODE", "value": "verify-full"},
		map[string]any{"name": "PGSSLROOTCERT", "value": dbCAMount + "/ca.crt"},
		map[string]any{"name": EnvMigratorFile, "value": migratorMount + "/password"},
		map[string]any{"name": EnvKeyFile, "value": keyMount + "/backup.key"},
		map[string]any{"name": EnvSigningFile, "value": signingMount + "/backup-signing.pem"},
		map[string]any{"name": EnvStoreEndpoint, "value": s.StoreEndpoint},
		map[string]any{"name": EnvStoreRegion, "value": s.StoreRegion},
		map[string]any{"name": EnvBuckets, "value": strings.Join(pairs, ",")},
		map[string]any{"name": EnvStoresDir, "value": storesDir},
		map[string]any{"name": EnvBundledPG, "value": fmt.Sprint(s.BundledPostgres)},
	}
	labels := map[string]any{"app.kubernetes.io/name": CronJobName, "app.kubernetes.io/part-of": "fair-platform"}
	pod := map[string]any{
		"restartPolicy":      "Never",
		"serviceAccountName": CronJobName,
		// The token only asks CloudNativePG for a base backup (the Role
		// fair-backup in fair-data); without the bundled database none.
		"automountServiceAccountToken": s.BundledPostgres,
		"enableServiceLinks":           false,
		"securityContext": map[string]any{"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532, "fsGroup": 65532,
			"seccompProfile": map[string]any{"type": "RuntimeDefault"}},
		"containers": []any{map[string]any{
			"name": "backup", "image": s.Image,
			"args": []any{"backup", "run", "-in-cluster", "-output", "json"},
			"env":  env,
			"securityContext": map[string]any{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
				"capabilities": map[string]any{"drop": []any{"ALL"}}},
			"resources":    map[string]any{"requests": map[string]any{"cpu": "100m", "memory": "128Mi"}, "limits": map[string]any{"memory": "512Mi"}},
			"volumeMounts": mounts,
		}},
		"volumes": vols,
	}
	return map[string]any{
		"apiVersion": "batch/v1", "kind": "CronJob",
		"metadata": map[string]any{"name": CronJobName, "namespace": CronJobNamespace, "labels": labels},
		"spec": map[string]any{
			"schedule": s.Schedule, "concurrencyPolicy": "Forbid", "successfulJobsHistoryLimit": 3, "failedJobsHistoryLimit": 3,
			"jobTemplate": map[string]any{"spec": map[string]any{
				"backoffLimit": 0, "ttlSecondsAfterFinished": 86400 * 7,
				"template": map[string]any{"metadata": map[string]any{"labels": labels}, "spec": pod},
			}},
		},
	}, nil
}

// FromEnv reads the in-cluster sources: the keys, the stores (one
// account directory per Secret under FAIR_BACKUP_STORES_DIR) and the
// database as app_migrator (PG* variables, password from its file).
func FromEnv(ctx context.Context, getenv func(string) string) (*Job, *pgx.Conn, error) {
	kb, err := backup.ReadKeyFile(getenv(EnvKeyFile))
	if err != nil {
		return nil, nil, err
	}
	signer, err := backup.ReadSigningKeyFile(getenv(EnvSigningFile))
	if err != nil {
		return nil, nil, err
	}
	j := &Job{BackupKey: kb, Signer: signer, Origin: OriginScheduled, Actor: "system:backup"}
	dir, endpoint, region := getenv(EnvStoresDir), getenv(EnvStoreEndpoint), getenv(EnvStoreRegion)
	if dir == "" || endpoint == "" {
		return nil, nil, errors.New("backuprun: the stores' directory and endpoint are required")
	}
	for _, p := range strings.Split(getenv(EnvBuckets), ",") {
		name, bucket, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || name == "" || bucket == "" {
			continue
		}
		ad := filepath.Join(dir, filepath.Base(name))
		cfg := objstore.Config{Endpoint: endpoint, Bucket: bucket, Region: region,
			AccessKeyFile: filepath.Join(ad, "access-key"), SecretKeyFile: filepath.Join(ad, "secret-key")}
		if _, err := os.Stat(filepath.Join(ad, "ca.crt")); err == nil {
			cfg.CAFile = filepath.Join(ad, "ca.crt")
		}
		s, err := objstore.New(cfg)
		if err != nil {
			return nil, nil, fmt.Errorf("backuprun: store %s: %w", name, err)
		}
		if name == backupStoreSecret {
			if j.Destination, err = backup.NewS3(ctx, s, backup.S3Options{}); err != nil {
				return nil, nil, err
			}
			continue
		}
		j.Stores = append(j.Stores, Store{Name: name, Store: s})
	}
	if j.Destination == nil {
		return nil, nil, errors.New("backuprun: no backup bucket (" + EnvBuckets + ")")
	}
	pw, err := os.ReadFile(getenv(EnvMigratorFile)) // #nosec G304 G703 -- the CronJob's mounted Secret
	if err != nil {
		return nil, nil, fmt.Errorf("backuprun: the migrator's password: %w", err)
	}
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return nil, nil, err
	}
	if cfg.TLSConfig == nil {
		return nil, nil, errors.New("backuprun: the database is reached over TLS only (PGSSLMODE verify-full)")
	}
	cfg.User, cfg.Password = "app_migrator", strings.TrimSpace(string(pw))
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("backuprun: the database: %w", err)
	}
	j.DB = conn
	return j, conn, nil
}
