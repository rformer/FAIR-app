package pgbackup

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/cloudnative-pg/cnpg-i/pkg/backup"
	"github.com/cloudnative-pg/cnpg-i/pkg/identity"
	"github.com/cloudnative-pg/cnpg-i/pkg/restore/job"
	"github.com/cloudnative-pg/cnpg-i/pkg/wal"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	fbackup "github.com/rformer/fair-app/internal/backup"
	"github.com/rformer/fair-app/internal/objstore"
)

// Config is the instance sidecar's configuration: the destination from the
// environment the operator process injects, the keys and credentials from
// ConfigDir, the database from the postgres container's environment.
type Config struct {
	Dir                      string // ConfigDir
	Endpoint, Bucket, Region string
	// PGData is the data directory (PGDATA), PGHost the socket directory
	// (PGHOST): the sidecar connects as the instance manager does, by peer
	// authentication on the local socket.
	PGData, PGHost string
	// Database holds the install schema (EnvDatabase).
	Database string
	Release  string
	Log      *slog.Logger
	// Destination replaces the S3 destination (tests).
	Destination fbackup.Destination
	// Connect replaces the local connection (tests).
	Connect func(ctx context.Context) (*pgx.Conn, error)
	// ArchiveWait bounds waiting for a WAL segment to be archived (10 min).
	ArchiveWait time.Duration
}

// ConfigFromEnv reads the sidecar's configuration.
func ConfigFromEnv(getenv func(string) string) Config {
	return Config{Dir: ConfigDir, Endpoint: getenv(EnvStoreEndpoint), Bucket: getenv(EnvStoreBucket), Region: getenv(EnvStoreRegion),
		PGData: getenv("PGDATA"), PGHost: getenv("PGHOST"), Database: getenv(EnvDatabase), Release: Version}
}

// Instance serves the WAL and Backup services in an instance pod.
type Instance struct {
	identity.UnimplementedIdentityServer

	cfg Config

	mu     sync.Mutex
	keys   *Keys
	dest   fbackup.Destination
	instID string
}

// Keys are the backup key (wrapping the sets' data keys) and the signing
// key.
type Keys struct {
	Backup  []byte
	Signing *ecdsa.PrivateKey
}

// Trust is the trust a reader of this installation's sets needs.
func (k *Keys) Trust(installationID string) fbackup.Trust {
	return fbackup.Trust{SigningKey: &k.Signing.PublicKey, WrappingKey: k.Backup, InstallationID: installationID, Purpose: fbackup.PurposeData}
}

// ReadKeys reads the keys from a directory.
func ReadKeys(dir string) (*Keys, error) {
	kb, err := readFile(dir, FileBackupKey)
	if err != nil {
		return nil, err
	}
	k, err := fbackup.ParseKey(kb)
	if err != nil {
		return nil, err
	}
	sb, err := readFile(dir, FileSigningKey)
	if err != nil {
		return nil, err
	}
	s, err := fbackup.ParseSigningKey(sb)
	if err != nil {
		return nil, err
	}
	return &Keys{Backup: k, Signing: s}, nil
}

// NewInstance checks the configuration.
func NewInstance(cfg Config) (*Instance, error) {
	if cfg.PGData == "" || (cfg.PGHost == "" && cfg.Connect == nil) {
		return nil, errors.New("pgbackup: PGDATA and PGHOST are required (the postgres container's environment)")
	}
	if cfg.Destination == nil && (cfg.Endpoint == "" || cfg.Bucket == "") {
		return nil, fmt.Errorf("pgbackup: %s and %s are required", EnvStoreEndpoint, EnvStoreBucket)
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Release == "" {
		cfg.Release = "dev"
	}
	if cfg.ArchiveWait == 0 {
		cfg.ArchiveWait = 10 * time.Minute
	}
	return &Instance{cfg: cfg}, nil
}

// NewInstanceServer is the sidecar's gRPC server (on the Unix socket).
func NewInstanceServer(i *Instance) *grpc.Server {
	s := grpc.NewServer()
	identity.RegisterIdentityServer(s, i)
	wal.RegisterWALServer(s, walService{i: i})
	backup.RegisterBackupServer(s, backupService{i: i})
	job.RegisterRestoreJobHooksServer(s, restoreService{i: i})
	return s
}

// Listen opens the plugin's socket in dir (replacing a stale one).
func Listen(dir string) (net.Listener, error) {
	p := filepath.Join(dir, PluginName)
	_ = os.Remove(p)
	var lc net.ListenConfig
	return lc.Listen(context.Background(), "unix", p)
}

// GetPluginMetadata implements Identity.
func (i *Instance) GetPluginMetadata(context.Context, *identity.GetPluginMetadataRequest) (*identity.GetPluginMetadataResponse, error) {
	return metadata(), nil
}

// GetPluginCapabilities implements Identity: the WAL and Backup services,
// and the restore job's hooks (F-014 T-26: the sidecar is injected into
// CloudNativePG's full-recovery Job as well).
func (i *Instance) GetPluginCapabilities(context.Context, *identity.GetPluginCapabilitiesRequest) (*identity.GetPluginCapabilitiesResponse, error) {
	return &identity.GetPluginCapabilitiesResponse{Capabilities: []*identity.PluginCapability{
		capability(identity.PluginCapability_Service_TYPE_WAL_SERVICE),
		capability(identity.PluginCapability_Service_TYPE_BACKUP_SERVICE),
		capability(identity.PluginCapability_Service_TYPE_RESTORE_JOB),
	}}, nil
}

// Probe implements Identity.
func (i *Instance) Probe(context.Context, *identity.ProbeRequest) (*identity.ProbeResponse, error) {
	return &identity.ProbeResponse{Ready: true}, nil
}

func (i *Instance) connect(ctx context.Context) (*pgx.Conn, error) {
	if i.cfg.Connect != nil {
		return i.cfg.Connect(ctx)
	}
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return nil, err
	}
	db := i.cfg.Database
	if db == "" {
		db = "app"
	}
	cfg.Host, cfg.Port, cfg.User, cfg.Database = i.cfg.PGHost, 5432, "postgres", db
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	cfg.RuntimeParams = map[string]string{"application_name": "pgbackup"}
	return pgx.ConnectConfig(ctx, cfg)
}

// setup reads the keys, opens the destination and reads the installation's
// id: from the Cluster's recovery source when it is this plugin (a restored
// installation, F-014 T-26: the restore job has no database to read), else
// from the database (none before fairctl records the installation: the
// archive then fails and PostgreSQL keeps the segment and retries).
func (i *Instance) setup(ctx context.Context, cluster []byte) (*Keys, fbackup.Destination, string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.keys == nil {
		k, err := ReadKeys(i.cfg.Dir)
		if err != nil {
			return nil, nil, "", err
		}
		i.keys = k
	}
	if i.dest == nil {
		if i.cfg.Destination != nil {
			i.dest = i.cfg.Destination
		} else {
			d, err := OpenDestination(ctx, i.cfg.Dir, i.cfg.Endpoint, i.cfg.Bucket, i.cfg.Region)
			if err != nil {
				return nil, nil, "", err
			}
			i.dest = d
		}
	}
	if i.instID == "" {
		if p, ok := RecoveryParams(cluster); ok {
			i.instID = p.InstallationID
		}
	}
	if i.instID == "" {
		c, err := i.connect(ctx)
		if err != nil {
			return nil, nil, "", fmt.Errorf("pgbackup: the local connection: %w", err)
		}
		defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
		// The table may not exist yet (before the release's migrations):
		// look it up first, since a query naming it would not parse.
		var exists bool
		if err := c.QueryRow(ctx, `SELECT to_regclass('install.installation') IS NOT NULL`).Scan(&exists); err != nil {
			return nil, nil, "", fmt.Errorf("pgbackup: reading the installation: %w", err)
		}
		var id string
		if exists {
			err = c.QueryRow(ctx, `SELECT coalesce((SELECT installation_id::text FROM install.installation), '')`).Scan(&id)
		}
		if err == nil && id == "" {
			return nil, nil, "", errors.New("pgbackup: no installation is recorded yet (fairctl install records it); the segment stays until then")
		}
		if err != nil {
			return nil, nil, "", fmt.Errorf("pgbackup: reading the installation: %w", err)
		}
		i.instID = id
	}
	return i.keys, i.dest, i.instID, nil
}

// OpenDestination is the S3 destination of a configuration directory
// (access-key, secret-key, optional ca.crt): a versioned bucket.
func OpenDestination(ctx context.Context, dir, endpoint, bucket, region string) (fbackup.Destination, error) {
	cfg := objstore.Config{Endpoint: endpoint, Bucket: bucket, Region: region,
		AccessKeyFile: filepath.Join(dir, FileAccessKey), SecretKeyFile: filepath.Join(dir, FileSecretKey)}
	if _, err := os.Stat(filepath.Join(dir, FileCA)); err == nil {
		cfg.CAFile = filepath.Join(dir, FileCA)
	}
	s, err := objstore.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("pgbackup: the backup store: %w", err)
	}
	return fbackup.NewS3(ctx, s, fbackup.S3Options{})
}

// --- WAL ---------------------------------------------------------------------

// walService is the WAL service of an Instance.
type walService struct {
	wal.UnimplementedWALServer
	i *Instance
}

// GetCapabilities implements WAL: archive and restore.
func (walService) GetCapabilities(context.Context, *wal.WALCapabilitiesRequest) (*wal.WALCapabilitiesResult, error) {
	rpc := func(t wal.WALCapability_RPC_Type) *wal.WALCapability {
		return &wal.WALCapability{Type: &wal.WALCapability_Rpc{Rpc: &wal.WALCapability_RPC{Type: t}}}
	}
	return &wal.WALCapabilitiesResult{Capabilities: []*wal.WALCapability{
		rpc(wal.WALCapability_RPC_TYPE_ARCHIVE_WAL), rpc(wal.WALCapability_RPC_TYPE_RESTORE_WAL),
	}}, nil
}

// Archive encrypts one WAL file into its own set.
func (ws walService) Archive(ctx context.Context, r *wal.WALArchiveRequest) (*wal.WALArchiveResult, error) {
	i := ws.i
	k, d, inst, err := i.setup(ctx, r.GetClusterDefinition())
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	src := r.GetSourceFileName()
	if !filepath.IsAbs(src) {
		src = filepath.Join(i.cfg.PGData, src)
	}
	b, err := os.ReadFile(filepath.Clean(src))
	if err != nil {
		return nil, status.Error(codes.NotFound, err.Error())
	}
	id, err := ArchiveWAL(ctx, d, k, inst, i.cfg.Release, filepath.Base(src), b, time.Now())
	if err != nil {
		i.cfg.Log.Error("WAL archive failed", "file", filepath.Base(src), "error", err)
		return nil, status.Error(codes.Internal, err.Error())
	}
	i.cfg.Log.Info("WAL archived", "file", filepath.Base(src), "set", id)
	return &wal.WALArchiveResult{}, nil
}

// Restore decrypts one WAL file from its set (point-in-time recovery,
// T-26): NotFound when the archive does not hold it.
func (ws walService) Restore(ctx context.Context, r *wal.WALRestoreRequest) (*wal.WALRestoreResult, error) {
	i := ws.i
	k, d, inst, err := i.setup(ctx, r.GetClusterDefinition())
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	name := r.GetSourceWalName()
	var set *fbackup.Set
	err = fbackup.ErrNotFound
	if p, ok := RecoveryParams(r.GetClusterDefinition()); ok {
		set, err = FindStagedWAL(ctx, d, k.Trust(inst), inst, p.RestoreID, name)
	}
	if errors.Is(err, fbackup.ErrNotFound) {
		set, err = FindWAL(ctx, d, k.Trust(inst), inst, name)
	}
	if errors.Is(err, fbackup.ErrNotFound) {
		return nil, status.Error(codes.NotFound, err.Error())
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	dst := r.GetDestinationFileName()
	if !filepath.IsAbs(dst) {
		dst = filepath.Join(i.cfg.PGData, dst)
	}
	rc, err := set.Component(ctx, ComponentWAL)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer func() { _ = rc.Close() }()
	tmp := dst + ".pgbackup"
	f, err := os.OpenFile(filepath.Clean(tmp), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- PostgreSQL's destination
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if _, err := io.Copy(f, rc); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return nil, status.Error(codes.Internal, err.Error())
	}
	if err := f.Close(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if err := os.Rename(tmp, dst); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &wal.WALRestoreResult{}, nil
}

// walState is what the destination holds of a WAL set id.
type walState int

const (
	walNone walState = iota
	walPartial
	walComplete
)

func stateOf(ctx context.Context, d fbackup.Destination, id string) (walState, error) {
	for _, n := range []struct {
		name string
		st   walState
	}{{fbackup.SignatureName(id), walComplete}, {fbackup.ManifestName(id), walPartial}, {fbackup.ChunkName(id, 0, 0), walPartial}} {
		vs, err := d.Versions(ctx, n.name)
		if err != nil {
			return walNone, err
		}
		if len(vs) > 0 {
			return n.st, nil
		}
	}
	return walNone, nil
}

// ArchiveWAL writes a WAL file as its own set: at the first attempt id the
// destination holds nothing of, after any earlier complete set of the same
// name (the same content again is success, other content a refusal) or
// partial one (an interrupted attempt, skipped).
//
// An attempt signed by another key (an earlier installation's set in a
// reused bucket, before a restore gave this one its signing key) is
// skipped like an interrupted one.
func ArchiveWAL(ctx context.Context, d fbackup.Destination, k *Keys, inst, release, name string, data []byte, now time.Time) (string, error) {
	return archiveAs(ctx, d, k, inst, release, name, name, data, now)
}

// StageWAL writes a WAL file for a restore (F-014 T-26): as ArchiveWAL, in
// the restore's own set ids (the restored installation's archive may
// already hold sets of the same names).
func StageWAL(ctx context.Context, d fbackup.Destination, k *Keys, inst, restoreID, release, name string, data []byte, now time.Time) (string, error) {
	return archiveAs(ctx, d, k, inst, release, stagedName(restoreID, name), name, data, now)
}

func stagedName(restoreID, name string) string { return "restore/" + restoreID + "/" + name }

func archiveAs(ctx context.Context, d fbackup.Destination, k *Keys, inst, release, idName, name string, data []byte, now time.Time) (string, error) {
	if err := WALName(name); err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	for a := range MaxWALAttempts {
		id := WALSetID(inst, idName, a)
		st, err := stateOf(ctx, d, id)
		if err != nil {
			return "", err
		}
		switch st {
		case walPartial:
			continue
		case walComplete:
			s, err := fbackup.Open(ctx, d, id, k.Trust(inst))
			if errors.Is(err, fbackup.ErrSignature) {
				continue
			}
			if err != nil {
				return "", fmt.Errorf("pgbackup: the archived %s: %w", name, err)
			}
			_, c, ok := s.Manifest().Component(ComponentWAL)
			if !ok || c.Attributes["file"] != name {
				return "", fmt.Errorf("pgbackup: set %s does not hold %s", id, name)
			}
			if c.Attributes["sha256"] != digest {
				return "", fmt.Errorf("pgbackup: a different %s is already archived", name)
			}
			return id, nil
		}
		w, err := fbackup.NewWriter(fbackup.Options{Destination: d, WrappingKey: k.Backup, Signer: k.Signing, InstallationID: inst,
			Time: now.UTC(), Release: release, SetID: id, Now: func() time.Time { return now }})
		if err != nil {
			return "", err
		}
		err = w.AddFrom(ctx, fbackup.ComponentSpec{Name: ComponentWAL, Kind: KindWAL,
			Attributes: map[string]string{"file": name, "sha256": digest, "size": strconv.Itoa(len(data))}}, bytes.NewReader(data))
		if err != nil {
			return "", err
		}
		if _, err := w.Finish(ctx); err != nil {
			return "", err
		}
		return id, nil
	}
	return "", fmt.Errorf("pgbackup: %d interrupted attempts at %s", MaxWALAttempts, name)
}

// FindWAL opens the archived set of a WAL file name (ErrNotFound when no
// complete attempt exists), verifying its signature and binding.
func FindWAL(ctx context.Context, d fbackup.Destination, t fbackup.Trust, inst, name string) (*fbackup.Set, error) {
	return findAs(ctx, d, t, inst, name, name)
}

// FindStagedWAL opens a restore's staged set of a WAL file name (StageWAL).
func FindStagedWAL(ctx context.Context, d fbackup.Destination, t fbackup.Trust, inst, restoreID, name string) (*fbackup.Set, error) {
	return findAs(ctx, d, t, inst, stagedName(restoreID, name), name)
}

func findAs(ctx context.Context, d fbackup.Destination, t fbackup.Trust, inst, idName, name string) (*fbackup.Set, error) {
	if err := WALName(name); err != nil {
		return nil, err
	}
	for a := range MaxWALAttempts {
		id := WALSetID(inst, idName, a)
		st, err := stateOf(ctx, d, id)
		if err != nil {
			return nil, err
		}
		switch st {
		case walNone:
			return nil, fmt.Errorf("%w: WAL %s", fbackup.ErrNotFound, name)
		case walPartial:
			continue
		}
		s, err := fbackup.Open(ctx, d, id, t)
		if errors.Is(err, fbackup.ErrSignature) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if _, c, ok := s.Manifest().Component(ComponentWAL); !ok || c.Attributes["file"] != name {
			return nil, fmt.Errorf("%w: set %s does not hold %s", fbackup.ErrMismatch, id, name)
		}
		return s, nil
	}
	return nil, fmt.Errorf("%w: WAL %s", fbackup.ErrNotFound, name)
}
