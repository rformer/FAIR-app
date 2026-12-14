package pgbackup

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/cloudnative-pg/cnpg-i/pkg/restore/job"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	fbackup "github.com/rformer/fair-app/internal/backup"
)

// Restore (F-014 T-26; design §3.11, AC-37, AC-40): a Cluster restored by
// fairctl restore bootstraps by recovery from an external cluster served by
// this plugin. Its parameters name the installation, the restore and the
// base backup set (staged by fairctl in the new installation's backup
// bucket, signed with its signing key, the WAL to T beside it in the
// restore's own set ids, StageWAL); CloudNativePG's
// full-recovery Job runs with the sidecar injected (Operator), which writes
// the data directory from the base set (Restore) and serves the WAL
// segments recovery asks for (the WAL service's Restore). The Cluster's
// recoveryTarget (fairctl sets T's position, exclusive) stops the replay.

// Recovery parameters (the external cluster's plugin parameters).
const (
	ParamInstallationID = "installationID"
	ParamBaseSetID      = "baseSetID"
	ParamBaseDigest     = "baseDigest"
	ParamRestoreID      = "restoreID"
)

// RecoveryParameters are a restored Cluster's recovery source parameters.
type RecoveryParameters struct {
	InstallationID, BaseSetID, BaseDigest string
	// RestoreID names the restore whose staged WAL recovery reads
	// (StageWAL).
	RestoreID string
}

var (
	uuidPattern   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// RecoveryParams reads the recovery source of a Cluster (its JSON) when it
// is this plugin and its parameters are well formed.
func RecoveryParams(cluster []byte) (RecoveryParameters, bool) {
	var c struct {
		Spec struct {
			Bootstrap struct {
				Recovery *struct {
					Source string `json:"source"`
				} `json:"recovery"`
			} `json:"bootstrap"`
			ExternalClusters []struct {
				Name   string `json:"name"`
				Plugin *struct {
					Name       string            `json:"name"`
					Parameters map[string]string `json:"parameters"`
				} `json:"plugin"`
			} `json:"externalClusters"`
		} `json:"spec"`
	}
	if len(cluster) == 0 || json.Unmarshal(cluster, &c) != nil || c.Spec.Bootstrap.Recovery == nil {
		return RecoveryParameters{}, false
	}
	for _, e := range c.Spec.ExternalClusters {
		if e.Name != c.Spec.Bootstrap.Recovery.Source || e.Plugin == nil || e.Plugin.Name != PluginName {
			continue
		}
		p := RecoveryParameters{InstallationID: e.Plugin.Parameters[ParamInstallationID], BaseSetID: e.Plugin.Parameters[ParamBaseSetID],
			BaseDigest: e.Plugin.Parameters[ParamBaseDigest], RestoreID: e.Plugin.Parameters[ParamRestoreID]}
		if !uuidPattern.MatchString(p.InstallationID) || !uuidPattern.MatchString(p.BaseSetID) || !digestPattern.MatchString(p.BaseDigest) ||
			!uuidPattern.MatchString(p.RestoreID) {
			return RecoveryParameters{}, false
		}
		return p, true
	}
	return RecoveryParameters{}, false
}

// RestoreConfig is what the restore returns for PostgreSQL's configuration:
// promote at the target, and fetch WAL through the instance manager (which
// calls the plugins' WAL Restore), as CloudNativePG configures its own.
const RestoreConfig = "recovery_target_action = 'promote'\n" +
	"restore_command = '/controller/manager wal-restore --log-destination /controller/log/postgres.json %f %p'\n"

// restoreService is the RestoreJobHooks service of an Instance.
type restoreService struct {
	job.UnimplementedRestoreJobHooksServer
	i *Instance
}

// GetCapabilities implements RestoreJobHooks.
func (restoreService) GetCapabilities(context.Context, *job.RestoreJobHooksCapabilitiesRequest) (*job.RestoreJobHooksCapabilitiesResult, error) {
	return &job.RestoreJobHooksCapabilitiesResult{Capabilities: []*job.RestoreJobHooksCapability{{Kind: job.RestoreJobHooksCapability_KIND_RESTORE}}}, nil
}

// Restore writes the data directory from the base set the Cluster names,
// opened with the installation's keys and pinned by its digest.
func (rs restoreService) Restore(ctx context.Context, r *job.RestoreRequest) (*job.RestoreResponse, error) {
	i := rs.i
	p, ok := RecoveryParams(r.GetClusterDefinition())
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "pgbackup: the Cluster's recovery source is not this plugin with an installation, base set and digest")
	}
	k, d, inst, err := i.setup(ctx, r.GetClusterDefinition())
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	t := k.Trust(inst)
	t.ManifestDigest = p.BaseDigest
	s, err := fbackup.Open(ctx, d, p.BaseSetID, t)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, fmt.Sprintf("pgbackup: the base backup %s: %v", p.BaseSetID, err))
	}
	if _, c, ok := s.Manifest().Component(ComponentBase); !ok || c.Kind != KindBase {
		return nil, status.Error(codes.FailedPrecondition, "pgbackup: set "+p.BaseSetID+" is not a base backup")
	}
	rc, err := s.Component(ctx, ComponentBase)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer func() { _ = rc.Close() }()
	n, err := ExtractDataDir(rc, i.cfg.PGData)
	if err != nil {
		i.cfg.Log.Error("restore failed", "set", p.BaseSetID, "error", err)
		return nil, status.Error(codes.Internal, err.Error())
	}
	i.cfg.Log.Info("data directory restored", "set", p.BaseSetID, "entries", n)
	return &job.RestoreResponse{RestoreConfig: RestoreConfig}, nil
}

// restoringMarker marks a data directory this plugin is writing: a retried
// restore job may clear it; any other non-empty directory is refused.
const restoringMarker = ".pgbackup-restoring"

// ExtractDataDir writes a base backup's tar stream into dir, which must be
// missing, empty or an interrupted restore's. Entries are confined to dir:
// absolute names, ".." and writing through a symbolic link are refused;
// directories are created 0700 and files 0600 (PostgreSQL's own modes).
// The directories whose contents a base backup leaves out are created
// empty. It returns the entries written.
func ExtractDataDir(r io.Reader, dir string) (int, error) {
	if dir == "" || !filepath.IsAbs(dir) {
		return 0, errors.New("pgbackup: the data directory must be an absolute path")
	}
	dir = filepath.Clean(dir)
	if err := prepareDataDir(dir); err != nil {
		return 0, err
	}
	marker := filepath.Join(dir, restoringMarker)
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		return 0, err
	}
	tr := tar.NewReader(r)
	n := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return n, fmt.Errorf("pgbackup: the base backup's stream: %w", err)
		}
		rel, err := entryPath(h.Name)
		if err != nil {
			return n, err
		}
		if rel == "." || rel == restoringMarker {
			continue
		}
		target := filepath.Join(dir, rel)
		if err := noLinkBetween(dir, filepath.Dir(target)); err != nil {
			return n, err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return n, err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return n, err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- confined to the data directory
			if err != nil {
				return n, err
			}
			if _, err := io.CopyN(f, tr, h.Size); err != nil {
				_ = f.Close()
				return n, fmt.Errorf("pgbackup: writing %s: %w", rel, err)
			}
			if err := f.Close(); err != nil {
				return n, err
			}
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return n, err
			}
			_ = os.Remove(target)
			if err := os.Symlink(h.Linkname, target); err != nil {
				return n, err
			}
		default:
			return n, fmt.Errorf("pgbackup: the base backup holds %s of an unexpected type", rel)
		}
		n++
	}
	for d := range excludedContents {
		if err := noLinkBetween(dir, filepath.Join(dir, d)); err != nil {
			return n, err
		}
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return n, err
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "backup_label")); err != nil {
		return n, errors.New("pgbackup: the base backup has no backup_label")
	}
	return n, os.Remove(marker)
}

// prepareDataDir creates dir 0700, or clears an interrupted restore's;
// another non-empty directory is refused.
func prepareDataDir(dir string) error {
	es, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		return err
	}
	if len(es) == 0 {
		return os.Chmod(dir, 0o700) // #nosec G302 -- a directory: PostgreSQL requires 0700 on its data directory
	}
	if _, err := os.Lstat(filepath.Join(dir, restoringMarker)); err != nil {
		return fmt.Errorf("pgbackup: the data directory %s is not empty; a restore writes only an empty one", dir)
	}
	for _, e := range es {
		if e.Name() == restoringMarker {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// entryPath is a tar entry's name made relative and checked.
func entryPath(name string) (string, error) {
	n := strings.TrimPrefix(name, "./")
	if n == "" || strings.HasPrefix(n, "/") || strings.Contains(n, "\\") {
		return "", fmt.Errorf("pgbackup: the base backup holds an entry outside the data directory (%q)", name)
	}
	c := filepath.Clean(filepath.FromSlash(n))
	if c == ".." || strings.HasPrefix(c, ".."+string(filepath.Separator)) || filepath.IsAbs(c) {
		return "", fmt.Errorf("pgbackup: the base backup holds an entry outside the data directory (%q)", name)
	}
	return c, nil
}

// noLinkBetween refuses a path under root reached through a symbolic link.
func noLinkBetween(root, p string) error {
	rel, err := filepath.Rel(root, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("pgbackup: %s is outside the data directory", p)
	}
	if rel == "." {
		return nil
	}
	cur := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("pgbackup: the base backup writes through the symbolic link %s", cur)
		}
	}
	return nil
}

// StageBase writes a base backup's data directory stream (a restored set's
// postgres/base, decrypted by fairctl) as a base set of the restored
// installation, signed with its signing key under its backup key, keeping
// the source's attributes; it returns the set's id and manifest digest,
// the recovery parameters' baseSetID and baseDigest.
func StageBase(ctx context.Context, d fbackup.Destination, k *Keys, inst, release string, attrs map[string]string, r io.Reader, now time.Time) (string, string, error) {
	w, err := fbackup.NewWriter(fbackup.Options{Destination: d, WrappingKey: k.Backup, Signer: k.Signing, InstallationID: inst,
		Time: now.UTC(), Release: release, Now: func() time.Time { return now }})
	if err != nil {
		return "", "", err
	}
	a := map[string]string{}
	for key, v := range attrs {
		a[key] = v
	}
	if err := w.AddFrom(ctx, fbackup.ComponentSpec{Name: ComponentBase, Kind: KindBase, Attributes: a}, r); err != nil {
		return "", "", err
	}
	wr, err := w.Finish(ctx)
	if err != nil {
		return "", "", err
	}
	return w.SetID(), wr.Digest, nil
}
