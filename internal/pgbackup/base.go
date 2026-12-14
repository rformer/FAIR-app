package pgbackup

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cloudnative-pg/cnpg-i/pkg/backup"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	fbackup "github.com/rformer/fair-app/internal/backup"
)

// Base backup metadata (the Backup's pluginMetadata and the base set's
// component attributes).
const (
	MetaSetID          = "set_id"
	MetaManifestDigest = "manifest_digest"
	MetaTargetTime     = "target_time"
	MetaTargetLSN      = "target_lsn"
	MetaTargetWAL      = "target_wal"
	MetaTimeline       = "timeline"
	MetaSegmentSize    = "wal_segment_size"
)

// backupService is the Backup service of an Instance.
type backupService struct {
	backup.UnimplementedBackupServer
	i *Instance
}

// GetCapabilities implements Backup.
func (backupService) GetCapabilities(context.Context, *backup.BackupCapabilitiesRequest) (*backup.BackupCapabilitiesResult, error) {
	return &backup.BackupCapabilitiesResult{Capabilities: []*backup.BackupCapability{
		{Type: &backup.BackupCapability_Rpc{Rpc: &backup.BackupCapability_RPC{Type: backup.BackupCapability_RPC_TYPE_BACKUP}}},
	}}, nil
}

// Backup takes an online base backup into its own set (a CloudNativePG
// Backup of method plugin): pg_backup_start, the data directory as a tar
// stream encrypted chunk by chunk, pg_backup_stop (which waits for the
// WAL to the backup's end to be archived) with backup_label and
// tablespace_map added; then the target T: the time and WAL position
// after the backup's end, with the WAL segment holding them switched and
// archived, so the set restores to T with the WAL archived so far.
func (bs backupService) Backup(ctx context.Context, r *backup.BackupRequest) (*backup.BackupResult, error) {
	i := bs.i
	k, d, inst, err := i.setup(ctx, r.GetClusterDefinition())
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	res, err := i.baseBackup(ctx, d, k, inst)
	if err != nil {
		i.cfg.Log.Error("base backup failed", "error", err)
		return nil, status.Error(codes.Internal, err.Error())
	}
	return res, nil
}

func (i *Instance) baseBackup(ctx context.Context, d fbackup.Destination, k *Keys, inst string) (*backup.BackupResult, error) {
	c, err := i.connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("pgbackup: the local connection: %w", err)
	}
	defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
	w, err := fbackup.NewWriter(fbackup.Options{Destination: d, WrappingKey: k.Backup, Signer: k.Signing, InstallationID: inst,
		Time: time.Now().UTC(), Release: i.cfg.Release})
	if err != nil {
		return nil, err
	}
	started := time.Now().UTC()
	var beginLSN, beginWAL, segSize string
	var timeline int64
	if err := c.QueryRow(ctx, "SELECT pg_backup_start($1, true)::text", "fair "+w.SetID()).Scan(&beginLSN); err != nil {
		return nil, fmt.Errorf("pgbackup: pg_backup_start: %w", err)
	}
	stopped := false
	defer func() {
		if !stopped {
			_, _ = c.Exec(context.WithoutCancel(ctx), "SELECT pg_backup_stop(false)")
		}
	}()
	// wal_segment_size from pg_settings, in bytes (unit B): current_setting
	// gives "16MB".
	if err := c.QueryRow(ctx, `SELECT pg_walfile_name($1::pg_lsn), (SELECT timeline_id FROM pg_control_checkpoint()),
		(SELECT setting FROM pg_settings WHERE name = 'wal_segment_size')`,
		beginLSN).Scan(&beginWAL, &timeline, &segSize); err != nil {
		return nil, fmt.Errorf("pgbackup: the backup's start: %w", err)
	}
	cw, err := w.Add(ctx, fbackup.ComponentSpec{Name: ComponentBase, Kind: KindBase, Attributes: map[string]string{
		"begin_lsn": beginLSN, "begin_wal": beginWAL, MetaTimeline: strconv.FormatInt(timeline, 10), MetaSegmentSize: segSize,
	}})
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(cw)
	if err := TarDataDir(tw, i.cfg.PGData); err != nil {
		return nil, err
	}
	var endLSN, label, spcmap string
	if err := c.QueryRow(ctx, "SELECT lsn::text, labelfile, coalesce(spcmapfile, '') FROM pg_backup_stop(true)").Scan(&endLSN, &label, &spcmap); err != nil {
		return nil, fmt.Errorf("pgbackup: pg_backup_stop: %w", err)
	}
	stopped = true
	stoppedAt := time.Now().UTC()
	for _, f := range []struct{ name, body string }{{"backup_label", label}, {"tablespace_map", spcmap}} {
		if f.body == "" {
			continue
		}
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o600, Size: int64(len(f.body)), ModTime: stoppedAt, Typeflag: tar.TypeReg}); err != nil {
			return nil, err
		}
		if _, err := io.WriteString(tw, f.body); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := cw.Close(); err != nil {
		return nil, err
	}
	var endWAL string
	if err := c.QueryRow(ctx, "SELECT pg_walfile_name($1::pg_lsn)", endLSN).Scan(&endWAL); err != nil {
		return nil, err
	}
	// T: after the backup's end; every table's rows counted at T (F-014
	// T-26: the restore's check); its segment switched and archived.
	counts, target, targetLSN, err := RowCountsAt(ctx, c, i.cfg.Log)
	if err != nil {
		return nil, err
	}
	rc, err := counts.Encode()
	if err != nil {
		return nil, err
	}
	if err := w.AddFrom(ctx, fbackup.ComponentSpec{Name: ComponentRowCounts, Kind: KindRowCounts,
		Attributes: map[string]string{MetaTargetLSN: targetLSN}}, bytes.NewReader(rc)); err != nil {
		return nil, err
	}
	var targetWAL string
	if _, err := c.Exec(ctx, "SELECT pg_switch_wal()"); err != nil {
		return nil, fmt.Errorf("pgbackup: switching the WAL segment: %w", err)
	}
	if err := c.QueryRow(ctx, "SELECT pg_walfile_name($1::pg_lsn)", targetLSN).Scan(&targetWAL); err != nil {
		return nil, err
	}
	if err := i.waitArchived(ctx, c, targetWAL); err != nil {
		return nil, err
	}
	target = target.UTC()
	meta := map[string]string{
		"end_lsn": endLSN, "end_wal": endWAL, MetaTargetTime: target.Format(time.RFC3339Nano), MetaTargetLSN: targetLSN, MetaTargetWAL: targetWAL,
	}
	if err := w.SetAttributes(ComponentBase, meta); err != nil {
		return nil, err
	}
	wr, err := w.Finish(ctx)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	md := map[string]string{MetaSetID: w.SetID(), MetaManifestDigest: wr.Digest, MetaTargetTime: meta[MetaTargetTime], MetaTargetLSN: targetLSN,
		MetaTargetWAL: targetWAL, MetaTimeline: strconv.FormatInt(timeline, 10), MetaSegmentSize: segSize}
	i.cfg.Log.Info("base backup written", "set", w.SetID(), "begin_wal", beginWAL, "end_wal", endWAL, "target_wal", targetWAL)
	return &backup.BackupResult{
		BackupId: w.SetID(), BackupName: "fair-" + w.SetID(), StartedAt: started.Unix(), StoppedAt: stoppedAt.Unix(),
		BeginWal: beginWAL, EndWal: endWAL, BeginLsn: beginLSN, EndLsn: endLSN, BackupLabelFile: []byte(label), TablespaceMapFile: []byte(spcmap),
		InstanceId: host, Online: true, Metadata: md,
	}, nil
}

// waitArchived waits until the archiver has archived seg (or a later
// segment of the same timeline).
func (i *Instance) waitArchived(ctx context.Context, c *pgx.Conn, seg string) error {
	deadline := time.Now().Add(i.cfg.ArchiveWait)
	for {
		var last string
		if err := c.QueryRow(ctx, "SELECT coalesce(last_archived_wal, '') FROM pg_stat_archiver").Scan(&last); err != nil {
			return err
		}
		if len(last) >= 24 && len(seg) == 24 && last[:8] == seg[:8] && last[:24] >= seg {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("pgbackup: WAL segment %s was not archived within %s (last archived: %q)", seg, i.cfg.ArchiveWait, last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// excluded are what a base backup leaves out of the data directory
// (PostgreSQL's documentation, "Making a Base Backup Using the Low Level
// API"): directories whose contents are omitted, files omitted.
var (
	excludedContents = map[string]bool{"pg_wal": true, "pg_replslot": true, "pg_dynshmem": true, "pg_notify": true, "pg_serial": true,
		"pg_snapshots": true, "pg_stat_tmp": true, "pg_subtrans": true}
	excludedFiles = map[string]bool{"postmaster.pid": true, "postmaster.opts": true, "backup_label": true, "backup_label.old": true,
		"tablespace_map": true, "tablespace_map.old": true, "recovery.signal": true, "standby.signal": true, "recovery.conf": true}
)

// TarDataDir writes the data directory as a tar stream. Files that vanish
// while it runs are skipped; a file that shrinks is padded with zeros
// (WAL replay from the backup's start repairs torn pages, as for any
// low-level backup).
func TarDataDir(tw *tar.Writer, root string) error {
	if root == "" {
		return errors.New("pgbackup: no data directory")
	}
	return filepath.WalkDir(root, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." {
			return err
		}
		rel = filepath.ToSlash(rel)
		dir, base := filepath.Split(rel)
		parent := strings.TrimSuffix(dir, "/")
		if excludedContents[parent] && !de.IsDir() {
			return nil
		}
		if excludedContents[parent] && de.IsDir() {
			// Only pg_wal keeps its subdirectories (archive_status,
			// summaries), empty. A replication slot's directory without
			// its state file stops recovery (PANIC), so pg_replslot and
			// the others are left out whole, as pg_basebackup does.
			if parent != "pg_wal" {
				return filepath.SkipDir
			}
			if err := writeDir(tw, p, rel); err != nil {
				return err
			}
			return filepath.SkipDir
		}
		if parent == "" && excludedFiles[base] || strings.HasPrefix(base, "pgsql_tmp") {
			if de.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		switch {
		case fi.IsDir():
			return writeDir(tw, p, rel)
		case fi.Mode()&fs.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return tw.WriteHeader(&tar.Header{Name: rel, Typeflag: tar.TypeSymlink, Linkname: link, Mode: 0o777, ModTime: fi.ModTime()})
		case fi.Mode().IsRegular():
			return writeFile(tw, p, rel, fi)
		}
		return nil
	})
}

func writeDir(tw *tar.Writer, p, rel string) error {
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return tw.WriteHeader(&tar.Header{Name: rel + "/", Typeflag: tar.TypeDir, Mode: int64(fi.Mode().Perm()), ModTime: fi.ModTime()})
}

func writeFile(tw *tar.Writer, p, rel string, fi fs.FileInfo) error {
	f, err := os.Open(p) // #nosec G304 -- a file of the data directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	size := fi.Size()
	if err := tw.WriteHeader(&tar.Header{Name: rel, Typeflag: tar.TypeReg, Mode: int64(fi.Mode().Perm()), Size: size, ModTime: fi.ModTime()}); err != nil {
		return err
	}
	n, err := io.Copy(tw, io.LimitReader(f, size))
	if err != nil {
		return err
	}
	if n < size {
		if _, err := io.CopyN(tw, zeros{}, size-n); err != nil {
			return err
		}
	}
	return nil
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
