// Package backuprun writes, lists and verifies an installation's backup
// sets (F-014 T-24; design §3.11, ADR-022): `fairctl backup run`, `keys`,
// `list`, `verify` and the fair-backup CronJob.
//
// A data set is the set at one point in time T (docs/formats/fair-backup-v1.md):
//
//   - postgres: the bundled database's fair.backup.pg-index.v1 index,
//     pinning by digest the base backup cmd/pgbackup wrote for this run and
//     every WAL set from its first segment to T's (T is the base backup's
//     end); with Embed (a destination other than the plugin's, such as
//     removable media) the base backup and the WAL files are copied into
//     the set as well, so it restores alone. A brought database is
//     recorded as kind pg-external: T and nothing else (the customer's PITR
//     restores to it, OQ11).
//   - objects/<store>: every version of the audit store, the WORM copy and
//     the report store written up to T, concatenated, each listed in the
//     component's objects with its key, version, SHA-256, size,
//     retain-until and legal hold.
//   - configuration/install, configuration/license: install.status() and
//     the current licence file; configuration/<name> for files the caller
//     adds (the decisions, platforms.json).
//
// A key snapshot (purpose keys) is written under the key-escrow key to its
// own destination: the key store's Secrets and, with OpenBao, its raft
// snapshot. The key-escrow key never enters a data set (Options.Forbid).
package backuprun

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rformer/fair-app/internal/backup"
	"github.com/rformer/fair-app/internal/objstore"
	"github.com/rformer/fair-app/internal/pgbackup"
)

// Component kinds a data or key set holds beside pgbackup's.
const (
	KindExternal      = "pg-external"
	KindObjects       = "objects"
	KindConfiguration = "configuration"
	KindSecret        = "k8s-secret"
	KindRaft          = "openbao-raft"
	KindPublicKey     = "public-key"

	ComponentPostgres = "postgres"
)

// Origins of a set (install.backup.origin).
const (
	OriginManual    = "manual"
	OriginScheduled = "scheduled"
)

// DB is app_migrator's connection (pgx.Conn).
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// ObjectStore is what a data set reads of a store (objstore.Store).
type ObjectStore interface {
	List(ctx context.Context, prefix string) ([]objstore.Object, error)
	Open(ctx context.Context, v objstore.Version) (io.ReadCloser, error)
	RetainedUntil(ctx context.Context, v objstore.Version) (time.Time, error)
	LegalHold(ctx context.Context, v objstore.Version) (bool, error)
}

// Store names a store a data set copies.
type Store struct {
	// Name is the store's name in the set: audit-store, audit-worm,
	// report-store.
	Name  string
	Store ObjectStore
}

// Job is one data set.
type Job struct {
	DB DB
	// Destination is where the set at T goes.
	Destination backup.Destination
	// PG is the bundled database's backup destination (the plugin's
	// bucket) and BaseBackup asks the plugin for a base backup, returning
	// its set id (a CloudNativePG Backup, method plugin). Both nil for a
	// brought database.
	PG         backup.Destination
	BaseBackup func(ctx context.Context) (string, error)
	// Embed copies the PostgreSQL sets into the set (Destination is not
	// PG).
	Embed  bool
	Stores []Store
	// Files are further configuration files (name: bytes).
	Files map[string][]byte
	// BackupKey wraps the data keys; Signer signs; EscrowKey (when the
	// caller holds it) is refused in the plaintext.
	BackupKey []byte
	Signer    *ecdsa.PrivateKey
	EscrowKey []byte
	Release   string
	// Actor is operator:<name> or system:backup.
	Actor  string
	Origin string
	Now    func() time.Time
	// Log reports progress (nil: none).
	Log func(format string, args ...any)
}

// Result is a written, verified set.
type Result struct {
	SetID          string    `json:"set_id"`
	Purpose        string    `json:"purpose"`
	PointInTime    time.Time `json:"point_in_time"`
	ManifestDigest string    `json:"manifest_digest"`
	Destination    string    `json:"destination"`
	Components     []string  `json:"components"`
	Objects        int       `json:"objects"`
	Bytes          int64     `json:"bytes"`
}

func (j *Job) logf(format string, args ...any) {
	if j.Log != nil {
		j.Log(format, args...)
	}
}

// InstallationID reads the recorded installation's id.
func InstallationID(ctx context.Context, db DB) (string, error) {
	var id *string
	if err := db.QueryRow(ctx, `SELECT install.status() -> 'installation' ->> 'installation_id'`).Scan(&id); err != nil {
		return "", fmt.Errorf("backuprun: reading the installation: %w", err)
	}
	if id == nil || *id == "" {
		return "", errors.New("backuprun: no installation is recorded")
	}
	return *id, nil
}

// PublicPEM is a signing key's public half in PEM.
func PublicPEM(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// recordKey records the signing key's public half (install.backup_key).
func recordKey(ctx context.Context, db DB, signer *ecdsa.PrivateKey) error {
	id, err := backup.SigningKeyID(&signer.PublicKey)
	if err != nil {
		return err
	}
	p, err := PublicPEM(&signer.PublicKey)
	if err != nil {
		return err
	}
	_, err = db.Exec(ctx, `SELECT install.record_backup_key($1, $2)`, id, p)
	return err
}

// begin records a running set; the returned function records its end.
func begin(ctx context.Context, db DB, setID, purpose, origin, dest, release, actor string) (func(*backup.Written, error) error, error) {
	if _, err := db.Exec(ctx, `SELECT install.begin_backup($1, $2, $3, $4, $5, $6)`, setID, purpose, origin, dest, release, actor); err != nil {
		return nil, fmt.Errorf("backuprun: recording the set: %w", err)
	}
	return func(w *backup.Written, failed error) error {
		// Record the end even when the caller's context is done.
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if failed != nil {
			if _, err := db.Exec(c, `SELECT install.fail_backup($1, $2)`, setID, failed.Error()); err != nil {
				return errors.Join(failed, fmt.Errorf("backuprun: recording the failure: %w", err))
			}
			return failed
		}
		type comp struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		}
		var cs []comp
		for _, c := range w.Manifest.Components {
			cs = append(cs, comp{c.Name, c.Kind})
		}
		b, err := json.Marshal(cs)
		if err != nil {
			return err
		}
		if _, err := db.Exec(c, `SELECT install.finish_backup($1, $2, $3, $4)`, setID, w.Manifest.Time, string(b), w.Digest); err != nil {
			return fmt.Errorf("backuprun: recording the verified set: %w", err)
		}
		return nil
	}, nil
}

// Run writes a data set at T and verifies it (Finish reads it back).
func Run(ctx context.Context, j Job) (*Result, error) {
	switch {
	case j.DB == nil || j.Destination == nil:
		return nil, errors.New("backuprun: a database and a destination are required")
	case (j.PG == nil) != (j.BaseBackup == nil):
		return nil, errors.New("backuprun: the bundled database needs both its destination and its base backup")
	case j.Signer == nil:
		return nil, errors.New("backuprun: no signing key")
	}
	if j.Origin == "" {
		j.Origin = OriginManual
	}
	inst, err := InstallationID(ctx, j.DB)
	if err != nil {
		return nil, err
	}
	if err := recordKey(ctx, j.DB, j.Signer); err != nil {
		return nil, err
	}
	setID := uuid.NewString()
	end, err := begin(ctx, j.DB, setID, backup.PurposeData, j.Origin, j.Destination.Label(), j.Release, j.Actor)
	if err != nil {
		return nil, err
	}
	w, res, err := j.write(ctx, inst, setID)
	if err := end(w, err); err != nil {
		return nil, err
	}
	return res, nil
}

func (j *Job) write(ctx context.Context, inst, setID string) (*backup.Written, *Result, error) {
	trust := backup.Trust{SigningKey: &j.Signer.PublicKey, WrappingKey: j.BackupKey, InstallationID: inst, Purpose: backup.PurposeData}
	// T: the end of this run's base backup, or now for a brought database.
	var idx *pgbackup.Index
	var t time.Time
	if j.BaseBackup != nil {
		j.logf("base backup of the bundled database")
		base, err := j.BaseBackup(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("backuprun: the base backup: %w", err)
		}
		j.logf("base backup %s written; verifying it and its WAL", base)
		if idx, err = pgbackup.BuildIndex(ctx, j.PG, trust, base); err != nil {
			return nil, nil, err
		}
		t = idx.TargetTime
	} else {
		if err := j.DB.QueryRow(ctx, `SELECT now()`).Scan(&t); err != nil {
			return nil, nil, err
		}
		t = t.UTC()
	}
	var forbid [][]byte
	if len(j.EscrowKey) > 0 {
		forbid = append(forbid, j.EscrowKey)
	}
	w, err := backup.NewWriter(backup.Options{Destination: j.Destination, WrappingKey: j.BackupKey, Signer: j.Signer, Purpose: backup.PurposeData,
		InstallationID: inst, Time: t, Release: j.Release, Forbid: forbid, SetID: setID, Now: j.Now})
	if err != nil {
		return nil, nil, err
	}
	res := &Result{SetID: setID, Purpose: backup.PurposeData, PointInTime: t, Destination: j.Destination.Label()}

	if err := j.postgres(ctx, w, idx, trust, t); err != nil {
		return nil, nil, err
	}
	for _, s := range j.Stores {
		n, b, err := copyStore(ctx, w, s, t)
		if err != nil {
			return nil, nil, err
		}
		j.logf("%s: %d object versions up to T", s.Name, n)
		res.Objects += n
		res.Bytes += b
	}
	if err := j.configuration(ctx, w); err != nil {
		return nil, nil, err
	}
	written, err := w.Finish(ctx)
	if err != nil {
		return nil, nil, err
	}
	res.ManifestDigest = written.Digest
	for _, c := range written.Manifest.Components {
		res.Components = append(res.Components, c.Name)
	}
	return written, res, nil
}

// postgres adds the database's component(s).
func (j *Job) postgres(ctx context.Context, w *backup.Writer, idx *pgbackup.Index, trust backup.Trust, t time.Time) error {
	if idx == nil {
		return w.AddFrom(ctx, backup.ComponentSpec{Name: ComponentPostgres, Kind: KindExternal,
			Attributes: map[string]string{"point_in_time": t.Format(time.RFC3339Nano)}}, strings.NewReader(""))
	}
	b, err := idx.Encode()
	if err != nil {
		return err
	}
	attrs := map[string]string{"target_time": idx.TargetTime.Format(time.RFC3339Nano), "target_lsn": idx.TargetLSN,
		"timeline": fmt.Sprint(idx.Timeline), "base_set_id": idx.Base.SetID, "embedded": fmt.Sprint(j.Embed)}
	if err := w.AddFrom(ctx, backup.ComponentSpec{Name: ComponentPostgres, Kind: pgbackup.KindIndex, Attributes: attrs}, strings.NewReader(string(b))); err != nil {
		return err
	}
	if !j.Embed {
		return nil
	}
	cp := func(ref pgbackup.SetRef, from, name, kind string) error {
		tt := trust
		tt.ManifestDigest = ref.ManifestDigest
		s, err := backup.Open(ctx, j.PG, ref.SetID, tt)
		if err != nil {
			return err
		}
		_, c, ok := s.Manifest().Component(from)
		if !ok {
			return fmt.Errorf("backuprun: set %s has no %s", ref.SetID, from)
		}
		a := map[string]string{"source_set_id": ref.SetID, "source_digest": ref.ManifestDigest}
		for k, v := range c.Attributes {
			a[k] = v
		}
		r, err := s.Component(ctx, from)
		if err != nil {
			return err
		}
		defer func() { _ = r.Close() }()
		return w.AddFrom(ctx, backup.ComponentSpec{Name: name, Kind: kind, Attributes: a}, r)
	}
	if err := cp(idx.Base, pgbackup.ComponentBase, pgbackup.ComponentBase, pgbackup.KindBase); err != nil {
		return err
	}
	for _, r := range idx.WAL {
		if err := cp(r, pgbackup.ComponentWAL, pgbackup.ComponentWAL+"/"+strings.ToLower(r.File), pgbackup.KindWAL); err != nil {
			return err
		}
	}
	return nil
}

// copyStore copies every version written up to T, in key then time
// order, listing each with its digest, retention and hold.
func copyStore(ctx context.Context, w *backup.Writer, s Store, t time.Time) (int, int64, error) {
	all, err := s.Store.List(ctx, "")
	if err != nil {
		return 0, 0, err
	}
	var vs []objstore.Object
	for _, o := range all {
		if !o.LastModified.After(t) {
			vs = append(vs, o)
		}
	}
	slices.SortFunc(vs, func(a, b objstore.Object) int {
		if c := strings.Compare(a.Key, b.Key); c != 0 {
			return c
		}
		if c := a.LastModified.Compare(b.LastModified); c != 0 {
			return c
		}
		return strings.Compare(a.VersionID, b.VersionID)
	})
	name := "objects/" + s.Name
	cw, err := w.Add(ctx, backup.ComponentSpec{Name: name, Kind: KindObjects, Attributes: map[string]string{"store": s.Name}})
	if err != nil {
		return 0, 0, err
	}
	var objs []backup.StoredObject
	var off int64
	for _, o := range vs {
		so, err := copyObject(ctx, cw, s, o, off)
		if err != nil {
			_ = cw.Close()
			return 0, 0, err
		}
		objs = append(objs, so)
		off += so.Size
	}
	if err := cw.Close(); err != nil {
		return 0, 0, err
	}
	return len(objs), off, w.SetObjects(name, objs)
}

func copyObject(ctx context.Context, cw io.Writer, s Store, o objstore.Object, off int64) (backup.StoredObject, error) {
	so := backup.StoredObject{Store: s.Name, Key: o.Key, VersionID: o.VersionID, Offset: off}
	until, err := s.Store.RetainedUntil(ctx, o.Version)
	if err != nil {
		return so, err
	}
	if !until.IsZero() {
		u := until.UTC()
		so.RetainUntil = &u
	}
	if so.LegalHold, err = s.Store.LegalHold(ctx, o.Version); err != nil {
		return so, err
	}
	r, err := s.Store.Open(ctx, o.Version)
	if err != nil {
		return so, err
	}
	defer func() { _ = r.Close() }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(cw, h), r)
	if err != nil {
		return so, fmt.Errorf("backuprun: copying %s/%s (%s): %w", s.Name, o.Key, o.VersionID, err)
	}
	if n != o.Size {
		return so, fmt.Errorf("backuprun: %s/%s (%s) holds %d bytes, listed %d", s.Name, o.Key, o.VersionID, n, o.Size)
	}
	so.Size, so.SHA256 = n, hex.EncodeToString(h.Sum(nil))
	return so, nil
}

// configuration adds the installation's configuration.
func (j *Job) configuration(ctx context.Context, w *backup.Writer) error {
	var raw []byte
	if err := j.DB.QueryRow(ctx, `SELECT install.backup_configuration()`).Scan(&raw); err != nil {
		return fmt.Errorf("backuprun: reading the configuration: %w", err)
	}
	var cfg struct {
		Status  json.RawMessage `json:"status"`
		License json.RawMessage `json:"license"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	files := map[string][]byte{"install": cfg.Status}
	if len(cfg.License) > 0 && string(cfg.License) != "null" {
		files["license"] = cfg.License
	}
	for k, v := range j.Files {
		if _, ok := files[k]; ok {
			return fmt.Errorf("backuprun: configuration %q is the database's", k)
		}
		files[k] = v
	}
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, n := range names {
		if err := w.AddFrom(ctx, backup.ComponentSpec{Name: "configuration/" + n, Kind: KindConfiguration}, strings.NewReader(string(files[n]))); err != nil {
			return err
		}
	}
	return nil
}
