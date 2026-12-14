// Package restorerun is fairctl restore (F-014 T-26; AC-37, AC-38, AC-40;
// design §3.11, §3.12; ADR-022): the same installation restored to a
// backup set's point in time T on a new cluster, closed until verified.
//
//   - Open verifies before anything is changed: the key snapshot (purpose
//     keys, under the key-escrow key) and the data set (under the backup
//     key the snapshot holds), both signed by the trusted backup signing
//     key, both the installation's (the licence's identifier), every chunk
//     read back and authenticated, and the PostgreSQL sets the data set
//     pins.
//   - The key store's entries are written back (Secrets.Restore) before the
//     credentials step, which keeps them and generates only what the
//     snapshot never holds (the key-escrow key comes from the
//     administrator; a new backup signing key is generated).
//   - The bundled PostgreSQL: the base backup and the WAL to T are staged in
//     the new backup bucket under the restored installation's keys
//     (pgbackup.StageBase, StageWAL), and the Cluster bootstraps by recovery
//     from them to T's position, exclusive (RecoveryCluster). A brought
//     database is restored to T by its administrator (the set records T).
//   - Row counts (CheckRowCounts) right after recovery, before anything
//     writes; then install.begin_restore closes the installation.
//   - Objects are re-put with their recorded retention (never shorter) and
//     legal holds (PutObjects); the stores' new version ids replace the
//     recorded ones (audit.restore_versions, report.restore_versions).
//   - The audit trail's gap, when write-once copies after the restored head
//     exist (audit.RestoreGap).
//   - Verify: amcheck, the row counts, posture.mac_mismatches() empty, the
//     audit trail's full verification, every referenced object present
//     with its digest; Record opens the installation only when all pass.
//
// Nothing here prints or records a credential: reports name entries,
// objects and checks.
package restorerun

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rformer/fair-app/internal/backup"
	"github.com/rformer/fair-app/internal/backuprun"
	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/objstore"
	"github.com/rformer/fair-app/internal/pgbackup"
)

// DB is app_migrator's connection.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Sources are what a restore reads and trusts.
type Sources struct {
	// Keys holds the key snapshot KeySetID, wrapped under EscrowKey.
	Keys      backup.Destination
	KeySetID  string
	EscrowKey []byte
	// Data holds the data set DataSetID; PG the PostgreSQL sets of a data
	// set written to the backup bucket (not embedded).
	Data      backup.Destination
	DataSetID string
	PG        backup.Destination
	// SigningKey is the backup signing key's public half, held by the
	// administrator apart from the backups (printed by fairctl backup
	// keys): the trust anchor of both sets.
	SigningKey *ecdsa.PublicKey
	// InstallationID is the licence's: a set of another installation is
	// refused.
	InstallationID string
	// Release is the package's: the set must have been written by it.
	Release string
}

// Opened are the verified sets.
type Opened struct {
	Keys, Data *backup.Set
	Secrets    []backuprun.Secret
	// BackupKey wraps the data sets' keys (the snapshot's).
	BackupKey []byte
	// PointInTime is T.
	PointInTime time.Time
	// Index is the bundled database's PostgreSQL index (nil for a brought
	// database).
	Index    *pgbackup.Index
	Embedded bool
	// Configuration are the set's configuration files (name: content).
	Configuration map[string][]byte

	signingKey *ecdsa.PublicKey
}

// Components are the data set's component names (install.begin_restore).
func (o *Opened) Components() []string {
	var out []string
	for _, c := range o.Data.Manifest().Components {
		out = append(out, c.Name)
	}
	return out
}

// backupKeyEntries are where the snapshot holds the backup key.
var backupKeyEntries = []string{credentials.NSPlatform + "/fair-backup-key", "openbao/fair/backup/key"}

// Open verifies the snapshot and the data set.
func Open(ctx context.Context, s Sources) (*Opened, error) {
	switch {
	case s.Keys == nil || s.Data == nil || s.SigningKey == nil:
		return nil, errors.New("restorerun: the key snapshot, the data set and the trusted signing key are required")
	case s.InstallationID == "":
		return nil, errors.New("restorerun: the installation's identifier is required (the licence's)")
	}
	o := &Opened{Configuration: map[string][]byte{}, signingKey: s.SigningKey}
	kt := backup.Trust{SigningKey: s.SigningKey, WrappingKey: s.EscrowKey, InstallationID: s.InstallationID, Purpose: backup.PurposeKeys}
	ks, err := backup.Open(ctx, s.Keys, s.KeySetID, kt)
	if err != nil {
		return nil, fmt.Errorf("restorerun: the key snapshot %s: %w", s.KeySetID, err)
	}
	if _, err := ks.Verify(ctx); err != nil {
		return nil, fmt.Errorf("restorerun: the key snapshot %s: %w", s.KeySetID, err)
	}
	o.Keys = ks
	for _, c := range ks.Manifest().Components {
		switch c.Kind {
		case backuprun.KindSecret:
			b, err := readAll(ctx, ks, c.Name, 16<<20)
			if err != nil {
				return nil, err
			}
			var sec backuprun.Secret
			if err := json.Unmarshal(b, &sec); err != nil || sec.Namespace != c.Attributes["namespace"] || sec.Name != c.Attributes["name"] {
				return nil, fmt.Errorf("restorerun: the key snapshot's %s is not the entry it names", c.Name)
			}
			o.Secrets = append(o.Secrets, sec)
			if slices.Contains(backupKeyEntries, sec.Namespace+"/"+sec.Name) && len(sec.Data["backup.key"]) > 0 {
				if o.BackupKey, err = backup.ParseKey(sec.Data["backup.key"]); err != nil {
					return nil, fmt.Errorf("restorerun: the snapshot's backup key: %w", err)
				}
			}
		case backuprun.KindPublicKey:
			b, err := readAll(ctx, ks, c.Name, 1<<16)
			if err != nil {
				return nil, err
			}
			pub, err := backup.ParsePublicKey(b)
			if err != nil || !pub.Equal(s.SigningKey) {
				return nil, errors.New("restorerun: the key snapshot names another signing key than the trusted one")
			}
		case backuprun.KindRaft:
			return nil, errors.New("restorerun: the key snapshot holds an OpenBao raft snapshot, which this build does not restore")
		}
	}
	if o.BackupKey == nil {
		return nil, errors.New("restorerun: the key snapshot holds no backup key")
	}

	dt := backup.Trust{SigningKey: s.SigningKey, WrappingKey: o.BackupKey, InstallationID: s.InstallationID, Purpose: backup.PurposeData}
	ds, err := backup.Open(ctx, s.Data, s.DataSetID, dt)
	if err != nil {
		return nil, fmt.Errorf("restorerun: the data set %s: %w", s.DataSetID, err)
	}
	m := ds.Manifest()
	if s.Release != "" && m.Release != s.Release {
		return nil, fmt.Errorf("restorerun: the data set was written by release %s; restore it with that release's package (this is %s)", m.Release, s.Release)
	}
	if _, err := ds.Verify(ctx); err != nil {
		return nil, fmt.Errorf("restorerun: the data set %s: %w", s.DataSetID, err)
	}
	o.Data, o.PointInTime = ds, m.Time.UTC()
	_, pc, ok := m.Component(backuprun.ComponentPostgres)
	if !ok {
		return nil, errors.New("restorerun: the data set has no postgres component")
	}
	if pc.Kind == pgbackup.KindIndex {
		b, err := readAll(ctx, ds, backuprun.ComponentPostgres, 64<<20)
		if err != nil {
			return nil, err
		}
		if o.Index, err = pgbackup.DecodeIndex(b); err != nil {
			return nil, err
		}
		if !o.Index.TargetTime.Equal(o.PointInTime) {
			return nil, errors.New("restorerun: the PostgreSQL index is not at the set's T")
		}
		o.Embedded = pc.Attributes["embedded"] == "true"
		if !o.Embedded {
			if s.PG == nil {
				return nil, errors.New("restorerun: the set's PostgreSQL backups are in the backup bucket, which is required")
			}
			if err := pgbackup.VerifyIndex(ctx, s.PG, dt, o.Index); err != nil {
				return nil, err
			}
		}
	}
	for _, c := range m.Components {
		if c.Kind == backuprun.KindConfiguration {
			b, err := readAll(ctx, ds, c.Name, 16<<20)
			if err != nil {
				return nil, err
			}
			o.Configuration[strings.TrimPrefix(c.Name, "configuration/")] = b
		}
	}
	return o, nil
}

func readAll(ctx context.Context, s *backup.Set, name string, limit int64) ([]byte, error) {
	r, err := s.Component(ctx, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("restorerun: %s: %w", name, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("restorerun: %s is too large", name)
	}
	return b, nil
}

// LocationOf is where a snapshot entry goes: an OpenBao path (namespace
// "openbao") or a Kubernetes Secret.
func LocationOf(s backuprun.Secret) credentials.Location {
	if s.Namespace == "openbao" {
		return credentials.Location{Store: credentials.StoreOpenBao, Path: s.Name}
	}
	return credentials.Location{Store: credentials.StoreSecret, Namespace: s.Namespace, Name: s.Name}
}

// WriteSecrets writes the snapshot's entries (and the key-escrow key the
// administrator holds, its file as given) that go to the given store
// (credentials.StoreSecret or StoreOpenBao) before the credentials plan is
// delivered, which keeps them; it returns the entries written and those
// already there.
func (o *Opened) WriteSecrets(ctx context.Context, st credentials.Stores, store string, escrow []credentials.Location, escrowFile []byte) (created, kept int, err error) {
	write := func(l credentials.Location, data map[string][]byte) error {
		if l.Store != store {
			return nil
		}
		c, err := st.Restore(ctx, l, data)
		if err != nil {
			return err
		}
		if c {
			created++
		} else {
			kept++
		}
		return nil
	}
	for _, s := range o.Secrets {
		if err := write(LocationOf(s), s.Data); err != nil {
			return created, kept, err
		}
	}
	for _, l := range escrow {
		if err := write(l, map[string][]byte{"key-escrow.key": escrowFile}); err != nil {
			return created, kept, err
		}
	}
	return created, kept, nil
}

// --- PostgreSQL ----------------------------------------------------------------

// Staged are the recovery source's parameters.
type Staged struct {
	Params    pgbackup.RecoveryParameters
	TargetLSN string
	WAL       int
}

// StagePostgres writes the base backup and the WAL to T into the new
// installation's backup bucket under its keys (k: the restored backup key
// and the new signing key).
func (o *Opened) StagePostgres(ctx context.Context, pg, to backup.Destination, k *pgbackup.Keys, inst, restoreID, release string, now time.Time) (*Staged, error) {
	if o.Index == nil {
		return nil, errors.New("restorerun: the set holds no bundled PostgreSQL backup")
	}
	open := func(ref pgbackup.SetRef, embedded string) (io.ReadCloser, map[string]string, error) {
		if o.Embedded {
			_, c, ok := o.Data.Manifest().Component(embedded)
			if !ok || c.Attributes["source_set_id"] != ref.SetID || c.Attributes["source_digest"] != ref.ManifestDigest {
				return nil, nil, fmt.Errorf("restorerun: the set's %s is not the pinned set %s", embedded, ref.SetID)
			}
			r, err := o.Data.Component(ctx, embedded)
			return r, c.Attributes, err
		}
		t := backup.Trust{SigningKey: o.signingKey, WrappingKey: o.BackupKey, InstallationID: inst, Purpose: backup.PurposeData, ManifestDigest: ref.ManifestDigest}
		s, err := backup.Open(ctx, pg, ref.SetID, t)
		if err != nil {
			return nil, nil, err
		}
		name := pgbackup.ComponentBase
		if ref.File != "" {
			name = pgbackup.ComponentWAL
		}
		_, c, ok := s.Manifest().Component(name)
		if !ok {
			return nil, nil, fmt.Errorf("restorerun: set %s has no %s", ref.SetID, name)
		}
		r, err := s.Component(ctx, name)
		return r, c.Attributes, err
	}
	r, attrs, err := open(o.Index.Base, pgbackup.ComponentBase)
	if err != nil {
		return nil, err
	}
	base := map[string]string{}
	for key, v := range attrs {
		if key != "source_set_id" && key != "source_digest" {
			base[key] = v
		}
	}
	id, digest, err := pgbackup.StageBase(ctx, to, k, inst, release, base, r, now)
	_ = r.Close()
	if err != nil {
		return nil, fmt.Errorf("restorerun: staging the base backup: %w", err)
	}
	st := &Staged{Params: pgbackup.RecoveryParameters{InstallationID: inst, BaseSetID: id, BaseDigest: digest, RestoreID: restoreID},
		TargetLSN: o.Index.TargetLSN}
	for _, w := range o.Index.WAL {
		r, _, err := open(w, pgbackup.ComponentWAL+"/"+strings.ToLower(w.File))
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(r, 1<<30))
		_ = r.Close()
		if err != nil {
			return nil, err
		}
		if _, err := pgbackup.StageWAL(ctx, to, k, inst, restoreID, release, w.File, b, now); err != nil {
			return nil, fmt.Errorf("restorerun: staging WAL %s: %w", w.File, err)
		}
		st.WAL++
	}
	return st, nil
}

// RecoverySource is the external cluster's name in a restored Cluster.
const RecoverySource = "fair-backup"

// RecoveryCluster turns the release's Cluster into the restored one: it
// bootstraps by recovery from the staged backup to T's position,
// exclusive, as the same database and owner.
func RecoveryCluster(cluster map[string]any, s *Staged) error {
	spec, _ := cluster["spec"].(map[string]any)
	if spec == nil {
		return errors.New("restorerun: the Cluster has no spec")
	}
	b, _ := spec["bootstrap"].(map[string]any)
	init, _ := b["initdb"].(map[string]any)
	if init == nil {
		return errors.New("restorerun: the release's Cluster does not bootstrap by initdb")
	}
	if !lsnRE.MatchString(s.TargetLSN) {
		return fmt.Errorf("restorerun: %q is not a WAL position", s.TargetLSN)
	}
	spec["bootstrap"] = map[string]any{"recovery": map[string]any{
		"source": RecoverySource, "database": init["database"], "owner": init["owner"],
		"recoveryTarget": map[string]any{"targetLSN": s.TargetLSN, "exclusive": true},
	}}
	spec["externalClusters"] = []any{map[string]any{"name": RecoverySource, "plugin": map[string]any{
		"name": pgbackup.PluginName,
		"parameters": map[string]any{
			pgbackup.ParamInstallationID: s.Params.InstallationID, pgbackup.ParamBaseSetID: s.Params.BaseSetID,
			pgbackup.ParamBaseDigest: s.Params.BaseDigest, pgbackup.ParamRestoreID: s.Params.RestoreID,
		},
	}}}
	return nil
}

var lsnRE = regexp.MustCompile(`^[0-9A-F]{1,8}/[0-9A-F]{1,8}$`)

// --- checks --------------------------------------------------------------------

// Check is one verification's outcome.
type Check struct {
	Name     string   `json:"name"`
	OK       bool     `json:"ok"`
	Detail   string   `json:"detail"`
	Failures []string `json:"failures,omitempty"`
}

// maxFailures bounds the failures a check lists.
const maxFailures = 20

func (c *Check) fail(f string) {
	c.OK = false
	if len(c.Failures) < maxFailures {
		c.Failures = append(c.Failures, f)
	}
}

// CheckRowCounts compares every table's rows with the counts at T (run
// right after recovery, before anything writes).
func CheckRowCounts(ctx context.Context, q pgbackup.Querier, want map[string]int64) Check {
	c := Check{Name: "row_counts", OK: true}
	if len(want) == 0 {
		c.OK, c.Detail = false, "the set records no row counts (a backup from before F-014 T-26); take a new backup"
		return c
	}
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	slices.Sort(names)
	have, err := pgbackup.Tables(ctx, q)
	if err != nil {
		c.OK, c.Detail = false, "listing the tables: "+err.Error()
		return c
	}
	for _, n := range names {
		if !slices.Contains(have, n) {
			c.fail(n + ": missing")
		}
	}
	present := slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !slices.Contains(have, n) })
	got, err := pgbackup.CountRows(ctx, q, present)
	if err != nil {
		c.OK, c.Detail = false, err.Error()
		return c
	}
	for _, n := range present {
		if got[n] != want[n] {
			c.fail(fmt.Sprintf("%s: %d rows, %d at T", n, got[n], want[n]))
		}
	}
	c.Detail = fmt.Sprintf("%d tables compared with their counts at T", len(names))
	return c
}

// Amcheck checks every valid B-tree index with amcheck's bt_index_check,
// installing the extension in its own schema for the check and removing it
// after (q: the database administrator's connection).
func Amcheck(ctx context.Context, q pgbackup.Querier) Check {
	c := Check{Name: "amcheck", OK: true}
	if _, err := q.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS fair_restore_check; CREATE EXTENSION IF NOT EXISTS amcheck SCHEMA fair_restore_check"); err != nil {
		c.OK, c.Detail = false, "amcheck is not available: "+err.Error()
		return c
	}
	defer func() {
		_, _ = q.Exec(context.WithoutCancel(ctx), "DROP EXTENSION IF EXISTS amcheck; DROP SCHEMA IF EXISTS fair_restore_check")
	}()
	rows, err := q.Query(ctx, `SELECT i.indexrelid::regclass::text, i.indexrelid FROM pg_index i
		JOIN pg_class ic ON ic.oid = i.indexrelid JOIN pg_am a ON a.oid = ic.relam
		WHERE a.amname = 'btree' AND ic.relkind = 'i' AND i.indisvalid AND i.indisready AND ic.relpersistence = 'p' ORDER BY 1`)
	if err != nil {
		c.OK, c.Detail = false, err.Error()
		return c
	}
	type ix struct {
		name string
		oid  uint32
	}
	var ixs []ix
	for rows.Next() {
		var x ix
		if err := rows.Scan(&x.name, &x.oid); err != nil {
			rows.Close()
			c.OK, c.Detail = false, err.Error()
			return c
		}
		ixs = append(ixs, x)
	}
	rows.Close()
	for _, x := range ixs {
		if _, err := q.Exec(ctx, "SELECT fair_restore_check.bt_index_check($1::oid)", x.oid); err != nil {
			c.fail(x.name + ": " + err.Error())
		}
	}
	c.Detail = fmt.Sprintf("%d B-tree indexes checked (bt_index_check)", len(ixs))
	return c
}

// CheckMACs reads posture.mac_mismatches() (as app_migrator): none may be
// returned.
func CheckMACs(ctx context.Context, db DB) Check {
	c := Check{Name: "row_macs", OK: true}
	rows, err := db.Query(ctx, "SELECT key, coalesce(bu_id::text, '') FROM posture.mac_mismatches()")
	if err != nil {
		c.OK, c.Detail = false, err.Error()
		return c
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var k, bu string
		if err := rows.Scan(&k, &bu); err != nil {
			c.OK, c.Detail = false, err.Error()
			return c
		}
		n++
		if bu != "" {
			k += " (business unit " + bu + ")"
		}
		c.fail(k)
	}
	if err := rows.Err(); err != nil {
		c.OK, c.Detail = false, err.Error()
		return c
	}
	c.Detail = fmt.Sprintf("%d posture rows whose MAC does not verify", n)
	return c
}

// ObjectReader reads a store's versions (objstore.Store).
type ObjectReader interface {
	List(ctx context.Context, prefix string) ([]objstore.Object, error)
	Digest(ctx context.Context, v objstore.Version) ([32]byte, error)
}

// Reference is one stored object the database references.
type Reference struct {
	Store, Key, VersionID, SHA256 string
}

// References lists what the database references (as app_migrator).
func References(ctx context.Context, db DB) ([]Reference, error) {
	var out []Reference
	for _, q := range []string{"SELECT store, object_key, coalesce(version_id, ''), coalesce(sha256, '') FROM audit.restore_references()",
		"SELECT store, object_key, coalesce(version_id, ''), coalesce(sha256, '') FROM report.restore_references()"} {
		rows, err := db.Query(ctx, q)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var r Reference
			if err := rows.Scan(&r.Store, &r.Key, &r.VersionID, &r.SHA256); err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// CheckObjects checks that every referenced object is present, with its
// recorded digest (a write-once copy, referenced by key, has a version).
func CheckObjects(ctx context.Context, db DB, stores map[string]ObjectReader) Check {
	c := Check{Name: "objects", OK: true}
	refs, err := References(ctx, db)
	if err != nil {
		c.OK, c.Detail = false, err.Error()
		return c
	}
	for _, r := range refs {
		s := stores[r.Store]
		if s == nil {
			c.fail(r.Store + "/" + r.Key + ": the store is not reachable")
			continue
		}
		if r.VersionID == "" {
			vs, err := s.List(ctx, r.Key)
			if err != nil || !slices.ContainsFunc(vs, func(o objstore.Object) bool { return o.Key == r.Key }) {
				c.fail(r.Store + "/" + r.Key + ": missing")
			}
			continue
		}
		d, err := s.Digest(ctx, objstore.Version{Key: r.Key, VersionID: r.VersionID})
		if err != nil {
			c.fail(r.Store + "/" + r.Key + " (" + r.VersionID + "): missing")
			continue
		}
		if hex.EncodeToString(d[:]) != r.SHA256 {
			c.fail(r.Store + "/" + r.Key + " (" + r.VersionID + "): its digest is not the recorded one")
		}
	}
	c.Detail = fmt.Sprintf("%d referenced objects checked", len(refs))
	return c
}

// --- objects -------------------------------------------------------------------

// ObjectTarget is a store objects are re-put into (objstore.Store).
type ObjectTarget interface {
	ObjectReader
	PutStream(ctx context.Context, key string, r io.Reader, size int64, retainUntil time.Time) (objstore.Version, error)
	SetLegalHold(ctx context.Context, v objstore.Version, on bool) error
	RetainedUntil(ctx context.Context, v objstore.Version) (time.Time, error)
	LegalHold(ctx context.Context, v objstore.Version) (bool, error)
}

// Mapping is a re-put object's recorded and new version.
type Mapping struct {
	Key  string `json:"key"`
	From string `json:"from"`
	To   string `json:"to"`
}

// PutResult is what PutObjects did for one store.
type PutResult struct {
	Store     string
	Put, Kept int
	Holds     int
	Mappings  []Mapping
}

// PutObjects re-puts a store's objects as the set lists them: a version
// already there with the same id, or another of the same key with the same
// content, retained at least as long and held when the set's was, is kept;
// otherwise a new version is put with the recorded retain-until (a date
// already past is not locked again) and legal hold. AC-37: nothing is
// retained less long or released.
func (o *Opened) PutObjects(ctx context.Context, store string, to ObjectTarget, now time.Time) (*PutResult, error) {
	name := "objects/" + store
	_, comp, ok := o.Data.Manifest().Component(name)
	if !ok {
		return nil, fmt.Errorf("restorerun: the set has no %s", name)
	}
	res := &PutResult{Store: store}
	existing, err := to.List(ctx, "")
	if err != nil {
		return nil, err
	}
	r, err := o.Data.Component(ctx, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	var off int64
	for _, so := range comp.Objects {
		if so.Offset != off {
			return nil, fmt.Errorf("restorerun: %s lists %s at %d, not %d", name, so.Key, so.Offset, off)
		}
		off += so.Size
		v, kept, err := keep(ctx, to, existing, so, now)
		if err != nil {
			return nil, err
		}
		if kept {
			if _, err := io.CopyN(io.Discard, r, so.Size); err != nil {
				return nil, err
			}
			res.Kept++
		} else {
			var until time.Time
			if so.RetainUntil != nil && so.RetainUntil.After(now) {
				until = *so.RetainUntil
			}
			h := sha256.New()
			nv, err := to.PutStream(ctx, so.Key, io.TeeReader(io.LimitReader(r, so.Size), h), so.Size, until)
			if err != nil {
				return nil, fmt.Errorf("restorerun: re-putting %s/%s: %w", store, so.Key, err)
			}
			if hex.EncodeToString(h.Sum(nil)) != so.SHA256 {
				return nil, fmt.Errorf("restorerun: %s/%s does not have its recorded digest", store, so.Key)
			}
			v = nv
			res.Put++
		}
		if so.LegalHold {
			on, err := to.LegalHold(ctx, v)
			if err != nil {
				return nil, err
			}
			if !on {
				if err := to.SetLegalHold(ctx, v, true); err != nil {
					return nil, err
				}
				res.Holds++
			}
		}
		if v.VersionID != so.VersionID {
			res.Mappings = append(res.Mappings, Mapping{Key: so.Key, From: so.VersionID, To: v.VersionID})
		}
	}
	return res, nil
}

// keep finds a version that may stand for the set's: the same id, or
// another of the same key and content, with a retention no shorter.
func keep(ctx context.Context, to ObjectTarget, existing []objstore.Object, so backup.StoredObject, now time.Time) (objstore.Version, bool, error) {
	cands := slices.DeleteFunc(slices.Clone(existing), func(e objstore.Object) bool { return e.Key != so.Key || e.Size != so.Size })
	slices.SortStableFunc(cands, func(a, b objstore.Object) int {
		if a.VersionID == so.VersionID {
			return -1
		}
		if b.VersionID == so.VersionID {
			return 1
		}
		return 0
	})
	for _, e := range cands {
		d, err := to.Digest(ctx, e.Version)
		if err != nil {
			return objstore.Version{}, false, err
		}
		if hex.EncodeToString(d[:]) != so.SHA256 {
			continue
		}
		if so.RetainUntil != nil && so.RetainUntil.After(now) {
			u, err := to.RetainedUntil(ctx, e.Version)
			if err != nil {
				return objstore.Version{}, false, err
			}
			if u.Before(*so.RetainUntil) {
				continue
			}
		}
		return e.Version, true, nil
	}
	return objstore.Version{}, false, nil
}

// MapVersions records the new version ids in the database: the audit
// store's through audit.restore_versions, the report store's through
// report.restore_versions (only while restoring; audited).
func MapVersions(ctx context.Context, db DB, restoreID, operator string, r *PutResult) (int, error) {
	var fn string
	switch r.Store {
	case "audit-store":
		fn = "audit.restore_versions"
	case "report-store":
		fn = "report.restore_versions"
	default:
		return 0, nil // the write-once copies are referenced by key
	}
	if len(r.Mappings) == 0 {
		return 0, nil
	}
	b, err := json.Marshal(r.Mappings)
	if err != nil {
		return 0, err
	}
	var n int
	if err := db.QueryRow(ctx, "SELECT "+fn+"($1, $2, $3)", restoreID, b, operator).Scan(&n); err != nil { // #nosec G202 -- one of two function names
		return 0, fmt.Errorf("restorerun: %s: %w", fn, err)
	}
	return n, nil
}

// --- records -------------------------------------------------------------------

// Begin records the restore and closes the installation
// (install.begin_restore): "started", or "resumed" for the same restore.
func (o *Opened) Begin(ctx context.Context, db DB, restoreID, keySetID string, targetLSN string, newCluster bool, release, operator string) (string, error) {
	comps, err := json.Marshal(o.Components())
	if err != nil {
		return "", err
	}
	var lsn *string
	if targetLSN != "" {
		lsn = &targetLSN
	}
	var out string
	err = db.QueryRow(ctx, "SELECT install.begin_restore($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)", restoreID, o.Data.Manifest().SetID,
		keySetID, o.Data.Digest(), o.PointInTime, comps, o.PointInTime, lsn, newCluster, release, operator).Scan(&out)
	if err != nil {
		return "", fmt.Errorf("restorerun: recording the restore: %w", err)
	}
	return out, nil
}

// ReportFormat is a verification report's format.
const ReportFormat = "fair.restore-verification.v1"

// Report is one verification (install.restore_check's report).
type Report struct {
	Format    string    `json:"format"`
	RestoreID string    `json:"restore_id"`
	OK        bool      `json:"ok"`
	CheckedAt time.Time `json:"checked_at"`
	Checks    []Check   `json:"checks"`
}

// NewReport assembles checks: OK when every one passed.
func NewReport(restoreID string, now time.Time, checks ...Check) *Report {
	r := &Report{Format: ReportFormat, RestoreID: restoreID, OK: len(checks) > 0, CheckedAt: now.UTC(), Checks: checks}
	for _, c := range checks {
		r.OK = r.OK && c.OK
	}
	return r
}

// Record records the report (install.record_restore_check): the
// installation opens when it passed, stays closed otherwise. It returns
// the installation's state.
func Record(ctx context.Context, db DB, r *Report, operator string) (string, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	if bytes.Contains(b, []byte("PRIVATE KEY")) {
		return "", errors.New("restorerun: the report holds key material")
	}
	var state string
	if err := db.QueryRow(ctx, "SELECT install.record_restore_check($1, $2, $3, $4)", r.RestoreID, r.OK, b, operator).Scan(&state); err != nil {
		return "", fmt.Errorf("restorerun: recording the verification: %w", err)
	}
	return state, nil
}

// FirstRowCounts is the row-count check a restore recorded first (counts
// compare only before anything writes; fairctl restore verify reports that
// first outcome again).
func FirstRowCounts(ctx context.Context, db DB, restoreID string) (Check, bool, error) {
	rows, err := db.Query(ctx, "SELECT report FROM install.restore_checks($1) ORDER BY id", restoreID)
	if err != nil {
		return Check{}, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return Check{}, false, err
		}
		var r Report
		if json.Unmarshal(b, &r) != nil {
			continue
		}
		for _, c := range r.Checks {
			if c.Name == "row_counts" {
				return c, true, nil
			}
		}
	}
	return Check{}, false, rows.Err()
}

// AuditCheck is the audit trail's full verification's outcome (audit
// verify -once -full: the Verifier's full run, archives and write-once
// copies included).
func AuditCheck(ok bool, reason string, err error) Check {
	c := Check{Name: "audit", OK: ok && err == nil, Detail: "the audit trail's full verification passed"}
	switch {
	case err != nil:
		c.Detail = "the full verification did not finish: " + err.Error()
	case !ok:
		c.Detail = "the full verification failed"
		c.Failures = []string{reason}
	}
	return c
}
