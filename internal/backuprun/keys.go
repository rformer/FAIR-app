package backuprun

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/rformer/fair-app/internal/backup"
	"github.com/rformer/fair-app/internal/pgbackup"
)

// Secret is one Kubernetes Secret of the key store (or one OpenBao KV
// entry), as a key snapshot holds it.
type Secret struct {
	Namespace string            `json:"namespace"`
	Name      string            `json:"name"`
	Data      map[string][]byte `json:"data"`
}

// KeysJob is one key snapshot (purpose keys, design §3.11, AC-36): under
// the key-escrow key, to a destination apart from the data sets.
type KeysJob struct {
	DB          DB
	Destination backup.Destination
	// EscrowKey wraps the data keys; Signer signs.
	EscrowKey []byte
	Signer    *ecdsa.PrivateKey
	// Secrets are the key store's Secrets (never the key-escrow key or
	// the signing key: the writer refuses them).
	Secrets []Secret
	// Raft is OpenBao's raft snapshot (nil without OpenBao).
	Raft    io.Reader
	Release string
	Actor   string
	Origin  string
	Now     func() time.Time
}

// Keys writes a key snapshot and verifies it.
func Keys(ctx context.Context, j KeysJob) (*Result, error) {
	if j.DB == nil || j.Destination == nil || j.Signer == nil {
		return nil, errors.New("backuprun: a database, a destination and the signing key are required")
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
	end, err := begin(ctx, j.DB, setID, backup.PurposeKeys, j.Origin, j.Destination.Label(), j.Release, j.Actor)
	if err != nil {
		return nil, err
	}
	written, res, err := j.write(ctx, inst, setID)
	if err := end(written, err); err != nil {
		return nil, err
	}
	return res, nil
}

func (j *KeysJob) write(ctx context.Context, inst, setID string) (*backup.Written, *Result, error) {
	now := time.Now().UTC()
	if j.Now != nil {
		now = j.Now().UTC()
	}
	w, err := backup.NewWriter(backup.Options{Destination: j.Destination, WrappingKey: j.EscrowKey, Signer: j.Signer, Purpose: backup.PurposeKeys,
		InstallationID: inst, Time: now, Release: j.Release, SetID: setID, Now: j.Now})
	if err != nil {
		return nil, nil, err
	}
	ss := slices.Clone(j.Secrets)
	slices.SortFunc(ss, func(a, b Secret) int { return strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name) })
	for _, s := range ss {
		b, err := json.Marshal(s)
		if err != nil {
			return nil, nil, err
		}
		// An OpenBao path's slashes become dots (a component name has at
		// most four segments).
		name := "secret/" + s.Namespace + "/" + strings.ReplaceAll(s.Name, "/", ".")
		if err := w.AddFrom(ctx, backup.ComponentSpec{Name: name, Kind: KindSecret,
			Attributes: map[string]string{"namespace": s.Namespace, "name": s.Name}}, strings.NewReader(string(b))); err != nil {
			return nil, nil, fmt.Errorf("backuprun: %s: %w", name, err)
		}
	}
	// The signing key's public half, which a restore trusts before the
	// database (and its install.backup_key) is back.
	pub, err := PublicPEM(&j.Signer.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	if err := w.AddFrom(ctx, backup.ComponentSpec{Name: "backup-signing-public", Kind: KindPublicKey}, strings.NewReader(pub)); err != nil {
		return nil, nil, err
	}
	if j.Raft != nil {
		if err := w.AddFrom(ctx, backup.ComponentSpec{Name: "openbao/raft", Kind: KindRaft}, j.Raft); err != nil {
			return nil, nil, err
		}
	}
	written, err := w.Finish(ctx)
	if err != nil {
		return nil, nil, err
	}
	res := &Result{SetID: setID, Purpose: backup.PurposeKeys, PointInTime: now, ManifestDigest: written.Digest, Destination: j.Destination.Label()}
	for _, c := range written.Manifest.Components {
		res.Components = append(res.Components, c.Name)
		res.Bytes += c.Size
	}
	return written, res, nil
}

// Record is one install.backup row.
type Record struct {
	SetID          string          `json:"set_id"`
	Purpose        string          `json:"purpose"`
	Origin         string          `json:"origin"`
	Destination    string          `json:"destination"`
	Release        string          `json:"release"`
	Operator       string          `json:"operator"`
	State          string          `json:"state"`
	PointInTime    *time.Time      `json:"point_in_time,omitempty"`
	Components     json.RawMessage `json:"components,omitempty"`
	ManifestDigest *string         `json:"manifest_digest,omitempty"`
	Error          *string         `json:"error,omitempty"`
	StartedAt      time.Time       `json:"started_at"`
	FinishedAt     *time.Time      `json:"finished_at,omitempty"`
}

const recordCols = `set_id::text, purpose, origin, destination, release, operator, state, point_in_time, components, manifest_digest, error, started_at, finished_at`

func scanRecords(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}) ([]Record, error) {
	defer rows.Close()
	var out []Record
	for rows.Next() {
		var r Record
		var comps []byte
		if err := rows.Scan(&r.SetID, &r.Purpose, &r.Origin, &r.Destination, &r.Release, &r.Operator, &r.State, &r.PointInTime, &comps,
			&r.ManifestDigest, &r.Error, &r.StartedAt, &r.FinishedAt); err != nil {
			return nil, err
		}
		if len(comps) > 0 {
			r.Components = comps
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// List returns the newest n records.
func List(ctx context.Context, db DB, n int) ([]Record, error) {
	rows, err := db.Query(ctx, `SELECT `+recordCols+` FROM install.backups($1)`, n)
	if err != nil {
		return nil, err
	}
	return scanRecords(rows)
}

// Get returns one record.
func Get(ctx context.Context, db DB, setID string) (*Record, error) {
	if _, err := uuid.Parse(setID); err != nil {
		return nil, fmt.Errorf("backuprun: %q is not a set id", setID)
	}
	rows, err := db.Query(ctx, `SELECT `+recordCols+` FROM install.backup_of($1)`, setID)
	if err != nil {
		return nil, err
	}
	rs, err := scanRecords(rows)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, fmt.Errorf("backuprun: no backup set %s is recorded", setID)
	}
	return &rs[0], nil
}

// SigningKeys are the recorded signing keys' public halves by id.
func SigningKeys(ctx context.Context, db DB) (map[string]*ecdsa.PublicKey, error) {
	rows, err := db.Query(ctx, `SELECT key_id, public_key FROM install.backup_keys()`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*ecdsa.PublicKey{}
	for rows.Next() {
		var id, p string
		if err := rows.Scan(&id, &p); err != nil {
			return nil, err
		}
		pub, err := backup.ParsePublicKey([]byte(p))
		if err != nil {
			return nil, err
		}
		out[id] = pub
	}
	return out, rows.Err()
}

// Verification is a verified set.
type Verification struct {
	Record *Record        `json:"record"`
	Report *backup.Report `json:"report"`
	// PostgresSets counts the PostgreSQL sets the index pins, each
	// verified by its digest (0 when embedded or brought).
	PostgresSets int `json:"postgres_sets"`
}

// VerifyJob verifies a recorded set: the signature by the key the
// installation recorded, the manifest by its recorded digest, every chunk
// read back and authenticated, and every PostgreSQL set the index pins.
type VerifyJob struct {
	DB          DB
	Destination backup.Destination
	// WrappingKey is the backup key (data) or the key-escrow key (keys).
	WrappingKey []byte
	// PG is the plugin's destination (an index not embedded).
	PG    backup.Destination
	SetID string
}

// Verify verifies one set.
func Verify(ctx context.Context, j VerifyJob) (*Verification, error) {
	rec, err := Get(ctx, j.DB, j.SetID)
	if err != nil {
		return nil, err
	}
	if rec.State != "verified" || rec.ManifestDigest == nil {
		return nil, fmt.Errorf("backuprun: set %s is %s, not a verified set", j.SetID, rec.State)
	}
	inst, err := InstallationID(ctx, j.DB)
	if err != nil {
		return nil, err
	}
	keys, err := SigningKeys(ctx, j.DB)
	if err != nil {
		return nil, err
	}
	// The manifest names its signing key; the installation's record says
	// which public key that is.
	vs, err := j.Destination.Versions(ctx, backup.ManifestName(j.SetID))
	if err != nil {
		return nil, err
	}
	if len(vs) != 1 {
		return nil, fmt.Errorf("backuprun: set %s has %d manifests, not one", j.SetID, len(vs))
	}
	raw, err := j.Destination.Get(ctx, backup.ManifestName(j.SetID), vs[0], 1<<26)
	if err != nil {
		return nil, err
	}
	m, err := backup.DecodeManifest(raw)
	if err != nil {
		return nil, err
	}
	pub, ok := keys[m.SigningKeyID]
	if !ok {
		return nil, fmt.Errorf("backuprun: set %s is signed by key %s, which the installation never recorded", j.SetID, m.SigningKeyID)
	}
	trust := backup.Trust{SigningKey: pub, WrappingKey: j.WrappingKey, InstallationID: inst, Purpose: rec.Purpose, ManifestDigest: *rec.ManifestDigest}
	s, err := backup.Open(ctx, j.Destination, j.SetID, trust)
	if err != nil {
		return nil, err
	}
	rep, err := s.Verify(ctx)
	if err != nil {
		return nil, err
	}
	v := &Verification{Record: rec, Report: rep}
	_, c, ok := s.Manifest().Component(ComponentPostgres)
	if ok && c.Kind == pgbackup.KindIndex && c.Attributes["embedded"] != "true" {
		if j.PG == nil {
			return nil, errors.New("backuprun: the set's PostgreSQL sets are in the backup bucket; it is required to verify them")
		}
		r, err := s.Component(ctx, ComponentPostgres)
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(r)
		_ = r.Close()
		if err != nil {
			return nil, err
		}
		x, err := pgbackup.DecodeIndex(b)
		if err != nil {
			return nil, err
		}
		pt := trust
		pt.ManifestDigest = ""
		pt.Purpose = backup.PurposeData
		if err := pgbackup.VerifyIndex(ctx, j.PG, pt, x); err != nil {
			return nil, err
		}
		v.PostgresSets = 1 + len(x.WAL)
	}
	return v, nil
}
