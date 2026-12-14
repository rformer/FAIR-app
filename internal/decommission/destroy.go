package decommission

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/audit"
	"github.com/rformer/fair-app/internal/audit/evidence"
	"github.com/rformer/fair-app/internal/objstore"
)

// Files in the decommissioning directory.
const (
	StateFile  = "decommission-state.json"
	RecordFile = "decommission-record.json"
	KeysDir    = "kept-keys"
)

// StoreClient is what destruction needs of an object store
// (objstore.Store).
type StoreClient interface {
	List(ctx context.Context, prefix string) ([]objstore.Object, error)
	RetainedUntil(ctx context.Context, v objstore.Version) (time.Time, error)
	LegalHold(ctx context.Context, v objstore.Version) (bool, error)
	Delete(ctx context.Context, v objstore.Version) error
}

// Store is one of the installation's stores, by its label (never a
// credential).
type Store struct {
	Name   string // audit-store, audit-worm, report-store, backup-store
	Label  string // where it is: bucket, endpoint
	Client StoreClient
}

// KeyEntry is one key store entry (a Secret or an OpenBao path); Export
// marks the export signing key, destroyed last.
type KeyEntry struct {
	Name     string
	Location string
	Export   bool
}

// Platform is what Destroy acts on (fairctl's: the cluster, the
// database as app_migrator and app_audit, the stores and the key store;
// tests use fakes).
type Platform interface {
	Status(ctx context.Context) (Status, error)
	// AuditState is audit.final_state() (app_audit).
	AuditState(ctx context.Context) (audit.FinalState, error)
	// StopWriters stops the platform's workloads, so that nothing writes
	// to the trail during the final run.
	StopWriters(ctx context.Context) error
	FinalRun(ctx context.Context) (audit.FinalResult, error)
	CheckpointKeys(ctx context.Context) (evidence.Keys, error)
	BackupKeys(ctx context.Context) ([]Key, error)
	ExportKey(ctx context.Context) (*ecdsa.PrivateKey, error)
	// DropDatabase destroys the database (the bundled Cluster and its
	// volumes, or DROP DATABASE on the brought server).
	DropDatabase(ctx context.Context) (Item, error)
	Stores(ctx context.Context) ([]Store, error)
	Keys(ctx context.Context) ([]KeyEntry, error)
	DestroyKey(ctx context.Context, k KeyEntry) error
	// Uninstall removes the platform's workloads and fairctl's objects
	// (fairctl uninstall's), last.
	Uninstall(ctx context.Context) error
}

// DestroyEnv is what Destroy runs with.
type DestroyEnv struct {
	Dir string
	// Installation and Confirm are the command line's -installation and
	// -confirm: both must name the recorded installation.
	Installation, Confirm string
	Operator, Release     string
	Platform              Platform
	Now                   func() time.Time
	Log                   func(format string, a ...any)
}

func (e *DestroyEnv) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *DestroyEnv) log(f string, a ...any) {
	if e.Log != nil {
		e.Log(f, a...)
	}
}

// The refusals (AC-49).
var (
	// ErrConfirmation: -installation and -confirm do not both name the
	// recorded installation.
	ErrConfirmation = errors.New("decommission: destruction names the installation twice (-installation ID -confirm ID)")
	// ErrNotDecommissioning: the final exports were not taken.
	ErrNotDecommissioning = errors.New("decommission: the installation is not decommissioning (run fairctl decommission export first)")
	// ErrNoFinalExport: a required final export is not recorded.
	ErrNoFinalExport = errors.New("decommission: a final export is missing (run fairctl decommission export)")
)

// Destroy steps, in order (the state file records each done).
const (
	stepChecked   = "checked"
	stepStopped   = "stopped"
	stepFinalRun  = "final_run"
	stepKeysRead  = "public_keys"
	stepDatabase  = "database"
	stepStores    = "stores"
	stepKeys      = "keys"
	stepRecord    = "record"
	stepExportKey = "export_key"
	stepUninstall = "uninstall"
)

// state is the decommissioning directory's progress: no secrets.
type state struct {
	Installation string          `json:"installation_id"`
	Done         []string        `json:"done"`
	Record       Record          `json:"record"`
	Protected    map[string]bool `json:"protected,omitempty"` // audit archives by key@version
}

func (s *state) done(step string) bool { return slices.Contains(s.Done, step) }

func loadState(dir string) (*state, error) {
	b, err := os.ReadFile(filepath.Join(dir, StateFile)) // #nosec G304 -- the administrator's directory
	if errors.Is(err, os.ErrNotExist) {
		return &state{}, nil
	}
	if err != nil {
		return nil, err
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("decommission: %s: %w", StateFile, err)
	}
	return &s, nil
}

func (s *state) save(dir, step string) error {
	if step != "" && !s.done(step) {
		s.Done = append(s.Done, step)
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, StateFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, StateFile))
}

func ptr(t time.Time) *time.Time { return &t }

// Destroy destroys the installation's data (design §3.14, AC-49, AC-50),
// after its checks: both identifiers name the recorded installation, it is
// decommissioning, every final export is recorded and its file in Dir
// verifies (the audit bundle against the trail's checkpoint keys), and no
// legal hold is active. Then: the platform's writers stop; the trail's
// final run archives every remaining segment, locked until each record's
// retention ends, and verifies the archives, failing (and destroying
// nothing) if any record is left only in the database; the public keys
// that verify what is kept are read and written to Dir/kept-keys; the
// database is dropped; every store version that no lock, legal hold or
// audit retention protects is deleted (the protected ones are listed as
// kept, until when); the keys are destroyed, the export signing key last,
// after it signs the record (Dir/decommission-record.json); the platform
// is uninstalled. Each step is recorded in Dir/decommission-state.json, so
// an interrupted run resumes.
func Destroy(ctx context.Context, e DestroyEnv) (*File, error) {
	p := e.Platform
	if p == nil || e.Dir == "" {
		return nil, errors.New("decommission: the platform and a directory are required")
	}
	if e.Installation == "" || e.Installation != e.Confirm {
		return nil, ErrConfirmation
	}
	st, err := loadState(e.Dir)
	if err != nil {
		return nil, err
	}
	if st.Installation != "" && st.Installation != e.Installation {
		return nil, fmt.Errorf("%w: %s holds the decommissioning of installation %s", ErrConfirmation, e.Dir, st.Installation)
	}
	rec := &st.Record

	if !st.done(stepDatabase) {
		if err := e.check(ctx, st); err != nil {
			return nil, err
		}
		if err := st.save(e.Dir, stepChecked); err != nil {
			return nil, err
		}
	}
	if !st.done(stepStopped) {
		e.log("stopping the platform's workloads")
		if err := p.StopWriters(ctx); err != nil {
			return nil, err
		}
		if err := st.save(e.Dir, stepStopped); err != nil {
			return nil, err
		}
	}
	if !st.done(stepFinalRun) {
		e.log("archiving the whole audit trail (the final run)")
		fr, err := p.FinalRun(ctx)
		if err != nil {
			return nil, err
		}
		if err := e.trail(st, fr); err != nil {
			return nil, err
		}
		if err := st.save(e.Dir, stepFinalRun); err != nil {
			return nil, err
		}
	}
	if !st.done(stepKeysRead) {
		if err := e.publicKeys(ctx, st); err != nil {
			return nil, err
		}
		if err := st.save(e.Dir, stepKeysRead); err != nil {
			return nil, err
		}
	}
	if !st.done(stepDatabase) {
		e.log("dropping the database")
		it, err := p.DropDatabase(ctx)
		if err != nil {
			return nil, err
		}
		if it.At == nil {
			it.At = ptr(e.now())
		}
		rec.Destroyed = append(rec.Destroyed, it)
		if err := st.save(e.Dir, stepDatabase); err != nil {
			return nil, err
		}
	}
	if !st.done(stepStores) {
		if err := e.stores(ctx, st); err != nil {
			return nil, err
		}
		if err := st.save(e.Dir, stepStores); err != nil {
			return nil, err
		}
	}
	keys, err := p.Keys(ctx)
	if err != nil {
		return nil, err
	}
	if !st.done(stepKeys) {
		for _, k := range keys {
			if k.Export {
				continue
			}
			if err := p.DestroyKey(ctx, k); err != nil {
				return nil, fmt.Errorf("decommission: destroying %s: %w", k.Location, err)
			}
			rec.Destroyed = append(rec.Destroyed, Item{Kind: ItemKey, Name: k.Name, Location: k.Location, At: ptr(e.now())})
		}
		if err := st.save(e.Dir, stepKeys); err != nil {
			return nil, err
		}
	}
	var file File
	if !st.done(stepRecord) {
		key, err := p.ExportKey(ctx)
		if err != nil {
			return nil, err
		}
		now := e.now()
		for _, k := range keys {
			if k.Export {
				rec.Destroyed = append(rec.Destroyed, Item{Kind: ItemKey, Name: k.Name, Location: k.Location, At: ptr(now),
					Note: "destroyed after it signed this record"})
			}
		}
		rec.Destroyed = append(rec.Destroyed, Item{Kind: ItemClusterObjects, Name: "the platform's workloads and fairctl's cluster objects",
			Location: "Helm release fair (fair-platform) and the bundled dependencies", At: ptr(now), Note: "removed after this record was signed"})
		rec.CompletedAt = now
		if file, err = Sign(*rec, key); err != nil {
			return nil, err
		}
		b, err := file.Encode()
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(e.Dir, RecordFile), b, 0o600); err != nil {
			return nil, err
		}
		if err := st.save(e.Dir, stepRecord); err != nil {
			return nil, err
		}
	} else {
		b, err := os.ReadFile(filepath.Join(e.Dir, RecordFile)) // #nosec G304 -- the administrator's directory
		if err != nil {
			return nil, err
		}
		v, err := Verify(b, nil)
		if err != nil {
			return nil, err
		}
		file = File{Record: v.Record, KeyID: v.KeyID}
	}
	if !st.done(stepExportKey) {
		for _, k := range keys {
			if k.Export {
				if err := p.DestroyKey(ctx, k); err != nil {
					return nil, fmt.Errorf("decommission: destroying %s: %w", k.Location, err)
				}
			}
		}
		if err := st.save(e.Dir, stepExportKey); err != nil {
			return nil, err
		}
	}
	if !st.done(stepUninstall) {
		e.log("removing the platform's workloads")
		if err := p.Uninstall(ctx); err != nil {
			return nil, err
		}
		if err := st.save(e.Dir, stepUninstall); err != nil {
			return nil, err
		}
	}
	return &file, nil
}

// check runs the refusals that come before anything is destroyed.
func (e *DestroyEnv) check(ctx context.Context, st *state) error {
	p := e.Platform
	s, err := p.Status(ctx)
	if err != nil {
		return err
	}
	if s.InstallationID != e.Installation {
		return fmt.Errorf("%w: this database belongs to installation %s", ErrConfirmation, s.InstallationID)
	}
	if s.State != "decommissioning" || s.StartedAt == nil {
		return fmt.Errorf("%w (it is %s)", ErrNotDecommissioning, s.State)
	}
	keys, err := p.CheckpointKeys(ctx)
	if err != nil {
		return err
	}
	byKind := map[string]Export{}
	for _, x := range s.Exports {
		byKind[x.Kind] = x
	}
	var exports []Export
	for _, k := range RequiredExports {
		x, ok := byKind[k]
		if !ok {
			return fmt.Errorf("%w: %s", ErrNoFinalExport, k)
		}
		if err := VerifyFile(e.Dir, x, keys); err != nil {
			return err
		}
		exports = append(exports, x)
	}
	as, err := p.AuditState(ctx)
	if err != nil {
		return err
	}
	if as.Holds > 0 {
		return fmt.Errorf("%w (%d): release it before destroying the installation", audit.ErrLegalHold, as.Holds)
	}
	st.Installation = s.InstallationID
	r := &st.Record
	r.Format, r.InstallationID, r.CustomerID, r.Mode = Format, s.InstallationID, s.CustomerID, s.Mode
	r.Release, r.Operator, r.StartedAt, r.FinalExports = e.Release, e.Operator, s.StartedAt.UTC(), exports
	return nil
}

// trail records where the trail ends and which archives the final run
// left (protected until their destroy_after).
func (e *DestroyEnv) trail(st *state, fr audit.FinalResult) error {
	r := &st.Record
	body, err := fr.Last.Marshal()
	if err != nil {
		return err
	}
	var sig string
	for _, ev := range fr.Events {
		if ev.Type == "audit.checkpoint" && ev.Attributes["statement"] == string(body) {
			sig = ev.Attributes["signature"]
		}
	}
	if sig == "" {
		return errors.New("decommission: the final run's checkpoint is not among its events")
	}
	if _, err := base64.StdEncoding.DecodeString(sig); err != nil {
		return err
	}
	r.Trail = Trail{LastSegment: fr.Last.Segment, LastSeq: fr.Last.SeqTo, ChainHash: fr.Last.ChainHash.String(),
		Checkpoint: Checkpoint{Statement: json.RawMessage(body), Signature: sig}, Archives: len(fr.Archives)}
	for _, ev := range fr.Events {
		attrs := map[string]string{}
		for k, v := range ev.Attributes {
			if k != "statement" && k != "signature" {
				attrs[k] = v
			}
		}
		r.Trail.FinalEvents = append(r.Trail.FinalEvents, FinalEvent{Type: ev.Type, Time: ev.Time.UTC(), Target: ev.Target, Attributes: attrs})
	}
	st.Protected = map[string]bool{}
	for _, a := range fr.Archives {
		st.Protected[a.ObjectKey+"@"+a.VersionID] = true
		r.Kept = append(r.Kept, Item{Kind: ItemAuditArchive, Name: fmt.Sprintf("segment %d (%d records, sha256 %s)", a.Segment, a.Records, a.Digest),
			Location: "audit-store: " + a.ObjectKey + " version " + a.VersionID, Until: ptr(a.DestroyAfter), LegalHold: a.LegalHold})
	}
	return nil
}

// publicKeys reads the keys that verify what is kept and writes them to
// Dir/kept-keys.
func (e *DestroyEnv) publicKeys(ctx context.Context, st *state) error {
	p := e.Platform
	var keys []Key
	cps, err := p.CheckpointKeys(ctx)
	if err != nil {
		return err
	}
	for _, id := range cps.IDs() {
		pemText, err := PublicPEM(cps[id])
		if err != nil {
			return err
		}
		keys = append(keys, Key{Purpose: KeyCheckpoint, KeyID: id, PublicKey: pemText})
	}
	bk, err := p.BackupKeys(ctx)
	if err != nil {
		return err
	}
	keys = append(keys, bk...)
	ek, err := p.ExportKey(ctx)
	if err != nil {
		return err
	}
	id, err := KeyID(&ek.PublicKey)
	if err != nil {
		return err
	}
	pemText, err := PublicPEM(&ek.PublicKey)
	if err != nil {
		return err
	}
	keys = append(keys, Key{Purpose: KeyExport, KeyID: id, PublicKey: pemText})
	dir := filepath.Join(e.Dir, KeysDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, k := range keys {
		if err := os.WriteFile(filepath.Join(dir, k.Purpose+"-"+k.KeyID[:16]+".pem"), []byte(k.PublicKey), 0o600); err != nil {
			return err
		}
	}
	st.Record.PublicKeys = keys
	return nil
}

// stores deletes every version no lock, legal hold or audit retention
// protects, and lists the protected ones as kept.
func (e *DestroyEnv) stores(ctx context.Context, st *state) error {
	ss, err := e.Platform.Stores(ctx)
	if err != nil {
		return err
	}
	r := &st.Record
	for _, s := range ss {
		objs, err := s.Client.List(ctx, "")
		if err != nil {
			return fmt.Errorf("decommission: %s: %w", s.Name, err)
		}
		deleted := 0
		for _, o := range objs {
			now := e.now()
			until, err := s.Client.RetainedUntil(ctx, o.Version)
			if err != nil {
				return fmt.Errorf("decommission: %s: %w", s.Name, err)
			}
			hold, err := s.Client.LegalHold(ctx, o.Version)
			if err != nil {
				return fmt.Errorf("decommission: %s: %w", s.Name, err)
			}
			archive := s.Name == "audit-store" && st.Protected[o.Key+"@"+o.VersionID]
			if archive {
				continue // listed with its destroy_after by the final run
			}
			if until.After(now) || hold {
				it := Item{Kind: ItemObjectVersion, Name: o.Key + " version " + o.VersionID, Location: s.Name + ": " + s.Label, LegalHold: hold}
				if until.After(now) {
					it.Until = ptr(until.UTC())
				}
				r.Kept = append(r.Kept, it)
				continue
			}
			if s.Name == "audit-store" && strings.HasPrefix(o.Key, "segments/") {
				// An archive the trail no longer lists: never deleted
				// here; the record names it.
				r.Kept = append(r.Kept, Item{Kind: ItemAuditArchive, Name: o.Key + " version " + o.VersionID, Location: s.Name + ": " + s.Label,
					Note: "an archive the trail does not list as live; kept"})
				continue
			}
			if err := s.Client.Delete(ctx, o.Version); err != nil {
				return fmt.Errorf("decommission: %s: deleting %s: %w", s.Name, o.Key, err)
			}
			deleted++
		}
		e.log("%s: %d versions deleted, %d kept", s.Name, deleted, len(objs)-deleted)
		r.Destroyed = append(r.Destroyed, Item{Kind: ItemObjectVersion, Name: fmt.Sprintf("%d object versions", deleted),
			Location: s.Name + ": " + s.Label, At: ptr(e.now())})
	}
	return nil
}
