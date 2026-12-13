package backuprun

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rformer/fair-app/internal/backup"
	"github.com/rformer/fair-app/internal/objstore"
	"github.com/rformer/fair-app/internal/pgbackup"
)

const inst = "6f1c1f0e-1a2b-4c3d-8e9f-0a1b2c3d4e5f"

// fakeDB answers the install.* calls Run and Keys make.
type fakeDB struct {
	calls []string
	ended map[string]string // set id -> verified | failed: reason
	now   time.Time
}

type row struct{ vals []any }

func (r row) Scan(dest ...any) error {
	for i, d := range dest {
		switch p := d.(type) {
		case **string:
			s := r.vals[i].(string)
			*p = &s
		case *time.Time:
			*p = r.vals[i].(time.Time)
		case *[]byte:
			*p = r.vals[i].([]byte)
		default:
			return fmt.Errorf("scan %T", d)
		}
	}
	return nil
}

func (f *fakeDB) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	f.calls = append(f.calls, sql)
	switch {
	case strings.Contains(sql, "finish_backup"):
		f.ended[args[0].(string)] = "verified"
	case strings.Contains(sql, "fail_backup"):
		f.ended[args[0].(string)] = "failed: " + args[1].(string)
	}
	return pgconn.CommandTag{}, nil
}

func (f *fakeDB) QueryRow(_ context.Context, sql string, _ ...any) pgx.Row {
	switch {
	case strings.Contains(sql, "install.status()"):
		return row{[]any{inst}}
	case strings.Contains(sql, "now()"):
		return row{[]any{f.now}}
	case strings.Contains(sql, "backup_configuration"):
		return row{[]any{[]byte(`{"status":{"installation":{"installation_id":"` + inst + `"}},"license":{"license":{"id":"L"},"signature":"s","key_id":"k"}}`)}}
	}
	return row{}
}

func (f *fakeDB) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("not used")
}

// fakeStore is a versioned store with retention and holds.
type fakeStore struct {
	objs  []objstore.Object
	data  map[string][]byte
	until map[string]time.Time
	hold  map[string]bool
}

func (s *fakeStore) put(key, ver string, b []byte, at time.Time, until time.Time, hold bool) {
	s.objs = append(s.objs, objstore.Object{Version: objstore.Version{Key: key, VersionID: ver}, Size: int64(len(b)), LastModified: at})
	s.data[key+"@"+ver], s.until[key+"@"+ver], s.hold[key+"@"+ver] = b, until, hold
}

func (s *fakeStore) List(context.Context, string) ([]objstore.Object, error) { return s.objs, nil }
func (s *fakeStore) Open(_ context.Context, v objstore.Version) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(s.data[v.Key+"@"+v.VersionID])), nil
}
func (s *fakeStore) RetainedUntil(_ context.Context, v objstore.Version) (time.Time, error) {
	return s.until[v.Key+"@"+v.VersionID], nil
}
func (s *fakeStore) LegalHold(_ context.Context, v objstore.Version) (bool, error) {
	return s.hold[v.Key+"@"+v.VersionID], nil
}

func newStore() *fakeStore {
	return &fakeStore{data: map[string][]byte{}, until: map[string]time.Time{}, hold: map[string]bool{}}
}

func keys(t *testing.T) ([]byte, []byte, *ecdsa.PrivateKey) {
	t.Helper()
	k, e := make([]byte, backup.KeySize), make([]byte, backup.KeySize)
	_, _ = rand.Read(k)
	_, _ = rand.Read(e)
	s, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k, e, s
}

func dir(t *testing.T) *backup.Directory {
	t.Helper()
	d, err := backup.NewDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// F-014 T-24 (AC-35, AC-36, AC-37; design §3.11): the set at T holds the
// PostgreSQL index (or the sets themselves when embedded), every store
// version up to T listed with its digest, retention and hold, and the
// configuration; it is recorded running then verified.
func TestRunSetAtT(t *testing.T) {
	ctx := context.Background()
	bk, ek, signer := keys(t)
	pg := dir(t)
	t0 := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	T := t0.Add(time.Hour)
	// The plugin's sets: WAL 1..2 and a base backup ending at T.
	pk := &pgbackup.Keys{Backup: bk, Signing: signer}
	for _, s := range []string{"000000010000000000000001", "000000010000000000000002"} {
		if _, err := pgbackup.ArchiveWAL(ctx, pg, pk, inst, "test", s, []byte("wal "+s), t0); err != nil {
			t.Fatal(err)
		}
	}
	base := func(context.Context) (string, error) {
		w, err := backup.NewWriter(backup.Options{Destination: pg, WrappingKey: bk, Signer: signer, InstallationID: inst, Time: t0, Release: "test"})
		if err != nil {
			return "", err
		}
		if err := w.AddFrom(ctx, backup.ComponentSpec{Name: pgbackup.ComponentBase, Kind: pgbackup.KindBase, Attributes: map[string]string{
			"begin_wal": "000000010000000000000001", pgbackup.MetaTargetWAL: "000000010000000000000002", pgbackup.MetaTargetTime: T.Format(time.RFC3339Nano),
			pgbackup.MetaTargetLSN: "0/2000060", pgbackup.MetaTimeline: "1", pgbackup.MetaSegmentSize: "16777216"}}, strings.NewReader("base tar")); err != nil {
			return "", err
		}
		r, err := w.Finish(ctx)
		if err != nil {
			return "", err
		}
		return r.Manifest.SetID, nil
	}
	audit, reports := newStore(), newStore()
	until := T.Add(365 * 24 * time.Hour)
	audit.put("segments/a/1.jsonl.gz", "v1", []byte("segment one"), t0, until, false)
	audit.put("segments/a/1.jsonl.gz", "v2", []byte("segment one again"), t0.Add(time.Minute), until, true)
	audit.put("segments/a/2.jsonl.gz", "v1", []byte("after T"), T.Add(time.Second), until, false)
	reports.put("r/1.pdf", "v1", []byte("%PDF"), t0, time.Time{}, false)

	for _, embed := range []bool{false, true} {
		t.Run(fmt.Sprintf("embed=%v", embed), func(t *testing.T) {
			db := &fakeDB{ended: map[string]string{}}
			dest := backup.Destination(pg)
			if embed {
				dest = dir(t)
			}
			r, err := Run(ctx, Job{DB: db, Destination: dest, PG: pg, BaseBackup: base, Embed: embed,
				Stores: []Store{{"audit-store", audit}, {"report-store", reports}}, Files: map[string][]byte{"decisions": []byte("format: x")},
				BackupKey: bk, Signer: signer, EscrowKey: ek, Release: "test", Actor: "operator:Jane", Origin: OriginManual})
			if err != nil {
				t.Fatal(err)
			}
			if db.ended[r.SetID] != "verified" || !r.PointInTime.Equal(T) || r.Objects != 3 {
				t.Fatalf("result %+v, recorded %v", r, db.ended)
			}
			s, err := backup.Open(ctx, dest, r.SetID, backup.Trust{SigningKey: &signer.PublicKey, WrappingKey: bk, InstallationID: inst,
				Purpose: backup.PurposeData, ManifestDigest: r.ManifestDigest})
			if err != nil {
				t.Fatal(err)
			}
			m := s.Manifest()
			if !m.Time.Equal(T) {
				t.Fatalf("T %v", m.Time)
			}
			_, c, ok := m.Component("objects/audit-store")
			if !ok || len(c.Objects) != 2 {
				t.Fatalf("audit objects %+v", c)
			}
			for i, o := range c.Objects {
				if o.RetainUntil == nil || !o.RetainUntil.Equal(until) || o.LegalHold != (i == 1) || o.VersionID != []string{"v1", "v2"}[i] {
					t.Errorf("object %d: %+v", i, o)
				}
			}
			for _, want := range []string{"postgres", "configuration/install", "configuration/license", "configuration/decisions", "objects/report-store"} {
				if _, _, ok := m.Component(want); !ok {
					t.Errorf("no %s", want)
				}
			}
			_, _, hasBase := m.Component(pgbackup.ComponentBase)
			if hasBase != embed {
				t.Errorf("base embedded %v", hasBase)
			}
			if _, _, ok := m.Component(pgbackup.ComponentWAL + "/000000010000000000000002"); ok != embed {
				t.Errorf("WAL embedded %v", ok)
			}
			if _, err := s.Verify(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}

	// The key-escrow key never enters a data set: the run fails and is
	// recorded failed.
	leaky := newStore()
	leaky.put("x", "v1", append([]byte("prefix"), ek...), t0, time.Time{}, false)
	db := &fakeDB{ended: map[string]string{}, now: T}
	_, err := Run(ctx, Job{DB: db, Destination: dir(t), Stores: []Store{{"report-store", leaky}}, BackupKey: bk, Signer: signer, EscrowKey: ek,
		Release: "test", Actor: "system:backup", Origin: OriginScheduled})
	if !errors.Is(err, backup.ErrKeyMaterial) {
		t.Fatalf("escrow key in a data set: %v", err)
	}
	for _, v := range db.ended {
		if !strings.HasPrefix(v, "failed: ") {
			t.Fatalf("recorded %v", db.ended)
		}
	}
}

// A brought database: T is the database's now, recorded as pg-external.
func TestRunBroughtDatabase(t *testing.T) {
	ctx := context.Background()
	bk, _, signer := keys(t)
	T := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	d := dir(t)
	r, err := Run(ctx, Job{DB: &fakeDB{ended: map[string]string{}, now: T}, Destination: d, BackupKey: bk, Signer: signer, Release: "test", Actor: "operator:x"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := backup.Open(ctx, d, r.SetID, backup.Trust{SigningKey: &signer.PublicKey, WrappingKey: bk, InstallationID: inst, Purpose: backup.PurposeData})
	if err != nil {
		t.Fatal(err)
	}
	if _, c, ok := s.Manifest().Component(ComponentPostgres); !ok || c.Kind != KindExternal || !s.Manifest().Time.Equal(T) {
		t.Fatalf("postgres component %+v", c)
	}
}

// AC-36: a key snapshot is wrapped by the key-escrow key, holds the key
// store's Secrets and the signing key's public half, and refuses the
// key-escrow key itself.
func TestKeys(t *testing.T) {
	ctx := context.Background()
	bk, ek, signer := keys(t)
	d := dir(t)
	db := &fakeDB{ended: map[string]string{}}
	r, err := Keys(ctx, KeysJob{DB: db, Destination: d, EscrowKey: ek, Signer: signer, Release: "test", Actor: "operator:x",
		Secrets: []Secret{{Namespace: "fair-platform", Name: "fair-backup-key", Data: map[string][]byte{"backup.key": bk}},
			{Namespace: "openbao", Name: "fair/platform/iam-db-app", Data: map[string][]byte{"password": []byte("pw")}}}})
	if err != nil {
		t.Fatal(err)
	}
	if db.ended[r.SetID] != "verified" {
		t.Fatalf("recorded %v", db.ended)
	}
	if _, err := backup.Open(ctx, d, r.SetID, backup.Trust{SigningKey: &signer.PublicKey, WrappingKey: bk, InstallationID: inst, Purpose: backup.PurposeKeys}); err == nil {
		t.Fatal("a key snapshot opened with the backup key")
	}
	s, err := backup.Open(ctx, d, r.SetID, backup.Trust{SigningKey: &signer.PublicKey, WrappingKey: ek, InstallationID: inst, Purpose: backup.PurposeKeys})
	if err != nil {
		t.Fatal(err)
	}
	rc, err := s.Component(ctx, "secret/fair-platform/fair-backup-key")
	if err != nil {
		t.Fatal(err)
	}
	var sec Secret
	if err := json.NewDecoder(rc).Decode(&sec); err != nil || !bytes.Equal(sec.Data["backup.key"], bk) {
		t.Fatalf("the backup key in the snapshot: %v", err)
	}
	for _, c := range []string{"secret/openbao/fair.platform.iam-db-app", "backup-signing-public"} {
		if _, _, ok := s.Manifest().Component(c); !ok {
			t.Errorf("no %s", c)
		}
	}
	_, err = Keys(ctx, KeysJob{DB: &fakeDB{ended: map[string]string{}}, Destination: dir(t), EscrowKey: ek, Signer: signer, Release: "test", Actor: "operator:x",
		Secrets: []Secret{{Namespace: "fair-platform", Name: "fair-backup-key-escrow", Data: map[string][]byte{"key-escrow.key": ek}}}})
	if !errors.Is(err, backup.ErrKeyMaterial) {
		t.Fatalf("the escrow key in its own snapshot: %v", err)
	}
}

// The fair-backup CronJob: fairctl by digest, the backup and signing keys,
// the migrator's password and the stores' accounts; never the key-escrow
// key; the token only with the bundled database.
func TestCronJob(t *testing.T) {
	img := "registry.example/fair/fair-fairctl@sha256:" + strings.Repeat("b", 64)
	cj, err := CronJob(CronJobSpec{Image: img, DBHost: "fair-db-rw.fair-data.svc", StoreEndpoint: "versitygw.fair-objects.svc:443", BundledPostgres: true,
		Buckets: map[string]string{"audit-store": "fair-audit", "report-store": "fair-reports", "backup-store": "fair-backup"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(cj)
	s := string(b)
	for _, want := range []string{`"schedule":"0 2 * * *"`, `"image":"` + img + `"`, `"secretName":"fair-backup-key"`, `"secretName":"fair-backup-signing"`,
		`"secretName":"iam-db-migrator"`, `"secretName":"backup-store"`, `"serviceAccountName":"fair-backup"`, `"concurrencyPolicy":"Forbid"`,
		`"automountServiceAccountToken":true`, `"readOnlyRootFilesystem":true`, `"-in-cluster"`} {
		if !strings.Contains(s, want) {
			t.Errorf("no %s in %s", want, s)
		}
	}
	if strings.Contains(s, "escrow") {
		t.Error("the CronJob mounts the key-escrow key")
	}
	for _, bad := range []CronJobSpec{{Image: "fairctl:latest", DBHost: "h", StoreEndpoint: "e", Buckets: map[string]string{"backup-store": "b"}},
		{Image: img, Schedule: "daily", DBHost: "h", StoreEndpoint: "e", Buckets: map[string]string{"backup-store": "b"}},
		{Image: img, DBHost: "h", StoreEndpoint: "e"}} {
		if _, err := CronJob(bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}
