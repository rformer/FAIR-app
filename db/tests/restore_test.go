package tests

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	auditsvc "github.com/rformer/fair-app/internal/audit"
	"github.com/rformer/fair-app/internal/backup"
	"github.com/rformer/fair-app/internal/backuprun"
	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/objstore"
	"github.com/rformer/fair-app/internal/restorerun"
	"github.com/rformer/fair-app/pkg/audit"
)

// restoreStore is a versioned object store with retention and holds, as
// a restore re-puts into it (restorerun.ObjectTarget) and a backup reads
// from it (backuprun.ObjectStore).
type restoreStore struct {
	n    int
	objs []objstore.Object
	data map[string][]byte
	ret  map[string]time.Time
	hold map[string]bool
}

func newRestoreStore() *restoreStore {
	return &restoreStore{data: map[string][]byte{}, ret: map[string]time.Time{}, hold: map[string]bool{}}
}

func (s *restoreStore) id(v objstore.Version) string { return v.Key + "@" + v.VersionID }

func (s *restoreStore) add(key, version string, b []byte, until time.Time, hold bool) {
	v := objstore.Version{Key: key, VersionID: version}
	s.objs = append(s.objs, objstore.Object{Version: v, Size: int64(len(b)), LastModified: time.Now().Add(-time.Hour)})
	s.data[s.id(v)], s.ret[s.id(v)], s.hold[s.id(v)] = b, until, hold
}

func (s *restoreStore) List(_ context.Context, prefix string) ([]objstore.Object, error) {
	var out []objstore.Object
	for _, o := range s.objs {
		if strings.HasPrefix(o.Key, prefix) {
			out = append(out, o)
		}
	}
	return out, nil
}
func (s *restoreStore) Open(_ context.Context, v objstore.Version) (io.ReadCloser, error) {
	b, ok := s.data[s.id(v)]
	if !ok {
		return nil, fmt.Errorf("no %s", s.id(v))
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}
func (s *restoreStore) Digest(_ context.Context, v objstore.Version) ([32]byte, error) {
	b, ok := s.data[s.id(v)]
	if !ok {
		return [32]byte{}, fmt.Errorf("no %s", s.id(v))
	}
	return sha256.Sum256(b), nil
}
func (s *restoreStore) RetainedUntil(_ context.Context, v objstore.Version) (time.Time, error) {
	return s.ret[s.id(v)], nil
}
func (s *restoreStore) LegalHold(_ context.Context, v objstore.Version) (bool, error) {
	return s.hold[s.id(v)], nil
}
func (s *restoreStore) SetLegalHold(_ context.Context, v objstore.Version, on bool) error {
	s.hold[s.id(v)] = on
	return nil
}
func (s *restoreStore) PutStream(_ context.Context, key string, r io.Reader, size int64, until time.Time) (objstore.Version, error) {
	b, err := io.ReadAll(r)
	if err != nil || int64(len(b)) != size {
		return objstore.Version{}, fmt.Errorf("short put (%w)", err)
	}
	s.n++
	v := objstore.Version{Key: key, VersionID: fmt.Sprintf("new%d", s.n)}
	s.objs = append(s.objs, objstore.Object{Version: v, Size: size, LastModified: time.Now()})
	s.data[s.id(v)], s.ret[s.id(v)] = b, until
	return v, nil
}

// restoreSets writes a key snapshot and a data set at T of an installation
// whose trail has an evidence export in the audit store (held, retained
// a year) and returns what a restore needs.
type restoreSets struct {
	src                 restorerun.Sources
	signer              *ecdsa.PrivateKey
	backupKey, escrow   []byte
	keysDir, dataDir    backup.Destination
	keySetID, dataSetID string
	dataPath            string
	evidence            []byte
	until               time.Time
}

func writeRestoreSets(t *testing.T, e *env) *restoreSets {
	t.Helper()
	ctx := context.Background()
	c := installer(t, e)
	for _, sql := range []string{
		fmt.Sprintf("SELECT install.record_installation('%s', 'acme', 'self-hosted', 'Ops Olga')", testInstallation),
		"SELECT install.set_state('open', 'installed', 'Ops Olga')",
	} {
		if _, err := c.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	// A closed segment and an evidence export of it, referenced by the database.
	pool := e.auditPool()
	cp := checkpointer(t, pool, newCheckpointKey(t))
	submitN(t, e, "kept", 3)
	drainTrail(t, auditsvc.Sequencer{DB: pool})
	if _, err := cp.Close(ctx); err != nil {
		t.Fatal(err)
	}
	r := &restoreSets{evidence: []byte("exported evidence one"), until: time.Now().Add(365 * 24 * time.Hour).UTC().Truncate(time.Second)}
	e.mustOwner("INSERT INTO iam.app_user (email, display_name) VALUES ('exporter@example.test', 'Exporter')")
	e.tamper(fmt.Sprintf(`INSERT INTO audit.export (requested_by, filter, format, reason, scope_bus, status, record_count, digest,
		checkpoint_segment, object_key, object_version, completed_at)
		VALUES ((SELECT id FROM iam.app_user WHERE email = 'exporter@example.test'), '{}', 'jsonl', 'evidence', '{}', 'ready', 3,
		decode('%x', 'hex'), 1, 'exports/e1.zip', 'v1', now())`, sha256.Sum256(r.evidence)))
	src := newRestoreStore()
	src.add("exports/e1.zip", "v1", r.evidence, r.until, true)

	r.signer, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r.backupKey, r.escrow = make([]byte, backup.KeySize), make([]byte, backup.KeySize)
	_, _ = rand.Read(r.backupKey)
	_, _ = rand.Read(r.escrow)
	keysDir, err := backup.NewDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r.dataPath = t.TempDir()
	dataDir, err := backup.NewDirectory(r.dataPath)
	if err != nil {
		t.Fatal(err)
	}
	r.keysDir, r.dataDir = keysDir, dataDir
	kr, err := backuprun.Keys(ctx, backuprun.KeysJob{DB: c, Destination: keysDir, EscrowKey: r.escrow, Signer: r.signer, Release: "v1",
		Actor: "operator:Ops Olga", Secrets: []backuprun.Secret{
			{Namespace: credentials.NSPlatform, Name: "fair-backup-key", Data: map[string][]byte{"backup.key": []byte(base64.RawURLEncoding.EncodeToString(r.backupKey) + "\n")}},
			{Namespace: credentials.NSPlatform, Name: "fair-iam-jwt", Data: map[string][]byte{"jwt.pem": []byte("a key file")}},
		}})
	if err != nil {
		t.Fatal(err)
	}
	dr, err := backuprun.Run(ctx, backuprun.Job{DB: c, Destination: dataDir, Stores: []backuprun.Store{{Name: "audit-store", Store: src}},
		BackupKey: r.backupKey, Signer: r.signer, EscrowKey: r.escrow, Release: "v1", Actor: "operator:Ops Olga"})
	if err != nil {
		t.Fatal(err)
	}
	r.keySetID, r.dataSetID = kr.SetID, dr.SetID
	r.src = restorerun.Sources{Keys: keysDir, KeySetID: kr.SetID, EscrowKey: r.escrow, Data: dataDir, DataSetID: dr.SetID,
		SigningKey: &r.signer.PublicKey, InstallationID: testInstallation, Release: "v1"}
	return r
}

const restoreRunID = "5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d"

// F-014 T-26 (F-014-AC-37, AC-38, AC-40; design §3.11, §5): restore
// records and the restore's steps against the database. A restore opens
// and verifies both sets before anything changes; install.begin_restore
// closes the installation (restoring: services answer 503) and records
// restore.started; the audit store's objects are re-put with their
// retention and holds and the trail's references follow the new versions
// (audit.restore_versions, only while restoring, restore.objects_mapped);
// the verification (amcheck, row MACs, referenced objects) passes and
// opens the installation with restore.verified.
func TestRestoreRecords(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	seedPosture(t, e)
	r := writeRestoreSets(t, e)
	c := installer(t, e)

	for _, role := range []string{"app_rw", "app_posture", "app_gateway", "app_audit", "app_notify", "app_integrate"} {
		for _, call := range []string{
			"PERFORM install.begin_restore(gen_random_uuid(), gen_random_uuid(), NULL, repeat('a', 64), now(), '[]', NULL, NULL, true, 'v1', 'x')",
			"PERFORM install.record_restore_check(gen_random_uuid(), true, '{}', 'x')",
			"PERFORM audit.restore_versions(gen_random_uuid(), '[]', 'x')",
			"PERFORM report.restore_versions(gen_random_uuid(), '[]', 'x')",
		} {
			if got := e.adminState("SET ROLE " + role + "; " + call); got != "42501" && got != "3F000" {
				t.Errorf("%s: %s: %s", role, call, got)
			}
		}
	}

	o, err := restorerun.Open(ctx, r.src)
	if err != nil {
		t.Fatal(err)
	}
	if !o.PointInTime.Equal(o.Data.Manifest().Time) || len(o.Secrets) != 2 || !bytes.Equal(o.BackupKey, r.backupKey) || o.Index != nil {
		t.Fatalf("opened %+v", o)
	}
	// Mapping versions is refused while the installation is open.
	if _, err := c.Exec(ctx, `SELECT audit.restore_versions($1, '[]', 'Ops Olga')`, restoreRunID); err == nil || !strings.Contains(err.Error(), "not_restoring") && !strings.Contains(err.Error(), "only while") {
		t.Errorf("mapped while open: %v", err)
	}
	st, err := o.Begin(ctx, c, restoreRunID, r.keySetID, "", true, "v1", "Ops Olga")
	if err != nil || st != "started" {
		t.Fatalf("begin: %s %v", st, err)
	}
	if st, err = o.Begin(ctx, c, restoreRunID, r.keySetID, "", true, "v1", "Ops Olga"); err != nil || st != "resumed" {
		t.Fatalf("again: %s %v", st, err)
	}
	if got := e.adminQuery("SELECT install.state()"); got != "restoring" {
		t.Errorf("state %s", got)
	}

	// Objects into a new, empty audit store: new versions, retention and
	// hold kept, references mapped.
	to := newRestoreStore()
	pr, err := o.PutObjects(ctx, "audit-store", to, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if pr.Put != 1 || pr.Kept != 0 || len(pr.Mappings) != 1 || pr.Mappings[0].From != "v1" {
		t.Fatalf("put %+v", pr)
	}
	nv := objstore.Version{Key: "exports/e1.zip", VersionID: pr.Mappings[0].To}
	if !to.ret[to.id(nv)].Equal(r.until) || !to.hold[to.id(nv)] {
		t.Errorf("retention %v hold %v", to.ret[to.id(nv)], to.hold[to.id(nv)])
	}
	stores := map[string]restorerun.ObjectReader{"audit-store": to, "report-store": newRestoreStore(), "audit-worm": newRestoreStore()}
	if ck := restorerun.CheckObjects(ctx, c, stores); ck.OK {
		t.Errorf("objects before mapping: %+v", ck)
	}
	if n, err := restorerun.MapVersions(ctx, c, restoreRunID, "Ops Olga", pr); err != nil || n != 1 {
		t.Fatalf("map %d %v", n, err)
	}
	if got := e.adminQuery("SELECT object_version FROM audit.export"); got != nv.VersionID {
		t.Errorf("export version %s", got)
	}
	// The same objects again: kept, nothing put.
	if pr2, err := o.PutObjects(ctx, "audit-store", to, time.Now()); err != nil || pr2.Put != 0 || pr2.Kept != 1 {
		t.Errorf("again %+v %v", pr2, err)
	}

	checks := []restorerun.Check{restorerun.Amcheck(ctx, e.adminConn()), restorerun.CheckMACs(ctx, c), restorerun.CheckObjects(ctx, c, stores),
		{Name: "audit", OK: true, Detail: "test"}}
	rep := restorerun.NewReport(restoreRunID, time.Now(), checks...)
	if !rep.OK {
		t.Fatalf("report %+v", rep)
	}
	if got, err := restorerun.Record(ctx, c, rep, "Ops Olga"); err != nil || got != "open" {
		t.Fatalf("record %s %v", got, err)
	}
	if got := e.adminQuery("SELECT state FROM install.restore"); got != "verified" {
		t.Errorf("restore %s", got)
	}
	if got := e.adminQuery(`SELECT string_agg(body->>'type', ',' ORDER BY id) FROM audit.intake WHERE body->>'type' LIKE 'restore.%'`); got != "restore.started,restore.objects_mapped,restore.verified" {
		t.Errorf("events %s", got)
	}
	if got := e.adminQuery(`SELECT body->'attributes'->>'set_id' FROM audit.intake WHERE body->>'type' = 'restore.started'`); got != r.dataSetID {
		t.Errorf("restore.started names %s", got)
	}
	for name, sql := range map[string]string{
		"a restore changed":  "UPDATE install.restore SET set_id = gen_random_uuid()",
		"a restore deleted":  "DELETE FROM install.restore",
		"a check changed":    "UPDATE install.restore_check SET ok = NOT ok",
		"restores truncated": "TRUNCATE install.restore_check",
	} {
		if got := e.adminState("SET ROLE install_definer; " + sql); got != "PF035" && got != "42501" {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// TestSTRIDEF014Restore: a restore is not a way in (design §7, T, R, E).
// Sets of another installation, or signed by another key than the trusted
// one, are refused before anything changes; a MAC mismatch, a failing audit
// verification, or a corrupted or missing object keep the installation
// closed with the report and restore.failed; a report file's version
// changes only through report.restore_versions while restoring.
func TestSTRIDEF014Restore(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	seedPosture(t, e)
	r := writeRestoreSets(t, e)
	c := installer(t, e)

	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, mod := range map[string]func(*restorerun.Sources){
		"another trusted key":  func(s *restorerun.Sources) { s.SigningKey = &other.PublicKey },
		"another installation": func(s *restorerun.Sources) { s.InstallationID = "11111111-2222-4333-8444-555555555555" },
		"another release":      func(s *restorerun.Sources) { s.Release = "v2" },
		"another escrow key":   func(s *restorerun.Sources) { s.EscrowKey = make([]byte, backup.KeySize) },
		"the keys as data":     func(s *restorerun.Sources) { s.Data, s.DataSetID = s.Keys, s.KeySetID },
	} {
		s := r.src
		mod(&s)
		if _, err := restorerun.Open(ctx, s); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	if got := e.adminQuery("SELECT count(*) FROM install.restore"); got != "0" {
		t.Fatalf("recorded %s", got)
	}
	// An altered chunk: the whole set is verified before anything changes.
	var chunk string
	_ = filepath.WalkDir(r.dataPath, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.Contains(d.Name(), "manifest") && (chunk == "" || d.Name() > filepath.Base(chunk)) {
			chunk = p
		}
		return nil
	})
	chunkData, err := os.ReadFile(chunk) // #nosec G304 -- the test's set
	if err != nil {
		t.Fatal(err)
	}
	altered := bytes.Clone(chunkData)
	altered[len(altered)-1] ^= 1
	if err := os.WriteFile(chunk, altered, 0o600); err != nil { // #nosec G703 -- the test's set
		t.Fatal(err)
	}
	if _, err := restorerun.Open(ctx, r.src); err == nil {
		t.Errorf("a set with an altered file (%s) opened", filepath.Base(chunk))
	}
	if err := os.WriteFile(chunk, chunkData, 0o600); err != nil { // #nosec G703 -- the test's set
		t.Fatal(err)
	}

	o, err := restorerun.Open(ctx, r.src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Begin(ctx, c, restoreRunID, r.keySetID, "", true, "v1", "Ops Olga"); err != nil {
		t.Fatal(err)
	}
	// The same content already there, retained less long and not held, is
	// not taken for the object: a new version keeps the set's retention and
	// hold (never shorter, never released).
	to := newRestoreStore()
	to.add("exports/e1.zip", "short", r.evidence, r.until.Add(-24*time.Hour), false)
	pr, err := o.PutObjects(ctx, "audit-store", to, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if pr.Put != 1 || pr.Kept != 0 || pr.Mappings[0].To == "short" {
		t.Fatalf("a shorter retention was kept: %+v", pr)
	}
	if nv := to.id(objstore.Version{Key: "exports/e1.zip", VersionID: pr.Mappings[0].To}); !to.ret[nv].Equal(r.until) || !to.hold[nv] {
		t.Errorf("re-put with %v, hold %v", to.ret[nv], to.hold[nv])
	}
	if _, err := restorerun.MapVersions(ctx, c, restoreRunID, "Ops Olga", pr); err != nil {
		t.Fatal(err)
	}
	stores := map[string]restorerun.ObjectReader{"audit-store": to}
	verify := func(audited restorerun.Check) (*restorerun.Report, string) {
		t.Helper()
		rep := restorerun.NewReport(restoreRunID, time.Now(), restorerun.CheckMACs(ctx, c), restorerun.CheckObjects(ctx, c, stores), audited)
		st, err := restorerun.Record(ctx, c, rep, "Ops Olga")
		if err != nil {
			t.Fatal(err)
		}
		return rep, st
	}
	full := func() restorerun.Check {
		pool := e.auditPool()
		v := auditsvc.Verifier{DB: pool, Audit: audit.WithTrail(audit.NewMemory(), audit.Trail{DB: pool}), Batch: 4}
		res, err := v.Full(ctx)
		return restorerun.AuditCheck(res.OK, res.Reason, err)
	}
	closed := func(what string, rep *restorerun.Report, st string, check string) {
		t.Helper()
		if rep.OK || st != "restoring" || e.adminQuery("SELECT install.state()") != "restoring" {
			t.Errorf("%s: ok %v, state %s", what, rep.OK, st)
		}
		for _, ck := range rep.Checks {
			if ck.Name == check && ck.OK {
				t.Errorf("%s: check %s passed", what, check)
			}
		}
	}

	// A corrupted object.
	key := to.id(objstore.Version{Key: "exports/e1.zip", VersionID: pr.Mappings[0].To})
	good := to.data[key]
	to.data[key] = []byte("exported evidence ONE")
	rep, st := verify(full())
	closed("a corrupted object", rep, st, "objects")
	to.data[key] = good

	// A MAC mismatch.
	const row = `posture.setting_value WHERE key = 'session.idle_timeout' AND bu_id IS NULL`
	orig := e.adminQuery("SELECT value::text FROM " + row)
	e.tamper(`UPDATE ` + row[:len("posture.setting_value")] + ` SET value = '"1h0m0s"'` + row[len("posture.setting_value"):])
	rep, st = verify(full())
	closed("a MAC mismatch", rep, st, "row_macs")
	if !strings.Contains(strings.Join(rep.Checks[0].Failures, ","), "session.idle_timeout") {
		t.Errorf("mismatch not named: %+v", rep.Checks[0])
	}
	e.tamper(`UPDATE posture.setting_value SET value = '` + orig + `'` + row[len("posture.setting_value"):])
	if ck := restorerun.CheckMACs(ctx, c); !ck.OK {
		t.Fatalf("restored value: %+v", ck)
	}

	// A failing audit verification.
	e.tamper(`UPDATE audit.record SET body = body || ' '::bytea WHERE seq = 2`)
	rep, st = verify(full())
	closed("a failing audit verification", rep, st, "audit")
	if got := e.adminQuery(`SELECT count(*) FROM audit.intake WHERE body->>'type' = 'restore.failed'`); got != "3" {
		t.Errorf("restore.failed events: %s", got)
	}

	// A report file's version changes only through report.restore_versions
	// while restoring; never directly, never once open.
	e.tamper(`UPDATE audit.record SET body = substring(body FROM 1 FOR length(body) - 1) WHERE seq = 2`)
	e.tamper(`INSERT INTO report.run (id, requested_by, bu_id, kind, formats, state, finished_at)
		VALUES ('9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d', (SELECT id FROM iam.app_user LIMIT 1), (SELECT id FROM iam.bu LIMIT 1), 'register', '{pdf}', 'succeeded', now());
		INSERT INTO report.file (run_id, format, object_key, version_id, size, sha256)
		VALUES ('9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d', 'pdf', 'reports/r.pdf', 'r1', 3, encode(sha256('pdf'), 'hex'))`)
	if got := e.adminState(`SET ROLE report_definer; UPDATE report.file SET version_id = 'x'`); got != "PF029" {
		t.Errorf("a report file's version changed directly: %s", got)
	}
	mapping := `[{"key": "reports/r.pdf", "from": "r1", "to": "r2"}]`
	var n int
	if err := c.QueryRow(ctx, "SELECT report.restore_versions($1, $2, 'Ops Olga')", restoreRunID, mapping).Scan(&n); err != nil || n != 1 {
		t.Fatalf("report versions: %d %v", n, err)
	}
	rs := newRestoreStore()
	rs.add("reports/r.pdf", "r2", []byte("pdf"), time.Time{}, false)
	stores["report-store"] = rs
	rep, st = verify(full())
	if !rep.OK || st != "open" {
		t.Fatalf("after the repairs: %s %+v", st, rep)
	}
	if _, err := c.Exec(ctx, "SELECT report.restore_versions($1, $2, 'Ops Olga')", restoreRunID, `[{"key": "reports/r.pdf", "from": "r2", "to": "r3"}]`); err == nil {
		t.Error("report versions mapped while open")
	}
	if _, err := restorerun.Record(ctx, c, rep, "Ops Olga"); err == nil {
		t.Error("a verification recorded while open")
	}
	if got := e.adminQuery("SELECT count(*) FROM install.restore_checks('" + restoreRunID + "')"); got != "4" {
		t.Errorf("checks %s", got)
	}
}
