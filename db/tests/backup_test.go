package tests

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/backup"
	"github.com/rformer/fair-app/internal/backuprun"
	"github.com/rformer/fair-app/internal/objstore"
)

// backupStore is a versioned store for a backup's object copies.
type backupStore struct {
	objs []objstore.Object
	data map[string][]byte
	ret  map[string]time.Time
	hold map[string]bool
}

func (s *backupStore) List(context.Context, string) ([]objstore.Object, error) { return s.objs, nil }
func (s *backupStore) Open(_ context.Context, v objstore.Version) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(s.data[v.Key+"@"+v.VersionID])), nil
}
func (s *backupStore) RetainedUntil(_ context.Context, v objstore.Version) (time.Time, error) {
	return s.ret[v.Key+"@"+v.VersionID], nil
}
func (s *backupStore) LegalHold(_ context.Context, v objstore.Version) (bool, error) {
	return s.hold[v.Key+"@"+v.VersionID], nil
}

// F-014 T-24 (F-014-AC-35, AC-36, AC-37; design §3.11, §5): backup
// records. install.backup and install.backup_key are the definer's alone;
// a set is recorded running and moves once, to verified (with T, its
// components and manifest digest) or failed (a secret-looking reason
// withheld); a destination label that looks like a credential is refused;
// a signing key's public half is recorded once; backup.completed and
// backup.failed reach the trail in the finishing transaction. fairctl's
// run (backuprun.Run) writes a set at T to a directory, records it
// verified, and backuprun.Verify verifies it against the recorded key and
// digest.
func TestBackupRecords(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	for _, role := range []string{"app_rw", "app_posture", "app_gateway", "app_audit", "app_notify", "app_integrate", "app_migrator"} {
		for _, tbl := range []string{"backup", "backup_key"} {
			if got := e.adminState("SET ROLE " + role + "; PERFORM count(*) FROM install." + tbl); got != "42501" {
				t.Errorf("%s reads install.%s: %s", role, tbl, got)
			}
		}
	}
	for _, role := range []string{"app_rw", "app_posture", "app_gateway"} {
		if got := e.adminState("SET ROLE " + role + "; PERFORM install.begin_backup(gen_random_uuid(), 'data', 'manual', 'd', 'r', 'x')"); got != "42501" {
			t.Errorf("%s begins a backup: %s", role, got)
		}
	}
	c := installer(t, e)
	q := func(sql string, args ...any) string {
		t.Helper()
		var s string
		if err := c.QueryRow(ctx, sql, args...).Scan(&s); err != nil {
			return pgState(err)
		}
		return s
	}
	const id1, id2 = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	if got := q("SELECT install.begin_backup($1, 'data', 'manual', 's3:fair-backup/', 'v1', 'operator:Ops Olga')::text", id1); got != "PF035/not_installed" {
		t.Errorf("before an installation: %s", got)
	}
	if _, err := c.Exec(ctx, "SELECT install.record_installation($1, 'acme', 'self-hosted', 'Ops Olga')", testInstallation); err != nil {
		t.Fatal(err)
	}
	if got := q("SELECT install.begin_backup($1, 'data', 'manual', 'https://AKIAABCDEFGH:secret@s3.example/b', 'v1', 'operator:Ops Olga')::text", id1); got != "PF035/secret" {
		t.Errorf("a credential in the destination: %s", got)
	}
	for _, id := range []string{id1, id2} {
		if got := q("SELECT install.begin_backup($1, 'data', 'scheduled', 's3:fair-backup/', 'v1', 'system:backup')::text", id); got != "" {
			t.Fatalf("begin: %s", got)
		}
	}
	digest := strings.Repeat("ab", 32)
	if got := q(`SELECT install.finish_backup($1, now(), '[{"name":"postgres","kind":"pg-index"}]', $2)::text`, id1, digest); got != "" {
		t.Fatalf("finish: %s", got)
	}
	if got := q(`SELECT install.finish_backup($1, now(), '[]', $2)::text`, id1, digest); got != "PF035/not_running" {
		t.Errorf("finished twice: %s", got)
	}
	if got := q("SELECT install.fail_backup($1, 's3 refused Authorization: Bearer abcdefghijklmnopqrstuvwx')::text", id2); got != "" {
		t.Fatalf("fail: %s", got)
	}
	if got := e.adminQuery("SELECT error FROM install.backup WHERE set_id = '" + id2 + "'"); strings.Contains(got, "abcdefghijklmnop") {
		t.Errorf("a secret-looking failure was kept: %s", got)
	}
	for name, sql := range map[string]string{
		"a record changed":    "UPDATE install.backup SET destination = 'x'",
		"a record deleted":    "DELETE FROM install.backup",
		"a verified reopened": "UPDATE install.backup SET state = 'running', finished_at = NULL WHERE set_id = '" + id1 + "'",
		"records truncated":   "TRUNCATE install.backup",
	} {
		if got := e.adminState("SET ROLE install_definer; " + sql); got != "PF035" && got != "42501" {
			t.Errorf("%s: %s", name, got)
		}
	}
	if got := e.adminQuery(`SELECT string_agg((body->>'type') || ':' || (body->>'severity') || ':' || (body->>'target'), ',' ORDER BY id)
		FROM audit.intake WHERE body->>'type' LIKE 'backup.%'`); got != "backup.completed:info:backup:"+id1+",backup.failed:high:backup:"+id2 {
		t.Errorf("backup events: %s", got)
	}

	// Signing keys: once; another key under the same id refused.
	k1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kid, _ := backup.SigningKeyID(&k1.PublicKey)
	pem1, _ := backuprun.PublicPEM(&k1.PublicKey)
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pem2, _ := backuprun.PublicPEM(&k2.PublicKey)
	for i, want := range []string{"", "", "PF035/immutable"} {
		p := []string{pem1, pem1, pem2}[i]
		if got := q("SELECT install.record_backup_key($1, $2)::text", kid, p); got != want {
			t.Errorf("record key %d: %s", i, got)
		}
	}

	// fairctl's run against the database: a set at T in a directory.
	bk := make([]byte, backup.KeySize)
	ek := make([]byte, backup.KeySize)
	_, _ = rand.Read(bk)
	_, _ = rand.Read(ek)
	st := &backupStore{data: map[string][]byte{}, ret: map[string]time.Time{}, hold: map[string]bool{}}
	until := time.Now().Add(400 * 24 * time.Hour).UTC().Truncate(time.Second)
	st.objs = []objstore.Object{{Version: objstore.Version{Key: "segments/i/1.jsonl.gz", VersionID: "v1"}, Size: 5, LastModified: time.Now().Add(-time.Hour)}}
	st.data["segments/i/1.jsonl.gz@v1"], st.ret["segments/i/1.jsonl.gz@v1"], st.hold["segments/i/1.jsonl.gz@v1"] = []byte("hello"), until, true
	d, err := backup.NewDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r, err := backuprun.Run(ctx, backuprun.Job{DB: c, Destination: d, Stores: []backuprun.Store{{Name: "audit-store", Store: st}},
		BackupKey: bk, Signer: k1, EscrowKey: ek, Release: "v1", Actor: "operator:Ops Olga"})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := backuprun.Get(ctx, c, r.SetID)
	if err != nil || rec.State != "verified" || *rec.ManifestDigest != r.ManifestDigest || rec.Destination != d.Label() {
		t.Fatalf("record %+v, %v", rec, err)
	}
	v, err := backuprun.Verify(ctx, backuprun.VerifyJob{DB: c, Destination: d, WrappingKey: bk, SetID: r.SetID})
	if err != nil {
		t.Fatal(err)
	}
	if v.Report.Chunks == 0 {
		t.Fatalf("verification %+v", v.Report)
	}
	s, err := backup.Open(ctx, d, r.SetID, backup.Trust{SigningKey: &k1.PublicKey, WrappingKey: bk, InstallationID: testInstallation, Purpose: backup.PurposeData})
	if err != nil {
		t.Fatal(err)
	}
	_, comp, ok := s.Manifest().Component("objects/audit-store")
	if !ok || len(comp.Objects) != 1 || !comp.Objects[0].LegalHold || !comp.Objects[0].RetainUntil.Equal(until) {
		t.Fatalf("objects %+v", comp)
	}
	if _, _, ok := s.Manifest().Component("configuration/install"); !ok {
		t.Error("no configuration")
	}
	list, err := backuprun.List(ctx, c, 10)
	if err != nil || len(list) != 3 {
		t.Fatalf("list %d, %v", len(list), err)
	}
}
