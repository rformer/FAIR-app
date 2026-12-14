package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/decommission"
	"github.com/rformer/fair-app/internal/installer"
	provisionpkg "github.com/rformer/fair-app/internal/provision"
)

func signedRecord(t *testing.T, dir string) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := decommission.KeyID(&k.PublicKey)
	pem, _ := decommission.PublicPEM(&k.PublicKey)
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	until := at.AddDate(7, 0, 0)
	r := decommission.Record{Format: decommission.Format, InstallationID: "8b0c3f4e-1d2a-4b5c-9e8f-0a1b2c3d4e5f", CustomerID: "c-1", Mode: "air-gapped",
		Release: "1.4.0", Operator: "Robin Admin", StartedAt: at.Add(-time.Hour), CompletedAt: at,
		Trail: decommission.Trail{LastSegment: 3, LastSeq: 30, ChainHash: strings.Repeat("a", 64),
			Checkpoint: decommission.Checkpoint{Statement: json.RawMessage(`{"segment":3}`), Signature: "c2ln"}, Archives: 3},
		Destroyed:  []decommission.Item{{Kind: decommission.ItemDatabase, Name: "the platform's database", Location: "database fair", At: &at}},
		Kept:       []decommission.Item{{Kind: decommission.ItemAuditArchive, Name: "segment 1", Location: "audit-store", Until: &until}},
		PublicKeys: []decommission.Key{{Purpose: decommission.KeyExport, KeyID: id, PublicKey: pem}}}
	for _, kind := range decommission.RequiredExports {
		r.FinalExports = append(r.FinalExports, decommission.Export{Kind: kind, File: decommission.FileOf(kind), SHA256: strings.Repeat("b", 64), Size: 1, VerifiedAt: at})
	}
	f, err := decommission.Sign(r, k)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := f.Encode()
	if err := os.WriteFile(filepath.Join(dir, decommission.RecordFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return k
}

// F-014 T-30 (AC-50, AC-54): decommission record verifies the signed
// record destroy wrote (against the record's own export key, or pinned
// with -key), prints it as text or one JSON document, and refuses an
// altered record, another key or a missing one with exit 1.
func TestDecommissionRecordCmd(t *testing.T) {
	dir := t.TempDir()
	k := signedRecord(t, dir)
	r := fairctl(t, nil, "decommission", "record", "-dir", dir)
	noEscapes(t, r)
	if r.code != exitOK || !strings.Contains(r.stdout, "the decommissioning record verifies against the export key the record lists") ||
		!strings.Contains(r.stdout, "segment 1 (audit-store) until 2033-12-01T12:00:00Z") {
		t.Fatalf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	pub, _ := decommission.PublicPEM(&k.PublicKey)
	keyFile := filepath.Join(t.TempDir(), "export.pem")
	_ = os.WriteFile(keyFile, []byte(pub), 0o600)
	out := filepath.Join(t.TempDir(), "copy.json")
	r = fairctl(t, nil, "decommission", "record", "-dir", dir, "-key", keyFile, "-out", out, "-output", "json")
	var doc struct {
		Command string              `json:"command"`
		OK      bool                `json:"ok"`
		Record  decommission.Record `json:"record"`
	}
	if r.code != exitOK || json.Unmarshal([]byte(r.stdout), &doc) != nil || !doc.OK || doc.Record.Mode != "air-gapped" {
		t.Fatalf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if b, err := os.ReadFile(out); err != nil || len(b) == 0 { // #nosec G304 -- a test file in t.TempDir()
		t.Errorf("-out: %v", err)
	}
	// Another key, an altered record, no record.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	op, _ := decommission.PublicPEM(&other.PublicKey)
	_ = os.WriteFile(keyFile, []byte(op), 0o600)
	if r = fairctl(t, nil, "decommission", "record", "-dir", dir, "-key", keyFile); r.code != exitRefused {
		t.Errorf("another key: exit %d", r.code)
	}
	p := filepath.Join(dir, decommission.RecordFile)
	b, _ := os.ReadFile(p)                                                            // #nosec G304 -- a test file in t.TempDir()
	_ = os.WriteFile(p, bytes.Replace(b, []byte(`"c-1"`), []byte(`"c-2"`), 1), 0o600) // #nosec G703 -- a test file in t.TempDir()
	if r = fairctl(t, nil, "decommission", "record", "-dir", dir); r.code != exitRefused || !strings.Contains(r.stderr, "altered") {
		t.Errorf("altered: exit %d %s", r.code, r.stderr)
	}
	if r = fairctl(t, nil, "decommission", "record", "-dir", t.TempDir()); r.code != exitRefused {
		t.Errorf("no record: exit %d", r.code)
	}
	if r = fairctl(t, nil, "decommission", "record"); r.code != exitUsage {
		t.Errorf("no -dir: exit %d", r.code)
	}
}

// F-014 T-30 (AC-49): the commands that reach the installation need the
// decisions file and their own flags; destroy refuses identifiers that
// differ before it touches anything.
func TestDecommissionUsage(t *testing.T) {
	decisions := decisionsFile(t, nil)
	old := backupEnv
	t.Cleanup(func() { backupEnv = old })
	backupEnv = func(d *installer.Decisions, _ kubeFlags) (*provisionpkg.Env, error) {
		return &provisionpkg.Env{Decisions: d}, nil // no cluster: nothing may be reached
	}
	for _, args := range [][]string{
		{"uninstall"},
		{"decommission", "export", "-decisions", decisions},
		{"decommission", "export", "-decisions", decisions, "-dir", "d", "-api", "http://plain", "-client-id", "c", "-client-secret-file", "f", "-reason", "r"},
		{"decommission", "destroy", "-decisions", decisions, "-dir", "d"},
	} {
		if r := fairctl(t, nil, args...); r.code != exitUsage {
			t.Errorf("%v: exit %d %s", args, r.code, r.stderr)
		}
	}
	r := fairctl(t, nil, "decommission", "destroy", "-decisions", decisions, "-dir", t.TempDir(), "-installation", "a", "-confirm", "b")
	if r.code != exitRefused || !strings.Contains(r.stderr, "names the installation twice") {
		t.Errorf("mismatched confirmation: exit %d %s", r.code, r.stderr)
	}
}
