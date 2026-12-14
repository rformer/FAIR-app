package decommission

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

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pubKey(t *testing.T, purpose string, k *ecdsa.PrivateKey) Key {
	t.Helper()
	id, err := KeyID(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	p, err := PublicPEM(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return Key{Purpose: purpose, KeyID: id, PublicKey: p}
}

const testInstallation = "8b0c3f4e-1d2a-4b5c-9e8f-0a1b2c3d4e5f"

// sampleRecord is a complete record signed by export.
func sampleRecord(t *testing.T, export *ecdsa.PrivateKey) Record {
	t.Helper()
	start := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	end := start.Add(3 * time.Hour)
	until := start.AddDate(7, 0, 0)
	var xs []Export
	for _, k := range RequiredExports {
		xs = append(xs, Export{Kind: k, File: FileOf(k), SHA256: strings.Repeat("a", 64), Size: 1024, VerifiedAt: start.Add(time.Hour)})
	}
	return Record{Format: Format, InstallationID: testInstallation, CustomerID: "customer-1", Mode: "self-hosted", Release: "1.4.0",
		Operator: "Robin Admin", StartedAt: start, CompletedAt: end, FinalExports: xs,
		Trail: Trail{LastSegment: 41, LastSeq: 9000, ChainHash: strings.Repeat("b", 64),
			Checkpoint: Checkpoint{Statement: json.RawMessage(`{"segment":41,"seq_to":9000}`), Signature: "c2ln"}, Archives: 41,
			FinalEvents: []FinalEvent{{Type: "audit.checkpoint", Time: end, Target: "segment:41", Attributes: map[string]string{"segment": "41"}}}},
		Destroyed: []Item{{Kind: ItemDatabase, Name: "the platform's database", Location: "database fair on db.example", At: &end},
			{Kind: ItemKey, Name: "posture-export-key", Location: "secret fair-platform/posture-export-key", At: &end}},
		Kept: []Item{{Kind: ItemAuditArchive, Name: "segment 1", Location: "audit-store: segments/x/1.jsonl.gz version v1", Until: &until},
			{Kind: ItemObjectVersion, Name: "held", Location: "audit-worm", LegalHold: true}},
		PublicKeys: []Key{pubKey(t, KeyCheckpoint, newKey(t)), pubKey(t, KeyBackupSigning, newKey(t)), pubKey(t, KeyExport, export)}}
}

func schema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	sb, err := os.ReadFile(filepath.Join("..", "..", "docs", "formats", "fair-decommission-record-v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	sd, err := jsonschema.UnmarshalJSON(bytes.NewReader(sb))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("fair-decommission-record-v1.schema.json", sd); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("fair-decommission-record-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// F-014 T-30 (AC-50; design §3.14): the decommissioning record is signed
// with the export signing key over its canonical bytes; it verifies with
// the export key it lists or a pinned one, and is refused when altered,
// signed by another key, pinned to another key, incomplete (a required
// final export, the trail's end, the export key, a destruction time) or
// not of its format; it matches its schema.
func TestDecommissionRecord(t *testing.T) {
	export := newKey(t)
	r := sampleRecord(t, export)
	f, err := Sign(r, export)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := f.Encode()
	if err != nil {
		t.Fatal(err)
	}
	v, err := Verify(raw, nil)
	if err != nil || v.Pinned || v.Record.InstallationID != testInstallation || len(v.Record.FinalExports) != len(RequiredExports) {
		t.Fatalf("the record does not verify with its own export key: %v %+v", err, v)
	}
	if v, err = Verify(raw, &export.PublicKey); err != nil || !v.Pinned {
		t.Fatalf("the record does not verify pinned: %v", err)
	}
	if _, err := Verify(raw, &newKey(t).PublicKey); err == nil {
		t.Error("a record verified against another pinned key")
	}

	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema(t).Validate(inst); err != nil {
		t.Fatalf("schema: %v\n%s", err, raw)
	}

	// Altered after signing: every field is covered.
	for _, alter := range []struct{ from, to string }{
		{`"customer_id": "customer-1"`, `"customer_id": "customer-2"`},
		{strings.Repeat("a", 64), strings.Repeat("d", 64)},
		{`"legal_hold": true`, `"legal_hold": false`},
		{`"segment": 41`, `"segment": 40`},
	} {
		bad := bytes.Replace(raw, []byte(alter.from), []byte(alter.to), 1)
		if bytes.Equal(bad, raw) {
			t.Fatalf("the sample does not contain %s", alter.from)
		}
		if _, err := Verify(bad, nil); err == nil {
			t.Errorf("an altered record verified (%s)", alter.to)
		}
	}
	// Re-signed by another key, which it then lists: refused pinned.
	other := newKey(t)
	r2 := sampleRecord(t, other)
	f2, err := Sign(r2, other)
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := f2.Encode()
	if _, err := Verify(raw2, &export.PublicKey); err == nil {
		t.Error("a record signed by another key verified against the pinned key")
	}
	// The key id must be the signer's.
	var ff File
	_ = json.Unmarshal(raw, &ff)
	ff.KeyID = r.PublicKeys[0].KeyID
	b, _ := ff.Encode()
	if _, err := Verify(b, nil); err == nil {
		t.Error("a record verified with another key_id")
	}
	// Unknown fields, trailing data and no signature are refused.
	for name, bad := range map[string][]byte{
		"unknown field": bytes.Replace(raw, []byte(`"key_id"`), []byte(`"extra": 1, "key_id"`), 1),
		"trailing":      append(append([]byte{}, raw...), []byte("{}")...),
		"unsigned":      bytes.Replace(raw, []byte(`"signature": "`+f.Signature+`"`), []byte(`"signature": ""`), 1),
	} {
		if _, err := Verify(bad, nil); err == nil {
			t.Errorf("%s: verified", name)
		}
	}

	// Sign refuses an incomplete record and a key the record does not list.
	if _, err := Sign(r, other); err == nil {
		t.Error("signed with a key that is not the record's export key")
	}
	for name, mutate := range map[string]func(*Record){
		"missing export":   func(r *Record) { r.FinalExports = r.FinalExports[1:] },
		"no trail end":     func(r *Record) { r.Trail.ChainHash = "" },
		"no export key":    func(r *Record) { r.PublicKeys = r.PublicKeys[:2] },
		"no destroyed at":  func(r *Record) { r.Destroyed[0].At = nil },
		"kept with at":     func(r *Record) { r.Kept[0].At = r.Destroyed[0].At },
		"format":           func(r *Record) { r.Format = "fair.decommission-record.v2" },
		"installation":     func(r *Record) { r.InstallationID = "not-a-uuid" },
		"completed before": func(r *Record) { r.CompletedAt = r.StartedAt.Add(-time.Second) },
		"wrong key id":     func(r *Record) { r.PublicKeys[2].KeyID = strings.Repeat("e", 64) },
		"unverified":       func(r *Record) { r.FinalExports[0].VerifiedAt = time.Time{} },
	} {
		bad := sampleRecord(t, export)
		mutate(&bad)
		if _, err := Sign(bad, export); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}
