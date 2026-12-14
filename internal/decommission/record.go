// Package decommission is fairctl's decommissioning (F-014 T-30;
// F-014-AC-48 to AC-50; design §3.14): the final exports taken and
// verified before anything is destroyed (TakeExports), the destruction itself
// (Destroy: refused without a verified final export, while a legal hold is
// active or while records would leave their retention, keys last) and the
// signed decommissioning record (fair.decommission-record.v1,
// docs/formats/fair-decommission-record-v1.md).
package decommission

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/profilepkg"
)

// Format names the decommissioning record.
const Format = "fair.decommission-record.v1"

// MaxRecord bounds a record file.
const MaxRecord = 16 << 20

// Record is the decommissioning record (AC-50): what was destroyed and
// when, what is kept and until when, the final exports' digests and the
// public keys that verify what is kept.
type Record struct {
	Format         string    `json:"format"`
	InstallationID string    `json:"installation_id"`
	CustomerID     string    `json:"customer_id"`
	Mode           string    `json:"mode"`
	Release        string    `json:"release"`
	Operator       string    `json:"operator"`
	StartedAt      time.Time `json:"started_at"`
	CompletedAt    time.Time `json:"completed_at"`
	FinalExports   []Export  `json:"final_exports"`
	Trail          Trail     `json:"trail"`
	Destroyed      []Item    `json:"destroyed"`
	Kept           []Item    `json:"kept"`
	PublicKeys     []Key     `json:"public_keys"`
}

// Export is one final export (AC-48), verified before destruction.
type Export struct {
	Kind       string    `json:"kind"`
	File       string    `json:"file"`
	SHA256     string    `json:"sha256"`
	Size       int64     `json:"size"`
	VerifiedAt time.Time `json:"verified_at"`
}

// Trail is where the audit trail ends: its last checkpoint, the archives
// that hold it, and the final run's own events, which no later segment can
// hold.
type Trail struct {
	LastSegment uint64       `json:"last_segment"`
	LastSeq     uint64       `json:"last_seq"`
	ChainHash   string       `json:"chain_hash"`
	Checkpoint  Checkpoint   `json:"checkpoint"`
	Archives    int          `json:"archives"`
	FinalEvents []FinalEvent `json:"final_events"`
}

// Checkpoint is the last signed checkpoint (the evidence format's).
type Checkpoint struct {
	Statement json.RawMessage `json:"statement"`
	Signature string          `json:"signature"`
}

// FinalEvent is one of the final run's events.
type FinalEvent struct {
	Type       string            `json:"type"`
	Time       time.Time         `json:"time"`
	Target     string            `json:"target"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// Item kinds.
const (
	ItemDatabase       = "database"
	ItemObjectVersion  = "object_version"
	ItemKey            = "key"
	ItemAuditArchive   = "audit_archive"
	ItemClusterObjects = "cluster_objects"
)

// Item is something destroyed (At) or kept (Until, or a legal hold).
type Item struct {
	Kind      string     `json:"kind"`
	Name      string     `json:"name"`
	Location  string     `json:"location"`
	At        *time.Time `json:"at,omitempty"`
	Until     *time.Time `json:"until,omitempty"`
	LegalHold bool       `json:"legal_hold,omitempty"`
	Note      string     `json:"note,omitempty"`
}

// Key purposes.
const (
	KeyCheckpoint    = "checkpoint"
	KeyExport        = "export"
	KeyBackupSigning = "backup_signing"
)

// Key is a public key kept to verify what remains.
type Key struct {
	Purpose   string `json:"purpose"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
}

// File is the signed record.
type File struct {
	Record    Record `json:"record"`
	Signature string `json:"signature"`
	KeyID     string `json:"key_id"`
}

// KeyID is the hex SHA-256 of a public key's SubjectPublicKeyInfo.
func KeyID(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:]), nil
}

// PublicPEM is a public key's PEM.
func PublicPEM(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// ParsePublic reads a PEM public key (ECDSA P-256).
func ParsePublic(b []byte) (*ecdsa.PublicKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return nil, errors.New("decommission: not a PEM public key")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok || pub.Curve.Params().Name != "P-256" {
		return nil, errors.New("decommission: not an ECDSA P-256 key")
	}
	return pub, nil
}

var (
	uuidRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hexRE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	kindRE   = regexp.MustCompile(`^[a-z][a-z0-9_.:-]{0,63}$`)
	fileRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	itemKind = []string{ItemDatabase, ItemObjectVersion, ItemKey, ItemAuditArchive, ItemClusterObjects}
)

// Check validates a record: every field AC-50 names, each item destroyed
// with a time or kept with a time or a hold, the export key among the
// public keys, every required final export.
func (r *Record) Check() error {
	var p []string
	bad := func(f string, a ...any) { p = append(p, fmt.Sprintf(f, a...)) }
	if r.Format != Format {
		bad("format is %q, not %s", r.Format, Format)
	}
	if !uuidRE.MatchString(r.InstallationID) {
		bad("installation_id is not a lower-case UUID")
	}
	if r.CustomerID == "" || r.Release == "" || strings.TrimSpace(r.Operator) == "" {
		bad("customer_id, release and operator are required")
	}
	if !slices.Contains([]string{"saas", "self-hosted", "air-gapped"}, r.Mode) {
		bad("mode %q", r.Mode)
	}
	if r.StartedAt.IsZero() || r.CompletedAt.Before(r.StartedAt) {
		bad("started_at and completed_at: completed after started")
	}
	kinds := map[string]bool{}
	for i, e := range r.FinalExports {
		if !kindRE.MatchString(e.Kind) || !fileRE.MatchString(e.File) || !hexRE.MatchString(e.SHA256) || e.Size < 0 || e.VerifiedAt.IsZero() {
			bad("final_exports[%d] is not a verified export (kind, file, sha256, size, verified_at)", i)
		}
		kinds[e.Kind] = true
	}
	for _, k := range RequiredExports {
		if !kinds[k] {
			bad("final export %s is missing", k)
		}
	}
	if !hexRE.MatchString(r.Trail.ChainHash) || len(r.Trail.Checkpoint.Statement) == 0 || r.Trail.Checkpoint.Signature == "" {
		bad("trail: the last checkpoint and its chain hash are required")
	}
	for name, items := range map[string][]Item{"destroyed": r.Destroyed, "kept": r.Kept} {
		for i, it := range items {
			if !slices.Contains(itemKind, it.Kind) || it.Name == "" {
				bad("%s[%d]: kind and name are required", name, i)
			}
			if name == "destroyed" && (it.At == nil || it.Until != nil) {
				bad("destroyed[%d] has no destruction time", i)
			}
			if name == "kept" && it.At != nil {
				bad("kept[%d] has a destruction time", i)
			}
		}
	}
	export := false
	for i, k := range r.PublicKeys {
		pub, err := ParsePublic([]byte(k.PublicKey))
		if err != nil {
			bad("public_keys[%d]: %v", i, err)
			continue
		}
		if id, _ := KeyID(pub); id != k.KeyID {
			bad("public_keys[%d]: key_id is not the key's", i)
		}
		if !slices.Contains([]string{KeyCheckpoint, KeyExport, KeyBackupSigning}, k.Purpose) {
			bad("public_keys[%d]: purpose %q", i, k.Purpose)
		}
		export = export || k.Purpose == KeyExport
	}
	if !export {
		bad("public_keys: the export key that signs the record is required")
	}
	if len(p) > 0 {
		return fmt.Errorf("decommission: the record is not valid: %s", strings.Join(p, "; "))
	}
	return nil
}

// Sign checks the record and signs its canonical bytes (profilepkg.Encode)
// with the export signing key, before that key is destroyed (AC-50).
func Sign(r Record, key *ecdsa.PrivateKey) (File, error) {
	if err := r.Check(); err != nil {
		return File{}, err
	}
	id, err := KeyID(&key.PublicKey)
	if err != nil {
		return File{}, err
	}
	listed := slices.ContainsFunc(r.PublicKeys, func(k Key) bool { return k.Purpose == KeyExport && k.KeyID == id })
	if !listed {
		return File{}, errors.New("decommission: the signing key is not the record's export key")
	}
	b, err := profilepkg.Encode(r)
	if err != nil {
		return File{}, err
	}
	sig, err := profilepkg.Sign(key, b)
	if err != nil {
		return File{}, err
	}
	return File{Record: r, Signature: strings.TrimSpace(string(sig)), KeyID: id}, nil
}

// Encode writes the file (profilepkg.Encode's form).
func (f File) Encode() ([]byte, error) { return profilepkg.Encode(f) }

// Verified is a verified record: Pinned when checked against a key given
// separately, not only the record's own export key.
type Verified struct {
	Record Record
	KeyID  string
	Pinned bool
}

// Verify decodes a record file strictly and checks its signature over the
// record's canonical bytes: with pub when given (pinned), else with the
// export key the record lists. A record altered after signing, signed by
// another key or not valid is refused.
func Verify(raw []byte, pub *ecdsa.PublicKey) (Verified, error) {
	var v Verified
	if len(raw) > MaxRecord {
		return v, errors.New("decommission: the record file is too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return v, fmt.Errorf("decommission: not a record file: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return v, errors.New("decommission: trailing data after the record")
	}
	if f.Signature == "" || f.KeyID == "" {
		return v, errors.New("decommission: the record is not signed")
	}
	if pub == nil {
		for _, k := range f.Record.PublicKeys {
			if k.Purpose == KeyExport && k.KeyID == f.KeyID {
				if pub, _ = ParsePublic([]byte(k.PublicKey)); pub != nil {
					break
				}
			}
		}
		if pub == nil {
			return v, errors.New("decommission: the record lists no export key with its key_id")
		}
	} else {
		v.Pinned = true
	}
	id, err := KeyID(pub)
	if err != nil {
		return v, err
	}
	if id != f.KeyID {
		return v, errors.New("decommission: the record is signed by another key")
	}
	b, err := profilepkg.Encode(f.Record)
	if err != nil {
		return v, err
	}
	if err := profilepkg.VerifySignature(pub, b, []byte(f.Signature)); err != nil {
		return v, errors.New("decommission: the signature does not verify: the record was altered or signed by another key")
	}
	if err := f.Record.Check(); err != nil {
		return v, err
	}
	v.Record, v.KeyID = f.Record, id
	return v, nil
}
