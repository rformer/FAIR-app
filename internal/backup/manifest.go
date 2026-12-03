package backup

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/rformer/fair-app/internal/profilepkg"
)

// Manifest is a backup set's manifest (docs/formats/fair-backup-v1.md).
// Its canonical bytes (Encode) are what is signed and digested.
type Manifest struct {
	Format         string `json:"format"`
	SetID          string `json:"set_id"`
	Purpose        string `json:"purpose"`
	InstallationID string `json:"installation_id"`
	// Time is T, the point in time the set restores to.
	Time      time.Time `json:"time"`
	CreatedAt time.Time `json:"created_at"`
	// Release is the platform release that wrote the set.
	Release      string      `json:"release"`
	Encryption   Encryption  `json:"encryption"`
	SigningKeyID string      `json:"signing_key_id"`
	Components   []Component `json:"components"`
}

// Encryption names the algorithms and the chunk size.
type Encryption struct {
	Cipher    string `json:"cipher"`
	KDF       string `json:"kdf"`
	KeyWrap   string `json:"key_wrap"`
	ChunkSize int64  `json:"chunk_size"`
}

// Component is one stream of the set (a base backup, a WAL range, a
// store's objects, the configuration, a key store snapshot).
type Component struct {
	Name       string            `json:"name"`
	Kind       string            `json:"kind"`
	Attributes map[string]string `json:"attributes,omitempty"`
	DataKey    WrappedKey        `json:"data_key"`
	// Size is the plaintext length.
	Size    int64          `json:"size"`
	Chunks  []Chunk        `json:"chunks"`
	Objects []StoredObject `json:"objects,omitempty"`
}

// WrappedKey is a component's data key wrapped under the key named by
// WrappingKeyID (KeyID).
type WrappedKey struct {
	WrappingKeyID string `json:"wrapping_key_id"`
	Wrapped       string `json:"wrapped"` // base64: nonce, ciphertext, tag
}

// Chunk is one encrypted chunk as stored.
type Chunk struct {
	Object  string `json:"object"`
	Version string `json:"version,omitempty"` // the destination's version id, where it has them
	Size    int64  `json:"size"`              // plaintext bytes
	Stored  int64  `json:"stored"`            // stored bytes: Size + Overhead
	SHA256  string `json:"sha256"`            // of the stored bytes
}

// StoredObject is one version of a store's object listed in a component
// (design §3.11): where it came from, its digest, retention and hold, and
// where its bytes are in the component's plaintext.
type StoredObject struct {
	Store       string     `json:"store"`
	Key         string     `json:"key"`
	VersionID   string     `json:"version_id"`
	SHA256      string     `json:"sha256"`
	Size        int64      `json:"size"`
	Offset      int64      `json:"offset"`
	RetainUntil *time.Time `json:"retain_until,omitempty"`
	LegalHold   bool       `json:"legal_hold"`
}

var (
	uuidRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	nameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}(/[a-z0-9][a-z0-9._-]{0,63}){0,3}$`)
	kindRE   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	attrRE   = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	keyIDRE  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	textRE   = regexp.MustCompile(`^[\x21-\x7e]{1,128}$`)
)

// ManifestName is a set's manifest, relative to the destination.
func ManifestName(setID string) string { return setID + "/manifest.json" }

// SignatureName is the manifest's detached signature, written last.
func SignatureName(setID string) string { return setID + "/manifest.json.sig" }

// ChunkName is chunk k of component c: the only name a manifest may give
// it, so a manifest cannot point at another set's chunks.
func ChunkName(setID string, c, k int) string {
	return fmt.Sprintf("%s/chunks/%06d/%08d", setID, c, k)
}

// Encode returns the manifest's canonical bytes (profilepkg.Encode: keys
// in order, two-space indent, a final newline).
func (m *Manifest) Encode() ([]byte, error) { return profilepkg.Encode(m) }

// Digest is the hex SHA-256 of canonical manifest bytes (recorded as
// install.backup's manifest digest).
func Digest(b []byte) string { return profilepkg.Digest(b) }

// Sign returns the detached signature over canonical manifest bytes.
func Sign(key *ecdsa.PrivateKey, b []byte) ([]byte, error) { return profilepkg.Sign(key, b) }

// VerifyManifest checks the signature over the manifest's bytes with the
// trusted key before anything else, then decodes and validates them.
func VerifyManifest(pub *ecdsa.PublicKey, b, sig []byte) (*Manifest, error) {
	if pub == nil {
		return nil, fmt.Errorf("%w: no trusted signing key", ErrSignature)
	}
	if err := profilepkg.VerifySignature(pub, b, sig); err != nil {
		return nil, ErrSignature
	}
	m, err := DecodeManifest(b)
	if err != nil {
		return nil, err
	}
	id, err := SigningKeyID(pub)
	if err != nil || id != m.SigningKeyID {
		return nil, fmt.Errorf("%w: the manifest names signing key %s", ErrSignature, m.SigningKeyID)
	}
	return m, nil
}

// DecodeManifest decodes strictly (unknown fields, trailing data and
// non-canonical bytes refused) and validates. It checks no signature.
func DecodeManifest(b []byte) (*Manifest, error) {
	if len(b) > MaxManifest {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrFormat, MaxManifest)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data", ErrFormat)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if c, err := m.Encode(); err != nil || !bytes.Equal(c, b) {
		return nil, fmt.Errorf("%w: not in canonical form", ErrFormat)
	}
	return &m, nil
}

// Validate checks the manifest's structure: identifiers, algorithms, the
// chunk layout (names, sizes, order) and the listings.
func (m *Manifest) Validate() error {
	var errs []error
	bad := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	if m.Format != Format {
		bad("format %q, want %q", m.Format, Format)
	}
	if !uuidRE.MatchString(m.SetID) {
		bad("set_id %q is not a UUID", m.SetID)
	}
	if m.Purpose != PurposeData && m.Purpose != PurposeKeys {
		bad("purpose %q is neither %q nor %q", m.Purpose, PurposeData, PurposeKeys)
	}
	if !uuidRE.MatchString(m.InstallationID) {
		bad("installation_id %q is not a UUID", m.InstallationID)
	}
	if m.Time.IsZero() || m.Time.Location() != time.UTC {
		bad("time must be set, in UTC")
	}
	if m.CreatedAt.IsZero() || m.CreatedAt.Location() != time.UTC {
		bad("created_at must be set, in UTC")
	}
	if !textRE.MatchString(m.Release) {
		bad("release %q is required (printable, no spaces)", m.Release)
	}
	e := m.Encryption
	if e.Cipher != CipherAES256GCM || e.KDF != KDFHKDFSHA256 || e.KeyWrap != KeyWrapAES256 {
		bad("encryption %s/%s/%s is not %s/%s/%s", e.Cipher, e.KDF, e.KeyWrap, CipherAES256GCM, KDFHKDFSHA256, KeyWrapAES256)
	}
	if e.ChunkSize < MinChunkSize || e.ChunkSize > MaxChunkSize {
		bad("chunk_size %d is outside %d to %d", e.ChunkSize, MinChunkSize, MaxChunkSize)
	}
	if !sha256RE.MatchString(m.SigningKeyID) {
		bad("signing_key_id %q is not a SHA-256", m.SigningKeyID)
	}
	if len(m.Components) == 0 || len(m.Components) > MaxComponents {
		bad("a set has 1 to %d components, not %d", MaxComponents, len(m.Components))
	}
	names := map[string]bool{}
	for i := range m.Components {
		c := &m.Components[i]
		at := fmt.Sprintf("components[%d]", i)
		if !nameRE.MatchString(c.Name) || names[c.Name] {
			bad("%s: name %q is not a unique component name", at, c.Name)
		}
		names[c.Name] = true
		if !kindRE.MatchString(c.Kind) {
			bad("%s: kind %q", at, c.Kind)
		}
		for k, v := range c.Attributes {
			if !attrRE.MatchString(k) || len(v) > 1024 {
				bad("%s: attribute %q", at, k)
			}
		}
		if !keyIDRE.MatchString(c.DataKey.WrappingKeyID) {
			bad("%s: wrapping_key_id %q", at, c.DataKey.WrappingKeyID)
		}
		if w, err := base64.StdEncoding.DecodeString(c.DataKey.Wrapped); err != nil || len(w) != KeySize+Overhead {
			bad("%s: wrapped data key is not a wrapped 256-bit key", at)
		}
		if len(c.Chunks) == 0 {
			bad("%s: no chunks", at)
		}
		var total int64
		for k, ch := range c.Chunks {
			cat := fmt.Sprintf("%s.chunks[%d]", at, k)
			if ch.Object != ChunkName(m.SetID, i, k) {
				bad("%s: object %q, want %q", cat, ch.Object, ChunkName(m.SetID, i, k))
			}
			if len(ch.Version) > 1024 {
				bad("%s: version too long", cat)
			}
			last := k == len(c.Chunks)-1
			switch {
			case !last && ch.Size != e.ChunkSize:
				bad("%s: size %d, want the chunk size %d", cat, ch.Size, e.ChunkSize)
			case last && (ch.Size < 0 || ch.Size > e.ChunkSize || (ch.Size == 0 && k > 0)):
				bad("%s: last chunk size %d", cat, ch.Size)
			}
			if ch.Stored != ch.Size+Overhead {
				bad("%s: stored %d, want %d", cat, ch.Stored, ch.Size+Overhead)
			}
			if !sha256RE.MatchString(ch.SHA256) {
				bad("%s: sha256 %q", cat, ch.SHA256)
			}
			total += ch.Size
		}
		if total != c.Size {
			bad("%s: size %d, chunks hold %d", at, c.Size, total)
		}
		for j, o := range c.Objects {
			oat := fmt.Sprintf("%s.objects[%d]", at, j)
			if o.Store == "" || o.Key == "" || !sha256RE.MatchString(o.SHA256) || o.Size < 0 || o.Offset < 0 || o.Offset+o.Size > c.Size {
				bad("%s: store, key, sha256 and a range inside the component are required", oat)
			}
			if o.RetainUntil != nil && o.RetainUntil.Location() != time.UTC {
				bad("%s: retain_until must be UTC", oat)
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: %w", ErrFormat, errors.Join(errs...))
	}
	return nil
}

// Component returns the named component.
func (m *Manifest) Component(name string) (int, *Component, bool) {
	for i := range m.Components {
		if m.Components[i].Name == name {
			return i, &m.Components[i], true
		}
	}
	return -1, nil, false
}
