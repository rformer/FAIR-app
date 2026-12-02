package license

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	_ "embed" // the release's licence keys
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"time"
)

// KeysFormat is the format of keys/keys.json.
const KeysFormat = "fair.license-keys.v1"

// KeysFile is where the release's licence public keys live in the
// repository (compiled in; covered by the image digests and the signed
// release manifest, design §3.9).
const KeysFile = "internal/license/keys/keys.json"

//go:embed keys/keys.json
var embeddedKeys []byte

// KeyEntry is one shipped licence public key as keys/keys.json holds it.
type KeyEntry struct {
	KeyID string `json:"key_id"` // hex SHA-256 of the SPKI
	// IssuedUntil: the key verifies licences issued (issued_at) at or
	// before this instant, never later ones (rotation, OQ7).
	IssuedUntil string `json:"issued_until"`
	PublicKey   string `json:"public_key"` // PEM, PKIX
}

// KeysDoc is keys/keys.json.
type KeysDoc struct {
	Format string     `json:"format"`
	Keys   []KeyEntry `json:"keys"`
}

// Key is a licence public key with its validity.
type Key struct {
	ID          string
	Public      *ecdsa.PublicKey
	IssuedUntil time.Time
}

// ValidFor reports whether the key verifies a licence issued at issued.
func (k Key) ValidFor(issued time.Time) bool { return !issued.After(k.IssuedUntil) }

// Keys is a set of licence public keys by id.
type Keys map[string]Key

// Embedded is the release's licence keys (keys/keys.json). The file is
// checked by the tests, so this never fails in a built release.
func Embedded() (Keys, error) { return ParseKeys(embeddedKeys) }

// ParseKeys reads a keys document strictly: each key ECDSA P-256, its id
// the SHA-256 of its SPKI, its issued_until an instant, no id twice.
func ParseKeys(b []byte) (Keys, error) {
	var d KeysDoc
	if err := decodeStrict(b, &d); err != nil {
		return nil, fmt.Errorf("license keys: %w", err)
	}
	if d.Format != KeysFormat {
		return nil, fmt.Errorf("license keys: format %q, not %s", d.Format, KeysFormat)
	}
	out := Keys{}
	for i, e := range d.Keys {
		k, err := e.parse()
		if err != nil {
			return nil, fmt.Errorf("license keys: entry %d: %w", i, err)
		}
		if _, dup := out[k.ID]; dup {
			return nil, fmt.Errorf("license keys: entry %d: key %s twice", i, k.ID)
		}
		out[k.ID] = k
	}
	return out, nil
}

func (e KeyEntry) parse() (Key, error) {
	blk, rest := pem.Decode([]byte(e.PublicKey))
	if blk == nil || blk.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return Key{}, errors.New("public_key: one PEM PUBLIC KEY block")
	}
	pk, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return Key{}, fmt.Errorf("public_key: %w", err)
	}
	pub, ok := pk.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return Key{}, errors.New("public_key: not ECDSA P-256")
	}
	id, err := KeyID(pub)
	if err != nil {
		return Key{}, err
	}
	if e.KeyID != id {
		return Key{}, fmt.Errorf("key_id %q is not the key's (%s)", e.KeyID, id)
	}
	until, err := parseTime("issued_until", e.IssuedUntil)
	if err != nil {
		return Key{}, err
	}
	return Key{ID: id, Public: pub, IssuedUntil: until}, nil
}

// Entry makes a keys document entry for a public key (`releasegen license
// key`).
func Entry(pub *ecdsa.PublicKey, issuedUntil time.Time) (KeyEntry, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return KeyEntry{}, errors.New("license keys: the key must be ECDSA P-256")
	}
	id, err := KeyID(pub)
	if err != nil {
		return KeyEntry{}, err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return KeyEntry{}, err
	}
	return KeyEntry{
		KeyID:       id,
		IssuedUntil: issuedUntil.UTC().Truncate(time.Second).Format(TimeLayout),
		PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	}, nil
}

// AddKey adds a key to a keys document (rotation: a new key is added and
// the old one kept, OQ7) and returns the document's canonical bytes. A key
// already present is refused: its validity is never changed in place.
func AddKey(doc []byte, e KeyEntry) ([]byte, error) {
	if _, err := ParseKeys(doc); err != nil {
		return nil, err
	}
	var d KeysDoc
	if err := decodeStrict(doc, &d); err != nil {
		return nil, err
	}
	for _, x := range d.Keys {
		if x.KeyID == e.KeyID {
			return nil, fmt.Errorf("license keys: key %s is already shipped", e.KeyID)
		}
	}
	if _, err := e.parse(); err != nil {
		return nil, err
	}
	d.Keys = append(d.Keys, e)
	slices.SortFunc(d.Keys, func(a, b KeyEntry) int {
		if a.IssuedUntil != b.IssuedUntil {
			if a.IssuedUntil < b.IssuedUntil {
				return -1
			}
			return 1
		}
		if a.KeyID < b.KeyID {
			return -1
		}
		return 1
	})
	return encodeKeys(&d)
}

func encodeKeys(d *KeysDoc) ([]byte, error) {
	if d.Keys == nil {
		d.Keys = []KeyEntry{}
	}
	return encode(d)
}
