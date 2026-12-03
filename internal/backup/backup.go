// Package backup is the `fair.backup.v1` format (F-014 T-23; AC-35, AC-36;
// design §3.11, ADR-022): a backup set is a signed manifest and encrypted
// chunks in a destination the administrator chooses (an S3 bucket through
// internal/objstore, a directory, or removable media).
//
// Encryption, all in the FIPS 140-3 module (GOFIPS140=v1.0.0):
//   - every component of a set has its own random 256-bit data key, wrapped
//     with AES-256-GCM (an approved authenticated-encryption key wrap, the
//     random-nonce form) under the customer's backup key (or, for a key
//     store snapshot, the key-escrow key); the manifest records the wrapped
//     key and the wrapping key's id, never a key;
//   - each chunk is sealed with AES-256-GCM under its own key, derived from
//     the component's data key with HKDF-SHA-256 for (set, component,
//     index), so a key seals exactly one chunk and a nonce is never used
//     twice under a key;
//   - each chunk's additional data binds the format, the purpose, the set,
//     the installation, the component's position and name, the chunk's
//     index and whether it is the last, so a chunk cannot be reordered,
//     dropped from the end or moved to another component or set.
//
// Integrity: the manifest lists every chunk's object name, version, sizes
// and the SHA-256 of what is stored, and is signed (ECDSA P-256 over
// SHA-256, profilepkg's detached form) by the installation's backup
// signing key. Readers verify the signature before using anything the
// manifest says, then each chunk's digest and authentication tag before
// releasing its plaintext.
//
// Key material never enters a set in the clear: the writer refuses a
// component whose plaintext contains its wrapping key, its signing key or
// any key the caller forbids (the key-escrow key for a data set), in raw,
// base64 or hex form.
package backup

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// Format is the manifest's format identifier.
const Format = "fair.backup.v1"

// Purposes: a data set (database, objects, configuration) under the backup
// key, or a key store snapshot under the key-escrow key (design §3.11:
// never in a data set, written to a different destination).
const (
	PurposeData = "data"
	PurposeKeys = "keys"
)

// Algorithms as the manifest names them.
const (
	CipherAES256GCM = "AES-256-GCM"
	KDFHKDFSHA256   = "HKDF-SHA-256"
	KeyWrapAES256   = "AES-256-GCM"
)

// Sizes.
const (
	KeySize          = 32
	DefaultChunkSize = 8 << 20
	MinChunkSize     = 1 << 10
	MaxChunkSize     = 64 << 20
	MaxManifest      = 256 << 20
	MaxComponents    = 1 << 20
	nonceSize        = 12
	tagSize          = 16
	// Overhead is what sealing adds to a chunk: the nonce and the tag.
	Overhead = nonceSize + tagSize
)

// Errors. Every refusal wraps one of these.
var (
	// ErrSignature: the manifest's signature does not verify with the
	// trusted backup signing key.
	ErrSignature = errors.New("backup: the manifest's signature does not verify")
	// ErrTampered: a chunk or the manifest is not what was written.
	ErrTampered = errors.New("backup: the backup set has been altered")
	// ErrWrongKey: the set was not wrapped with the key given.
	ErrWrongKey = errors.New("backup: the backup set was not encrypted under this key")
	// ErrMismatch: a valid set, but not the one asked for (another set,
	// installation or purpose).
	ErrMismatch = errors.New("backup: the backup set is not the one expected")
	// ErrFormat: not a fair.backup.v1 manifest.
	ErrFormat = errors.New("backup: not a valid fair.backup.v1 manifest")
	// ErrKeyMaterial: a component's plaintext holds key material.
	ErrKeyMaterial = errors.New("backup: key material must never be written into a backup set")
	// ErrNotFound: an object of the set is missing at the destination.
	ErrNotFound = errors.New("backup: object not found at the destination")
	// ErrAmbiguous: an object of the set exists in more than one version.
	ErrAmbiguous = errors.New("backup: object has more than one version at the destination")
)

// ParseKey reads an AES-256 key in the form the key store delivers it
// (credentials.Plan: 32 random bytes as base64url text and a newline), or
// as the raw 32 bytes.
func ParseKey(b []byte) ([]byte, error) {
	if len(b) == KeySize {
		return bytes.Clone(b), nil
	}
	t := bytes.TrimSpace(b)
	k, err := base64.RawURLEncoding.DecodeString(string(t))
	if err != nil || len(k) != KeySize {
		return nil, errors.New("backup: a key file must hold 32 bytes as base64url text")
	}
	return k, nil
}

// ReadKeyFile reads an AES-256 key file (backup.key, key-escrow.key).
func ReadKeyFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the key file the store delivers
	if err != nil {
		return nil, fmt.Errorf("backup: reading key: %w", err)
	}
	return ParseKey(b)
}

// ReadSigningKeyFile reads the backup signing key (backup-signing.pem:
// PKCS#8 ECDSA P-256).
func ReadSigningKeyFile(path string) (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the key file the store delivers
	if err != nil {
		return nil, fmt.Errorf("backup: reading signing key: %w", err)
	}
	return ParseSigningKey(b)
}

// ParseSigningKey reads a PKCS#8 ECDSA P-256 private key in PEM.
func ParseSigningKey(b []byte) (*ecdsa.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("backup: the signing key is not a PKCS#8 private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, errors.New("backup: the signing key is not a PKCS#8 private key")
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, errors.New("backup: the signing key is not ECDSA P-256")
	}
	return ek, nil
}

// ParsePublicKey reads an ECDSA P-256 public key in PEM (the backup
// signing key's public half, recorded with the installation).
func ParsePublicKey(b []byte) (*ecdsa.PublicKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return nil, errors.New("backup: not a PEM public key")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("backup: public key: %w", err)
	}
	ek, ok := k.(*ecdsa.PublicKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, errors.New("backup: the public key is not ECDSA P-256")
	}
	return ek, nil
}

// KeyID names an AES-256 wrapping key without revealing it: the first 128
// bits of HMAC-SHA-256 under the key of a fixed label, in hex.
func KeyID(key []byte) (string, error) {
	if len(key) != KeySize {
		return "", fmt.Errorf("backup: a wrapping key is %d bytes, not %d", KeySize, len(key))
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(Format + " wrapping key id"))
	return hex.EncodeToString(m.Sum(nil)[:16]), nil
}

// SigningKeyID is the SHA-256 of a signing key's SubjectPublicKeyInfo in
// hex (credentials' backup_signing_key_id).
func SigningKeyID(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	d := sha256.Sum256(der)
	return hex.EncodeToString(d[:]), nil
}
