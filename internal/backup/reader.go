package backup

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// Trust is what a reader holds before it reads a set: the installation's
// backup signing public key and the wrapping key, and what it expects.
type Trust struct {
	SigningKey  *ecdsa.PublicKey
	WrappingKey []byte
	// InstallationID is required: a set of another installation is refused.
	InstallationID string
	// Purpose is PurposeData (default) or PurposeKeys.
	Purpose string
	// ManifestDigest, when set, pins the manifest (install.backup's
	// record).
	ManifestDigest string
}

// Set is an opened, signature-verified set.
type Set struct {
	dest   Destination
	m      *Manifest
	digest string
	kek    []byte
}

// Open reads a set's manifest and signature from dest and verifies the
// signature with the trusted key before using anything the manifest says;
// then the set id, installation, purpose, pinned digest and wrapping key.
func Open(ctx context.Context, dest Destination, setID string, t Trust) (*Set, error) {
	if dest == nil {
		return nil, errors.New("backup: no destination")
	}
	if !uuidRE.MatchString(setID) {
		return nil, fmt.Errorf("backup: set id %q is not a UUID", setID)
	}
	if t.Purpose == "" {
		t.Purpose = PurposeData
	}
	wid, err := KeyID(t.WrappingKey)
	if err != nil {
		return nil, err
	}
	b, err := readManifest(ctx, dest, setID, t.ManifestDigest)
	if err != nil {
		return nil, err
	}
	m, err := verifySigned(ctx, dest, setID, t.SigningKey, b)
	if err != nil {
		return nil, err
	}
	switch {
	case m.SetID != setID:
		return nil, fmt.Errorf("%w: the manifest at %s is set %s", ErrMismatch, ManifestName(setID), m.SetID)
	case m.InstallationID != t.InstallationID:
		return nil, fmt.Errorf("%w: the set belongs to installation %s, not %s", ErrMismatch, m.InstallationID, t.InstallationID)
	case m.Purpose != t.Purpose:
		return nil, fmt.Errorf("%w: the set's purpose is %s, not %s", ErrMismatch, m.Purpose, t.Purpose)
	}
	for _, c := range m.Components {
		if c.DataKey.WrappingKeyID != wid {
			return nil, fmt.Errorf("%w: component %s is wrapped under key %s, not %s", ErrWrongKey, c.Name, c.DataKey.WrappingKeyID, wid)
		}
	}
	return &Set{dest: dest, m: m, digest: Digest(b), kek: t.WrappingKey}, nil
}

// readManifest reads the manifest: its one version, or with a pinned
// digest the version whose bytes have it.
func readManifest(ctx context.Context, dest Destination, setID, pin string) ([]byte, error) {
	name := ManifestName(setID)
	if pin == "" {
		v, err := only(ctx, dest, name)
		if err != nil {
			return nil, err
		}
		return dest.Get(ctx, name, v, MaxManifest)
	}
	vs, err := dest.Versions(ctx, name)
	if err != nil {
		return nil, err
	}
	if len(vs) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	for _, v := range vs {
		b, err := dest.Get(ctx, name, v, MaxManifest)
		if err != nil {
			return nil, err
		}
		if Digest(b) == pin {
			return b, nil
		}
	}
	return nil, fmt.Errorf("%w: no manifest at %s has the recorded digest %s", ErrTampered, name, pin)
}

// verifySigned accepts the manifest when a version of its signature
// verifies with the trusted key.
func verifySigned(ctx context.Context, dest Destination, setID string, pub *ecdsa.PublicKey, b []byte) (*Manifest, error) {
	name := SignatureName(setID)
	vs, err := dest.Versions(ctx, name)
	if err != nil {
		return nil, err
	}
	if len(vs) == 0 {
		return nil, fmt.Errorf("%w: %s is missing", ErrSignature, name)
	}
	last := ErrSignature
	for _, v := range vs {
		sig, err := dest.Get(ctx, name, v, 4096)
		if err != nil {
			return nil, err
		}
		m, err := VerifyManifest(pub, b, sig)
		if err == nil {
			return m, nil
		}
		last = err
	}
	return nil, last
}

// Manifest is the verified manifest.
func (s *Set) Manifest() *Manifest { return s.m }

// Digest is the SHA-256 of the manifest's bytes.
func (s *Set) Digest() string { return s.digest }

// Component streams a component's plaintext. Each chunk is read, its
// digest checked against the manifest and its tag authenticated before any
// of its bytes are returned; a failure is ErrTampered (or ErrWrongKey).
func (s *Set) Component(ctx context.Context, name string) (io.ReadCloser, error) {
	i, c, ok := s.m.Component(name)
	if !ok {
		return nil, fmt.Errorf("%w: the set has no component %q", ErrNotFound, name)
	}
	dk, err := s.dataKey(i, c)
	if err != nil {
		return nil, err
	}
	return &componentReader{s: s, ctx: ctx, idx: i, c: c, key: dk}, nil
}

func (s *Set) dataKey(i int, c *Component) ([]byte, error) {
	w, err := base64.StdEncoding.DecodeString(c.DataKey.Wrapped)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	return unwrapKey(s.kek, w, wrapAAD(s.m, i, c.Name, c.DataKey.WrappingKeyID))
}

// chunk reads, checks and opens chunk k of component i.
func (s *Set) chunk(ctx context.Context, i int, c *Component, key []byte, k int) ([]byte, error) {
	ch := c.Chunks[k]
	stored, err := s.dest.Get(ctx, ch.Object, ch.Version, ch.Stored)
	if err != nil {
		return nil, err
	}
	d := sha256.Sum256(stored)
	if int64(len(stored)) != ch.Stored || hex.EncodeToString(d[:]) != ch.SHA256 {
		return nil, fmt.Errorf("%w: chunk %s does not match its digest", ErrTampered, ch.Object)
	}
	p, err := openChunk(key, s.m, i, c.Name, k, k == len(c.Chunks)-1, stored)
	if err != nil {
		return nil, fmt.Errorf("%w: chunk %s does not authenticate", ErrTampered, ch.Object)
	}
	if int64(len(p)) != ch.Size {
		return nil, fmt.Errorf("%w: chunk %s holds %d bytes, not %d", ErrTampered, ch.Object, len(p), ch.Size)
	}
	return p, nil
}

type componentReader struct {
	s   *Set
	ctx context.Context
	idx int
	c   *Component
	key []byte
	k   int
	buf []byte
	err error
}

func (r *componentReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		if r.k == len(r.c.Chunks) {
			return 0, io.EOF
		}
		b, err := r.s.chunk(r.ctx, r.idx, r.c, r.key, r.k)
		if err != nil {
			r.err = err
			return 0, err
		}
		r.k++
		r.buf = b
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *componentReader) Close() error {
	clear(r.key)
	return nil
}

// Report is what a verification read.
type Report struct {
	SetID          string `json:"set_id"`
	ManifestDigest string `json:"manifest_digest"`
	Components     int    `json:"components"`
	Chunks         int    `json:"chunks"`
	Bytes          int64  `json:"bytes"`  // plaintext
	Stored         int64  `json:"stored"` // as stored
}

// Verify reads every chunk of the set back, checking each digest and
// authenticating each chunk (read-back verification, design §3.11).
func (s *Set) Verify(ctx context.Context) (*Report, error) {
	rep := &Report{SetID: s.m.SetID, ManifestDigest: s.digest, Components: len(s.m.Components)}
	for i := range s.m.Components {
		c := &s.m.Components[i]
		dk, err := s.dataKey(i, c)
		if err != nil {
			return nil, fmt.Errorf("component %s: %w", c.Name, err)
		}
		for k := range c.Chunks {
			p, err := s.chunk(ctx, i, c, dk, k)
			if err != nil {
				clear(dk)
				return nil, err
			}
			rep.Chunks++
			rep.Bytes += int64(len(p))
			rep.Stored += c.Chunks[k].Stored
		}
		clear(dk)
	}
	return rep, nil
}

// Verify opens the set in dest and verifies all of it.
func Verify(ctx context.Context, dest Destination, setID string, t Trust) (*Report, error) {
	s, err := Open(ctx, dest, setID, t)
	if err != nil {
		return nil, err
	}
	return s.Verify(ctx)
}
