package backup

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
)

// Options configure a Writer.
type Options struct {
	Destination Destination
	// WrappingKey wraps the set's data keys: the backup key for a data
	// set, the key-escrow key for a key snapshot (32 bytes, ParseKey).
	WrappingKey []byte
	// Signer is the installation's backup signing key (ECDSA P-256).
	Signer *ecdsa.PrivateKey
	// Purpose is PurposeData (default) or PurposeKeys.
	Purpose        string
	InstallationID string
	// Time is T, the point the set restores to.
	Time    time.Time
	Release string
	// ChunkSize is the plaintext bytes per chunk (DefaultChunkSize).
	ChunkSize int64
	// Forbid is further key material that must never appear in the set's
	// plaintext: for a data set at least the key-escrow key. The wrapping
	// and signing keys are always forbidden.
	Forbid [][]byte
	// SetID is the set's id (default: a new random UUID).
	SetID string
	// Now is the clock (tests).
	Now func() time.Time
}

// ComponentSpec describes a component before its bytes are written.
type ComponentSpec struct {
	Name       string
	Kind       string
	Attributes map[string]string
	Objects    []StoredObject
}

// Writer writes one backup set: components one at a time, each streamed
// in chunks, then the manifest and its signature last.
type Writer struct {
	o        Options
	m        Manifest
	dataKeys [][]byte
	needles  [][]byte
	maxNeed  int
	open     *ComponentWriter
	failed   error
	done     bool
}

// NewWriter checks the options and starts a set.
func NewWriter(o Options) (*Writer, error) {
	if o.Destination == nil {
		return nil, errors.New("backup: no destination")
	}
	wid, err := KeyID(o.WrappingKey)
	if err != nil {
		return nil, err
	}
	if o.Signer == nil {
		return nil, errors.New("backup: no signing key")
	}
	sid, err := SigningKeyID(&o.Signer.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("backup: signing key: %w", err)
	}
	if o.Purpose == "" {
		o.Purpose = PurposeData
	}
	if o.ChunkSize == 0 {
		o.ChunkSize = DefaultChunkSize
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.SetID == "" {
		u, err := uuid.NewRandom()
		if err != nil {
			return nil, err
		}
		o.SetID = u.String()
	}
	w := &Writer{o: o, m: Manifest{
		Format: Format, SetID: o.SetID, Purpose: o.Purpose, InstallationID: o.InstallationID,
		Time: o.Time.UTC(), CreatedAt: o.Now().UTC(), Release: o.Release, SigningKeyID: sid,
		Encryption: Encryption{Cipher: CipherAES256GCM, KDF: KDFHKDFSHA256, KeyWrap: KeyWrapAES256, ChunkSize: o.ChunkSize},
	}}
	// Validate everything but the components now: a placeholder component
	// stands in until the first is added.
	probe := w.m
	probe.Components = []Component{{Name: "probe", Kind: "probe", DataKey: WrappedKey{WrappingKeyID: wid, Wrapped: base64.StdEncoding.EncodeToString(make([]byte, KeySize+Overhead))},
		Chunks: []Chunk{{Object: ChunkName(o.SetID, 0, 0), Stored: Overhead, SHA256: hex.EncodeToString(make([]byte, 32))}}}}
	if err := probe.Validate(); err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(o.Signer)
	if err != nil {
		return nil, fmt.Errorf("backup: signing key: %w", err)
	}
	w.forbid(o.WrappingKey)
	scalar, err := o.Signer.Bytes()
	if err != nil {
		return nil, fmt.Errorf("backup: signing key: %w", err)
	}
	w.forbid(scalar)
	w.forbid(der)
	for _, f := range o.Forbid {
		w.forbid(f)
	}
	return w, nil
}

// minNeedle is the shortest key material searched for: shorter values
// would match ordinary data by chance.
const minNeedle = 16

// forbid adds a key's raw, base64 and hex forms to what the plaintext is
// searched for, of the key as given and without surrounding whitespace (a
// key file's newline). Both: a binary key may begin or end with a byte
// that counts as whitespace, and the encodings of the trimmed key are not
// part of the full key's.
func (w *Writer) forbid(k []byte) {
	w.forbidExact(k)
	if t := bytes.TrimSpace(k); len(t) != len(k) {
		w.forbidExact(t)
	}
}

func (w *Writer) forbidExact(k []byte) {
	if len(k) < minNeedle {
		return
	}
	for _, n := range [][]byte{bytes.Clone(k), []byte(base64.StdEncoding.EncodeToString(k)), []byte(base64.RawStdEncoding.EncodeToString(k)),
		[]byte(base64.URLEncoding.EncodeToString(k)), []byte(base64.RawURLEncoding.EncodeToString(k)), []byte(hex.EncodeToString(k))} {
		w.needles = append(w.needles, n)
		w.maxNeed = max(w.maxNeed, len(n))
	}
}

// SetID is the set's id.
func (w *Writer) SetID() string { return w.m.SetID }

// Add starts a component; write its bytes to the returned writer and
// Close it before adding the next or finishing.
func (w *Writer) Add(ctx context.Context, spec ComponentSpec) (*ComponentWriter, error) {
	switch {
	case w.failed != nil:
		return nil, w.failed
	case w.done:
		return nil, errors.New("backup: the set is finished")
	case w.open != nil:
		return nil, errors.New("backup: close the open component first")
	case len(w.m.Components) >= MaxComponents:
		return nil, fmt.Errorf("backup: a set has at most %d components", MaxComponents)
	}
	if !nameRE.MatchString(spec.Name) || !kindRE.MatchString(spec.Kind) {
		return nil, fmt.Errorf("backup: component name %q or kind %q is not valid", spec.Name, spec.Kind)
	}
	if _, _, ok := w.m.Component(spec.Name); ok {
		return nil, fmt.Errorf("backup: component %q is already in the set", spec.Name)
	}
	dk := make([]byte, KeySize)
	if _, err := rand.Read(dk); err != nil {
		return nil, err
	}
	idx := len(w.m.Components)
	wid, _ := KeyID(w.o.WrappingKey)
	wrapped, err := wrapKey(w.o.WrappingKey, dk, wrapAAD(&w.m, idx, spec.Name, wid))
	if err != nil {
		return nil, err
	}
	w.m.Components = append(w.m.Components, Component{Name: spec.Name, Kind: spec.Kind, Attributes: spec.Attributes, Objects: spec.Objects,
		DataKey: WrappedKey{WrappingKeyID: wid, Wrapped: base64.StdEncoding.EncodeToString(wrapped)}})
	w.dataKeys = append(w.dataKeys, dk)
	w.open = &ComponentWriter{w: w, ctx: ctx, idx: idx, key: dk, buf: make([]byte, 0, w.o.ChunkSize)}
	return w.open, nil
}

// SetAttributes adds attributes to a component already added, before
// Finish (what is known only once its bytes are written: a base backup's
// end, F-014 T-24).
func (w *Writer) SetAttributes(name string, attrs map[string]string) error {
	if w.done {
		return errors.New("backup: the set is finished")
	}
	_, c, ok := w.m.Component(name)
	if !ok {
		return fmt.Errorf("backup: no component %q", name)
	}
	if c.Attributes == nil {
		c.Attributes = map[string]string{}
	}
	for k, v := range attrs {
		if !attrRE.MatchString(k) || len(v) > 1024 {
			return fmt.Errorf("backup: attribute %q", k)
		}
		c.Attributes[k] = v
	}
	return nil
}

// SetObjects lists the store objects a component added holds, before
// Finish (their digests are known only once their bytes are written:
// F-014 T-24). Finish checks the listing against the component's size.
func (w *Writer) SetObjects(name string, objs []StoredObject) error {
	if w.done {
		return errors.New("backup: the set is finished")
	}
	_, c, ok := w.m.Component(name)
	if !ok {
		return fmt.Errorf("backup: no component %q", name)
	}
	c.Objects = objs
	return nil
}

// AddFrom adds a component with the bytes of r.
func (w *Writer) AddFrom(ctx context.Context, spec ComponentSpec, r io.Reader) error {
	cw, err := w.Add(ctx, spec)
	if err != nil {
		return err
	}
	if _, err := io.Copy(cw, r); err != nil {
		cw.abort(err)
		return err
	}
	return cw.Close()
}

// ComponentWriter encrypts a component's bytes chunk by chunk.
type ComponentWriter struct {
	w      *Writer
	ctx    context.Context
	idx    int
	key    []byte
	buf    []byte
	tail   []byte // the end of the previous chunk, to find key material across chunks
	k      int
	closed bool
}

// Write buffers p, sealing and writing each full chunk.
func (cw *ComponentWriter) Write(p []byte) (int, error) {
	if cw.closed {
		return 0, errors.New("backup: the component is closed")
	}
	if cw.w.failed != nil {
		return 0, cw.w.failed
	}
	n := 0
	size := int(cw.w.o.ChunkSize)
	for len(p) > 0 {
		take := min(size-len(cw.buf), len(p))
		cw.buf = append(cw.buf, p[:take]...)
		p, n = p[take:], n+take
		// A full chunk is written once more bytes follow, so the last
		// chunk is always sealed as the last.
		if len(cw.buf) == size && len(p) > 0 {
			if err := cw.flush(false); err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

func (cw *ComponentWriter) flush(last bool) error {
	w := cw.w
	if err := cw.scan(); err != nil {
		cw.abort(err)
		return err
	}
	stored, err := sealChunk(cw.key, &w.m, cw.idx, w.m.Components[cw.idx].Name, cw.k, last, cw.buf)
	if err != nil {
		cw.abort(err)
		return err
	}
	name := ChunkName(w.m.SetID, cw.idx, cw.k)
	ver, err := w.o.Destination.Put(cw.ctx, name, stored)
	if err != nil {
		cw.abort(err)
		return err
	}
	d := sha256.Sum256(stored)
	c := &w.m.Components[cw.idx]
	c.Chunks = append(c.Chunks, Chunk{Object: name, Version: ver, Size: int64(len(cw.buf)), Stored: int64(len(stored)), SHA256: hex.EncodeToString(d[:])})
	c.Size += int64(len(cw.buf))
	cw.k++
	cw.buf = cw.buf[:0]
	return nil
}

// scan refuses a chunk whose plaintext (with the end of the previous
// chunk) contains forbidden key material.
func (cw *ComponentWriter) scan() error {
	w := cw.w
	if len(w.needles) == 0 {
		return nil
	}
	hay := append(bytes.Clone(cw.tail), cw.buf...)
	for _, n := range w.needles {
		if bytes.Contains(hay, n) {
			return fmt.Errorf("%w (component %s)", ErrKeyMaterial, w.m.Components[cw.idx].Name)
		}
	}
	keep := min(w.maxNeed-1, len(hay))
	cw.tail = append(cw.tail[:0], hay[len(hay)-keep:]...)
	return nil
}

func (cw *ComponentWriter) abort(err error) {
	if cw.w.failed == nil {
		cw.w.failed = fmt.Errorf("backup: the set failed and cannot be finished: %w", err)
	}
	cw.closed = true
	cw.w.open = nil
}

// Close seals and writes the last chunk.
func (cw *ComponentWriter) Close() error {
	if cw.closed {
		return cw.w.failed
	}
	if err := cw.flush(true); err != nil {
		return err
	}
	cw.closed = true
	cw.w.open = nil
	return nil
}

// Written is a finished, verified set.
type Written struct {
	Manifest *Manifest
	// Digest is the SHA-256 of the manifest's canonical bytes.
	Digest string
	Report *Report
}

// Finish writes the manifest and then its signature (last: a set without
// a verifying signature is no set), reads the whole set back and verifies
// it (signature, every chunk's digest and authentication).
func (w *Writer) Finish(ctx context.Context) (*Written, error) {
	switch {
	case w.failed != nil:
		return nil, w.failed
	case w.done:
		return nil, errors.New("backup: the set is finished")
	case w.open != nil:
		return nil, errors.New("backup: close the open component first")
	}
	if err := w.m.Validate(); err != nil {
		return nil, err
	}
	b, err := w.m.Encode()
	if err != nil {
		return nil, err
	}
	sig, err := Sign(w.o.Signer, b)
	if err != nil {
		return nil, err
	}
	w.done = true
	if _, err := w.o.Destination.Put(ctx, ManifestName(w.m.SetID), b); err != nil {
		return nil, err
	}
	if _, err := w.o.Destination.Put(ctx, SignatureName(w.m.SetID), sig); err != nil {
		return nil, err
	}
	for _, k := range w.dataKeys {
		clear(k)
	}
	rep, err := Verify(ctx, w.o.Destination, w.m.SetID, Trust{SigningKey: &w.o.Signer.PublicKey, WrappingKey: w.o.WrappingKey,
		InstallationID: w.m.InstallationID, Purpose: w.m.Purpose, ManifestDigest: Digest(b)})
	if err != nil {
		return nil, fmt.Errorf("backup: the set did not verify after writing: %w", err)
	}
	m := w.m
	return &Written{Manifest: &m, Digest: Digest(b), Report: rep}, nil
}
