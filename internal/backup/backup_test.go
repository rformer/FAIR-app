package backup

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	installation = "3f1c2b6e-9a4d-4e3b-8c21-6d5f0a7b9e12"
	release      = "v1.4.0"
	chunkSize    = 1024
)

var (
	ctx = context.Background()
	at  = time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)
)

// keyset is an installation's backup keys as the key store delivers them.
type keyset struct {
	backup, escrow []byte
	signer         *ecdsa.PrivateKey
}

func newKeys(t *testing.T) keyset {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keyset{backup: random(t, KeySize), escrow: random(t, KeySize), signer: k}
}

// scalar is the signing key's private scalar.
func (k keyset) scalar(t *testing.T) []byte {
	t.Helper()
	b, err := k.signer.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func random(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func (k keyset) trust() Trust {
	return Trust{SigningKey: &k.signer.PublicKey, WrappingKey: k.backup, InstallationID: installation}
}

// component is one component's name and bytes.
type component struct {
	name string
	data []byte
}

// writeSet writes and verifies a data set of the components in dest.
func writeSet(t *testing.T, dest Destination, k keyset, comps ...component) *Written {
	t.Helper()
	w, err := NewWriter(Options{Destination: dest, WrappingKey: k.backup, Signer: k.signer, InstallationID: installation,
		Time: at, Release: release, ChunkSize: chunkSize, Forbid: [][]byte{k.escrow}, Now: func() time.Time { return at.Add(time.Minute) }})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range comps {
		if err := w.AddFrom(ctx, ComponentSpec{Name: c.name, Kind: "test"}, bytes.NewReader(c.data)); err != nil {
			t.Fatal(err)
		}
	}
	out, err := w.Finish(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func newDir(t *testing.T) (*Directory, string) {
	t.Helper()
	root := t.TempDir()
	d, err := NewDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	return d, root
}

func readComponent(t *testing.T, s *Set, name string) ([]byte, error) {
	t.Helper()
	r, err := s.Component(ctx, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return io.ReadAll(r)
}

func TestRoundTrip(t *testing.T) {
	d, _ := newDir(t)
	k := newKeys(t)
	comps := []component{
		{"postgres/base", random(t, 10*chunkSize+17)},
		{"empty", nil},
		{"exact", random(t, 2*chunkSize)},
		{"configuration", []byte(`{"mode":"self-hosted"}`)},
	}
	out := writeSet(t, d, k, comps...)
	if out.Report.Components != 4 || out.Report.Chunks != 11+1+2+1 || out.Report.Bytes != int64(10*chunkSize+17+2*chunkSize+22) {
		t.Fatalf("report %+v", out.Report)
	}
	s, err := Open(ctx, d, out.Manifest.SetID, k.trust())
	if err != nil {
		t.Fatal(err)
	}
	if s.Digest() != out.Digest || !s.Manifest().Time.Equal(at) || s.Manifest().Release != release {
		t.Fatalf("manifest %+v", s.Manifest())
	}
	for _, c := range comps {
		got, err := readComponent(t, s, c.name)
		if err != nil || !bytes.Equal(got, c.data) {
			t.Fatalf("%s: %v (%d bytes, want %d)", c.name, err, len(got), len(c.data))
		}
	}
	if _, err := s.Component(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing component: %v", err)
	}
	// Small writes give the same chunks as one large one.
	w, err := NewWriter(Options{Destination: d, WrappingKey: k.backup, Signer: k.signer, InstallationID: installation, Time: at, Release: release, ChunkSize: chunkSize})
	if err != nil {
		t.Fatal(err)
	}
	cw, err := w.Add(ctx, ComponentSpec{Name: "dribble", Kind: "test"})
	if err != nil {
		t.Fatal(err)
	}
	data := comps[0].data
	for i := 0; i < len(data); i += 7 {
		if _, err := cw.Write(data[i:min(i+7, len(data))]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.Add(ctx, ComponentSpec{Name: "second", Kind: "test"}); err == nil {
		t.Fatal("a second component was added while one is open")
	}
	if err := cw.Close(); err != nil {
		t.Fatal(err)
	}
	out2, err := w.Finish(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(out2.Manifest.Components[0].Chunks); n != 11 {
		t.Fatalf("%d chunks", n)
	}
	if _, err := w.Finish(ctx); err == nil {
		t.Fatal("finished twice")
	}
}

func TestKeyFiles(t *testing.T) {
	raw := random(t, KeySize)
	dir := t.TempDir()
	p := filepath.Join(dir, "backup.key")
	if err := os.WriteFile(p, []byte(base64.RawURLEncoding.EncodeToString(raw)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadKeyFile(p)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("key file: %v", err)
	}
	for _, bad := range []string{"", "short", base64.RawURLEncoding.EncodeToString(raw[:16])} {
		if _, err := ParseKey([]byte(bad)); err == nil {
			t.Fatalf("%q accepted as a key", bad)
		}
	}
	k := newKeys(t)
	der, _ := x509.MarshalPKCS8PrivateKey(k.signer)
	sp := filepath.Join(dir, "backup-signing.pem")
	if err := os.WriteFile(sp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	sk, err := ReadSigningKeyFile(sp)
	if err != nil || !sk.Equal(k.signer) {
		t.Fatalf("signing key file: %v", err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&k.signer.PublicKey)
	pk, err := ParsePublicKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))
	if err != nil || !pk.Equal(&k.signer.PublicKey) {
		t.Fatalf("public key: %v", err)
	}
	id1, _ := KeyID(k.backup)
	id2, _ := KeyID(k.escrow)
	if id1 == id2 || len(id1) != 32 || strings.Contains(hex.EncodeToString(k.backup), id1) {
		t.Fatalf("key ids %s %s", id1, id2)
	}
}

func TestManifestStrict(t *testing.T) {
	d, root := newDir(t)
	k := newKeys(t)
	out := writeSet(t, d, k, component{"c", []byte("data")})
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(ManifestName(out.Manifest.SetID)))) // #nosec G304 -- the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeManifest(b); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string][]byte{
		"not canonical": bytes.Replace(b, []byte("  "), []byte("   "), 1),
		"unknown field": bytes.Replace(b, []byte(`"format"`), []byte(`"extra": 1, "format"`), 1),
		"trailing":      append(bytes.Clone(b), []byte("{}")...),
		"other format":  bytes.Replace(b, []byte(Format), []byte("fair.backup.v2"), 1),
	} {
		if _, err := DecodeManifest(mod); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A chunk named outside its slot is refused, even when signed.
	m := *out.Manifest
	m.Components = append([]Component(nil), m.Components...)
	m.Components[0].Chunks = append([]Chunk(nil), m.Components[0].Chunks...)
	m.Components[0].Chunks[0].Object = ChunkName("00000000-0000-4000-8000-000000000000", 0, 0)
	if err := m.Validate(); !errors.Is(err, ErrFormat) {
		t.Fatalf("chunk of another set: %v", err)
	}
}

func TestDirectoryDestination(t *testing.T) {
	d, root := newDir(t)
	if _, err := d.Put(ctx, "a/b", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Put(ctx, "a/b", []byte("y")); err == nil {
		t.Fatal("an object was overwritten")
	}
	for _, bad := range []string{"../x", "/abs", "a/../b", "a//b", "", "a/"} {
		if _, err := d.Put(ctx, bad, []byte("x")); err == nil {
			t.Errorf("name %q accepted", bad)
		}
	}
	st, err := os.Stat(filepath.Join(root, "a", "b"))
	if err != nil {
		t.Fatal(err)
	}
	if mode := st.Mode().Perm(); mode&0o077 != 0 && filepath.Separator == '/' {
		t.Fatalf("mode %v", mode)
	}
	if _, err := NewRemovable(filepath.Join(root, "not-mounted")); err == nil {
		t.Fatal("removable media at a missing mount point accepted")
	}
	m, err := NewRemovable(root)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(m.Label(), "media:") {
		t.Fatal(m.Label())
	}
	k := newKeys(t)
	out := writeSet(t, m, k, component{"c", random(t, 3000)})
	if _, err := Verify(ctx, m, out.Manifest.SetID, k.trust()); err != nil {
		t.Fatal(err)
	}
}

// TestNoKeyMaterialInDataSet: nothing written holds a key (AC-36, OQ12):
// not the backup key, the key-escrow key, the signing key, any data key or
// any chunk key, in raw, base64 or hex form; and a component that holds
// key material is refused, the set left unfinished.
func TestNoKeyMaterialInDataSet(t *testing.T) {
	d, root := newDir(t)
	k := newKeys(t)
	out := writeSet(t, d, k, component{"postgres/base", random(t, 5*chunkSize)}, component{"configuration", []byte("decisions")})
	keys := [][]byte{k.backup, k.escrow, k.scalar(t)}
	der, _ := x509.MarshalPKCS8PrivateKey(k.signer)
	keys = append(keys, der)
	m := out.Manifest
	for i := range m.Components {
		c := &m.Components[i]
		w, _ := base64.StdEncoding.DecodeString(c.DataKey.Wrapped)
		dk, err := unwrapKey(k.backup, w, wrapAAD(m, i, c.Name, c.DataKey.WrappingKeyID))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, dk)
		for j := range c.Chunks {
			ck, _ := chunkKey(dk, m.SetID, i, j)
			keys = append(keys, ck)
		}
	}
	assertNoKeys(t, root, keys)

	// Key material offered as data is refused, also across a chunk boundary
	// and encoded.
	for name, data := range map[string][]byte{
		"escrow key raw":      append(random(t, 100), k.escrow...),
		"escrow key base64":   append(random(t, chunkSize-20), []byte(base64.StdEncoding.EncodeToString(k.escrow))...),
		"backup key file":     []byte("key=" + base64.RawURLEncoding.EncodeToString(k.backup) + "\n"),
		"signing key hex":     []byte(hex.EncodeToString(k.scalar(t))),
		"signing key pkcs8":   der,
		"backup key straddle": append(random(t, chunkSize-10), k.backup...),
	} {
		w, err := NewWriter(Options{Destination: d, WrappingKey: k.backup, Signer: k.signer, InstallationID: installation,
			Time: at, Release: release, ChunkSize: chunkSize, Forbid: [][]byte{k.escrow}})
		if err != nil {
			t.Fatal(err)
		}
		err = w.AddFrom(ctx, ComponentSpec{Name: "c", Kind: "test"}, bytes.NewReader(data))
		if !errors.Is(err, ErrKeyMaterial) {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := w.Finish(ctx); err == nil {
			t.Fatalf("%s: a set with refused key material was finished", name)
		}
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(ManifestName(w.SetID())))); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s: a manifest was written: %v", name, err)
		}
	}
}

// assertNoKeys fails when any file under root holds any key in raw,
// base64 or hex form.
func assertNoKeys(t *testing.T, root string, keys [][]byte) {
	t.Helper()
	var needles [][]byte
	for _, k := range keys {
		needles = append(needles, k, []byte(base64.StdEncoding.EncodeToString(k)), []byte(base64.RawStdEncoding.EncodeToString(k)),
			[]byte(base64.RawURLEncoding.EncodeToString(k)), []byte(hex.EncodeToString(k)))
	}
	var files []string
	err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			files = append(files, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no files written")
	}
	for _, p := range files {
		b, err := os.ReadFile(p) // #nosec G304 -- the test's own directory
		if err != nil {
			t.Fatal(err)
		}
		for i, n := range needles {
			if bytes.Contains(b, n) {
				t.Errorf("%s holds key %d (form %d)", p, i/5, i%5)
			}
		}
	}
}
