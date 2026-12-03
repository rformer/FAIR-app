package backup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestSTRIDEF014BackupConfidentiality: design §7, "I: backups expose data
// or keys" (AES-256-GCM under the customer's backup key; keys never beside
// the data), with the format's half of "T: an altered backup is restored"
// (the manifest's signature and every chunk's digest and tag before use).
// A set read from a destination yields data only to a holder of the backup
// key, for the installation it belongs to, exactly as it was written.
func TestSTRIDEF014BackupConfidentiality(t *testing.T) {
	k := newKeys(t)
	secret := []byte("CONFIDENTIAL-RISK-REGISTER-ROW ")
	data := bytes.Repeat(secret, 200) // 6,200 bytes: seven chunks

	// fresh writes a set into its own directory and returns it with the
	// directory and a function to rewrite one of its files.
	type fixture struct {
		d    *Directory
		root string
		w    *Written
	}
	fresh := func(t *testing.T, keys keyset) fixture {
		t.Helper()
		d, root := newDir(t)
		return fixture{d, root, writeSet(t, d, keys, component{"postgres/base", data}, component{"configuration", []byte("decisions and licence")})}
	}
	file := func(f fixture, name string) string { return filepath.Join(f.root, filepath.FromSlash(name)) }
	read := func(t *testing.T, p string) []byte {
		t.Helper()
		b, err := os.ReadFile(p) // #nosec G304 -- the test's own directory
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	put := func(t *testing.T, p string, b []byte) {
		t.Helper()
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// resign replaces the manifest with an edited one signed by signer.
	resign := func(t *testing.T, f fixture, keys keyset, edit func(*Manifest)) {
		t.Helper()
		m := *f.w.Manifest
		m.Components = append([]Component(nil), m.Components...)
		for i := range m.Components {
			m.Components[i].Chunks = append([]Chunk(nil), m.Components[i].Chunks...)
		}
		edit(&m)
		b, err := m.Encode()
		if err != nil {
			t.Fatal(err)
		}
		sig, err := Sign(keys.signer, b)
		if err != nil {
			t.Fatal(err)
		}
		put(t, file(f, ManifestName(m.SetID)), b)
		put(t, file(f, SignatureName(m.SetID)), sig)
	}
	verify := func(f fixture, tr Trust) error {
		_, err := Verify(ctx, f.d, f.w.Manifest.SetID, tr)
		return err
	}
	chunk := func(f fixture, c, i int) string { return file(f, f.w.Manifest.Components[c].Chunks[i].Object) }

	t.Run("I: disclosure of a set reveals neither data nor keys", func(t *testing.T) {
		f := fresh(t, k)
		assertNoKeys(t, f.root, [][]byte{k.backup, k.escrow, k.scalar(t)})
		for _, ch := range f.w.Manifest.Components[0].Chunks {
			if b := read(t, file(f, ch.Object)); bytes.Contains(b, secret[:16]) {
				t.Fatalf("chunk %s holds plaintext", ch.Object)
			}
		}
		if b := read(t, file(f, ManifestName(f.w.Manifest.SetID))); bytes.Contains(b, secret[:16]) {
			t.Fatal("the manifest holds plaintext")
		}
		// Two writes of the same data never give the same ciphertext.
		g := fresh(t, k)
		if bytes.Equal(read(t, chunk(f, 0, 0)), read(t, chunk(g, 0, 0))) {
			t.Fatal("equal plaintext gave equal ciphertext")
		}
	})

	t.Run("I: without the backup key nothing opens", func(t *testing.T) {
		f := fresh(t, k)
		tr := k.trust()
		tr.WrappingKey = k.escrow // the other key the jobs hold
		if err := verify(f, tr); !errors.Is(err, ErrWrongKey) {
			t.Fatalf("other key: %v", err)
		}
		tr.WrappingKey = random(t, KeySize)
		if err := verify(f, tr); !errors.Is(err, ErrWrongKey) {
			t.Fatalf("random key: %v", err)
		}
		// A manifest claiming the reader's key id still does not unwrap.
		other := newKeys(t)
		other.signer = k.signer
		wid, _ := KeyID(other.backup)
		resign(t, f, k, func(m *Manifest) {
			for i := range m.Components {
				m.Components[i].DataKey.WrappingKeyID = wid
			}
		})
		s, err := Open(ctx, f.d, f.w.Manifest.SetID, other.trust())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readComponent(t, s, "postgres/base"); !errors.Is(err, ErrWrongKey) {
			t.Fatalf("claimed key id: %v", err)
		}
	})

	t.Run("T: a tampered chunk is refused", func(t *testing.T) {
		f := fresh(t, k)
		p := chunk(f, 0, 3)
		b := read(t, p)
		b[len(b)/2] ^= 1
		put(t, p, b)
		if err := verify(f, k.trust()); !errors.Is(err, ErrTampered) {
			t.Fatalf("flipped bit: %v", err)
		}
		s, err := Open(ctx, f.d, f.w.Manifest.SetID, k.trust())
		if err != nil {
			t.Fatal(err)
		}
		got, err := readComponent(t, s, "postgres/base")
		if !errors.Is(err, ErrTampered) || len(got) > 3*chunkSize {
			t.Fatalf("read past a tampered chunk: %d bytes, %v", len(got), err)
		}
		// A missing chunk is refused too.
		if err := os.Remove(chunk(f, 0, 1)); err != nil {
			t.Fatal(err)
		}
		if err := verify(f, k.trust()); !errors.Is(err, ErrNotFound) {
			t.Fatalf("missing chunk: %v", err)
		}
	})

	t.Run("T: a tampered or unsigned manifest is refused", func(t *testing.T) {
		f := fresh(t, k)
		mp := file(f, ManifestName(f.w.Manifest.SetID))
		orig := read(t, mp)
		put(t, mp, bytes.Replace(orig, []byte(`"release": "`+release), []byte(`"release": "v9.9.9`), 1))
		if err := verify(f, k.trust()); !errors.Is(err, ErrSignature) {
			t.Fatalf("edited manifest: %v", err)
		}
		put(t, mp, orig)
		// Re-signed by anyone but the installation's backup signing key.
		attacker := newKeys(t)
		attacker.backup = k.backup
		resign(t, f, attacker, func(m *Manifest) { m.Release = "v9.9.9" })
		if err := verify(f, k.trust()); !errors.Is(err, ErrSignature) {
			t.Fatalf("other signer: %v", err)
		}
		g := fresh(t, k)
		if err := os.Remove(file(g, SignatureName(g.w.Manifest.SetID))); err != nil {
			t.Fatal(err)
		}
		if err := verify(g, k.trust()); !errors.Is(err, ErrSignature) {
			t.Fatalf("no signature: %v", err)
		}
		// A pinned digest refuses a different, validly signed manifest.
		h := fresh(t, k)
		tr := k.trust()
		tr.ManifestDigest = h.w.Digest
		resign(t, h, k, func(m *Manifest) { m.Release = "v1.4.1" })
		if err := verify(h, tr); !errors.Is(err, ErrTampered) {
			t.Fatalf("pinned digest: %v", err)
		}
	})

	t.Run("T: chunks reordered, moved or cut off are refused", func(t *testing.T) {
		f := fresh(t, k)
		a, b := read(t, chunk(f, 0, 1)), read(t, chunk(f, 0, 2))
		put(t, chunk(f, 0, 1), b)
		put(t, chunk(f, 0, 2), a)
		if err := verify(f, k.trust()); !errors.Is(err, ErrTampered) {
			t.Fatalf("swapped chunks: %v", err)
		}
		// Even a manifest signed by the installation's own key (a bug or an
		// insider) cannot reorder, move or truncate: each chunk's key and
		// additional data bind its position.
		g := fresh(t, k)
		ga, gb := read(t, chunk(g, 0, 1)), read(t, chunk(g, 0, 2))
		put(t, chunk(g, 0, 1), gb)
		put(t, chunk(g, 0, 2), ga)
		resign(t, g, k, func(m *Manifest) {
			c := m.Components[0].Chunks
			c[1].SHA256, c[2].SHA256 = c[2].SHA256, c[1].SHA256
			c[1].Version, c[2].Version = c[2].Version, c[1].Version
		})
		if err := verify(g, k.trust()); !errors.Is(err, ErrTampered) {
			t.Fatalf("signed reorder: %v", err)
		}
		h := fresh(t, k)
		resign(t, h, k, func(m *Manifest) {
			c := &m.Components[0]
			c.Size -= c.Chunks[len(c.Chunks)-1].Size
			c.Chunks = c.Chunks[:len(c.Chunks)-1]
		})
		if err := verify(h, k.trust()); !errors.Is(err, ErrTampered) {
			t.Fatalf("signed truncation: %v", err)
		}
		// A chunk of one component under another's name.
		i := fresh(t, k)
		cfg := read(t, chunk(i, 1, 0))
		last := len(i.w.Manifest.Components[0].Chunks) - 1
		put(t, chunk(i, 0, last), cfg)
		resign(t, i, k, func(m *Manifest) {
			c, from := &m.Components[0], m.Components[1].Chunks[0]
			c.Size += from.Size - c.Chunks[last].Size
			c.Chunks[last].Size, c.Chunks[last].Stored, c.Chunks[last].SHA256 = from.Size, from.Stored, from.SHA256
		})
		if err := verify(i, k.trust()); !errors.Is(err, ErrTampered) {
			t.Fatalf("other component's chunk: %v", err)
		}
	})

	t.Run("T: another set's chunk or manifest is refused", func(t *testing.T) {
		f, g := fresh(t, k), fresh(t, k)
		// g's chunk copied over f's: digest mismatch.
		put(t, chunk(f, 0, 0), read(t, chunk(g, 0, 0)))
		if err := verify(f, k.trust()); !errors.Is(err, ErrTampered) {
			t.Fatalf("replayed chunk: %v", err)
		}
		// Even listed with its digest in a manifest the installation's key
		// signed: another set's data key and binding.
		h, j := fresh(t, k), fresh(t, k)
		put(t, chunk(h, 0, 0), read(t, chunk(j, 0, 0)))
		resign(t, h, k, func(m *Manifest) { m.Components[0].Chunks[0].SHA256 = j.w.Manifest.Components[0].Chunks[0].SHA256 })
		if err := verify(h, k.trust()); !errors.Is(err, ErrTampered) {
			t.Fatalf("signed replayed chunk: %v", err)
		}
		// g's manifest and signature put in place of f's: another set.
		l, n := fresh(t, k), fresh(t, k)
		put(t, file(l, ManifestName(l.w.Manifest.SetID)), read(t, file(n, ManifestName(n.w.Manifest.SetID))))
		put(t, file(l, SignatureName(l.w.Manifest.SetID)), read(t, file(n, SignatureName(n.w.Manifest.SetID))))
		if err := verify(l, k.trust()); !errors.Is(err, ErrMismatch) {
			t.Fatalf("substituted manifest: %v", err)
		}
	})

	t.Run("S: another installation's set or a key snapshot is refused", func(t *testing.T) {
		f := fresh(t, k)
		tr := k.trust()
		tr.InstallationID = "00000000-0000-4000-8000-000000000001"
		if err := verify(f, tr); !errors.Is(err, ErrMismatch) {
			t.Fatalf("other installation: %v", err)
		}
		tr = k.trust()
		tr.Purpose = PurposeKeys
		if err := verify(f, tr); !errors.Is(err, ErrMismatch) {
			t.Fatalf("data set read as a key snapshot: %v", err)
		}
		// A key snapshot (under the key-escrow key) does not read as data,
		// and the backup key does not open it.
		d, _ := newDir(t)
		w, err := NewWriter(Options{Destination: d, WrappingKey: k.escrow, Signer: k.signer, Purpose: PurposeKeys,
			InstallationID: installation, Time: at, Release: release, ChunkSize: chunkSize})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.AddFrom(ctx, ComponentSpec{Name: "openbao", Kind: "raft-snapshot"}, bytes.NewReader(random(t, 2000))); err != nil {
			t.Fatal(err)
		}
		out, err := w.Finish(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(ctx, d, out.Manifest.SetID, k.trust()); !errors.Is(err, ErrMismatch) {
			t.Fatalf("key snapshot read as data: %v", err)
		}
		tr = k.trust()
		tr.Purpose = PurposeKeys
		if _, err := Verify(ctx, d, out.Manifest.SetID, tr); !errors.Is(err, ErrWrongKey) {
			t.Fatalf("key snapshot under the backup key: %v", err)
		}
		tr.WrappingKey = k.escrow
		if _, err := Verify(ctx, d, out.Manifest.SetID, tr); err != nil {
			t.Fatal(err)
		}
	})
}
