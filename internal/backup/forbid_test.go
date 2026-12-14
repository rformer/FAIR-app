package backup

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
)

// TestForbidKeyWithWhitespaceBytes: a binary key that begins or ends with
// a byte counting as whitespace is still found in its encoded forms (the
// once-flaky "escrow key base64" case of TestNoKeyMaterialInDataSet: the
// needles were the trimmed key's encodings).
func TestForbidKeyWithWhitespaceBytes(t *testing.T) {
	d, _ := newDir(t)
	k := newKeys(t)
	k.escrow[0], k.escrow[len(k.escrow)-1] = '\n', ' '
	for name, data := range map[string][]byte{
		"base64":     []byte(base64.StdEncoding.EncodeToString(k.escrow)),
		"raw base64": []byte(base64.RawURLEncoding.EncodeToString(k.escrow)),
		"raw":        k.escrow,
		"trimmed":    bytes.TrimSpace(k.escrow),
	} {
		w, err := NewWriter(Options{Destination: d, WrappingKey: k.backup, Signer: k.signer, InstallationID: installation,
			Time: at, Release: release, ChunkSize: chunkSize, Forbid: [][]byte{k.escrow}})
		if err != nil {
			t.Fatal(err)
		}
		data = append(random(t, chunkSize-20), data...)
		if err := w.AddFrom(ctx, ComponentSpec{Name: "c", Kind: "test"}, bytes.NewReader(data)); !errors.Is(err, ErrKeyMaterial) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
