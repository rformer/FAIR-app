package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"strconv"
)

// aeadRandom is AES-256-GCM with a random nonce drawn inside the module
// (cipher.NewGCMWithRandomNonce, the FIPS 140-3 approved form): Seal
// returns nonce || ciphertext || tag.
func aeadRandom(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// binding is the context a key or chunk is bound to: every field joined
// by a 0 byte after a label.
func binding(label string, fields ...string) []byte {
	b := []byte(Format + " " + label)
	for _, f := range fields {
		b = append(b, 0)
		b = append(b, f...)
	}
	return b
}

// wrapAAD binds a wrapped data key to its set, installation, purpose,
// component and wrapping key.
func wrapAAD(m *Manifest, c int, name, wrappingKeyID string) []byte {
	return binding("data key", m.Purpose, m.SetID, m.InstallationID, strconv.Itoa(c), name, wrappingKeyID)
}

// chunkAAD binds a chunk to its set, installation, purpose, component,
// index and whether it is the component's last.
func chunkAAD(m *Manifest, c int, name string, k int, last bool) []byte {
	return binding("chunk", m.Purpose, m.SetID, m.InstallationID, strconv.Itoa(c), name, strconv.Itoa(k), strconv.FormatBool(last))
}

// chunkKey derives chunk k's own key from the component's data key
// (HKDF-SHA-256, salt the set id), so no key ever seals two chunks.
func chunkKey(dataKey []byte, setID string, c, k int) ([]byte, error) {
	return hkdf.Key(sha256.New, dataKey, []byte(setID), string(binding("chunk key", strconv.Itoa(c), strconv.Itoa(k))), KeySize)
}

func wrapKey(kek, dataKey, aad []byte) ([]byte, error) {
	a, err := aeadRandom(kek)
	if err != nil {
		return nil, err
	}
	return a.Seal(nil, nil, dataKey, aad), nil // #nosec G407 -- NewGCMWithRandomNonce draws the nonce; Seal takes nil
}

func unwrapKey(kek, wrapped, aad []byte) ([]byte, error) {
	a, err := aeadRandom(kek)
	if err != nil {
		return nil, err
	}
	k, err := a.Open(nil, nil, wrapped, aad)
	if err != nil || len(k) != KeySize {
		return nil, ErrWrongKey
	}
	return k, nil
}

func sealChunk(dataKey []byte, m *Manifest, c int, name string, k int, last bool, plain []byte) ([]byte, error) {
	ck, err := chunkKey(dataKey, m.SetID, c, k)
	if err != nil {
		return nil, err
	}
	a, err := aeadRandom(ck)
	if err != nil {
		return nil, err
	}
	return a.Seal(nil, nil, plain, chunkAAD(m, c, name, k, last)), nil // #nosec G407 -- NewGCMWithRandomNonce draws the nonce; Seal takes nil
}

func openChunk(dataKey []byte, m *Manifest, c int, name string, k int, last bool, stored []byte) ([]byte, error) {
	ck, err := chunkKey(dataKey, m.SetID, c, k)
	if err != nil {
		return nil, err
	}
	a, err := aeadRandom(ck)
	if err != nil {
		return nil, err
	}
	p, err := a.Open(nil, nil, stored, chunkAAD(m, c, name, k, last))
	if err != nil {
		return nil, ErrTampered
	}
	return p, nil
}
