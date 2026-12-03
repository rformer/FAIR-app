# fair.backup.v1: backup sets

F-014 T-23 (design §3.11, AC-35, AC-36; ADR-022). A backup set is a signed manifest and encrypted chunks at a destination the administrator chooses: an S3 bucket (`internal/objstore`, versioned; Object Lock optional), a directory, or removable media. `internal/backup` is the authority. T-24 writes real sets (PostgreSQL, objects, configuration; key snapshots apart), T-26 restores them.

## Layout
Relative to the destination (and an S3 destination's prefix):

| Object | Content |
|---|---|
| `<set_id>/chunks/<c:6>/<k:8>` | chunk `k` of component `c` (both from 0, zero-padded): nonce (12 bytes), ciphertext, GCM tag (16 bytes) |
| `<set_id>/manifest.json` | the manifest's canonical bytes, written after every chunk |
| `<set_id>/manifest.json.sig` | base64 of the ASN.1 DER ECDSA P-256 signature over SHA-256 of the manifest's bytes, and a newline (`profilepkg.Sign`), written last |

Every object is written once: a directory creates files exclusively (0600, in 0700 directories) and syncs each file and its directory; removable media must already be mounted (the path is never created); an S3 destination refuses a name that exists and records each object's version in the manifest. A set whose signature is missing is not a set.

## The manifest
Canonical JSON (`profilepkg.Encode`: fields in the order below, two-space indentation, a final newline); readers decode strictly and refuse non-canonical bytes. Its SHA-256 is the set's digest (recorded in `install.backup`).

| Field | Value |
|---|---|
| `format` | `fair.backup.v1` |
| `set_id` | a lower-case UUID |
| `purpose` | `data` (database, objects, configuration; under the backup key) or `keys` (a key store snapshot; under the key-escrow key, written to a different destination) |
| `installation_id` | the installation's UUID |
| `time` | *T*, the point the set restores to (RFC 3339, UTC) |
| `created_at` | when the set was written (UTC) |
| `release` | the platform release that wrote it |
| `encryption` | `{cipher: "AES-256-GCM", kdf: "HKDF-SHA-256", key_wrap: "AES-256-GCM", chunk_size}`; chunk size 1 KiB to 64 MiB (default 8 MiB) |
| `signing_key_id` | hex SHA-256 of the backup signing key's SubjectPublicKeyInfo (credentials' `backup_signing_key_id`) |
| `components` | 1 or more, names unique |

A component:

| Field | Value |
|---|---|
| `name` | up to four `/`-separated segments of `[a-z0-9][a-z0-9._-]*` |
| `kind` | `[a-z][a-z0-9_-]*` (T-24 names them) |
| `attributes` | optional string map |
| `data_key` | `{wrapping_key_id, wrapped}`: the component's data key wrapped (base64 of nonce, ciphertext, tag), and the wrapping key's id |
| `size` | plaintext bytes |
| `chunks` | `{object, version, size, stored, sha256}` each: `object` must be the chunk's own name in the layout; `version` the destination's version id (S3); `size` plaintext bytes, equal to the chunk size but for the last (which may be empty only as the only chunk); `stored` = `size` + 28; `sha256` of the stored bytes |
| `objects` | optional listing of store objects copied into the component: `{store, key, version_id, sha256, size, offset, retain_until, legal_hold}`, `offset` and `size` locating the object's bytes in the component's plaintext |

## Keys and encryption
All in the FIPS 140-3 module (`GOFIPS140=v1.0.0`):

- **Wrapping key:** the backup key (`backup.key`) for a data set, the key-escrow key (`key-escrow.key`) for a key snapshot: 32 bytes, delivered by the mode's key store as base64url text (`credentials.Plan`). Its id is the first 16 bytes of HMAC-SHA-256 under the key of `fair.backup.v1 wrapping key id`, in hex; the key itself is never written.
- **Data keys:** 32 random bytes per component, wrapped with AES-256-GCM (random 96-bit nonce drawn in the module, `cipher.NewGCMWithRandomNonce`) under the wrapping key; additional data `fair.backup.v1 data key`, then purpose, set id, installation id, component index, component name and wrapping key id, each after a 0 byte.
- **Chunk keys:** chunk `k` of component `c` is sealed under its own key, HKDF-SHA-256 of the data key with the set id as salt and info `fair.backup.v1 chunk key`, 0, `c`, 0, `k`; so a key seals one chunk and no nonce is used twice under a key. AES-256-GCM with a random nonce; additional data `fair.backup.v1 chunk`, then purpose, set id, installation id, `c`, component name, `k` and `true` for the component's last chunk (`false` otherwise), each after a 0 byte. A chunk cannot be reordered, dropped from the end, or moved to another component or set, even by a manifest the installation's key signed.
- **Signing:** ECDSA P-256 over SHA-256 with the installation's backup signing key (`backup-signing.pem`; the public half is recorded with the installation).

The writer refuses a component whose plaintext holds the wrapping key, the signing key or any key the caller names (the key-escrow key for a data set), raw, base64 or hex, also across chunk boundaries; the set then cannot be finished.

## Reading and verification
A reader holds the signing public key, the wrapping key and the installation id (and may pin the manifest's digest). It:

1. reads the manifest (its one version, or the version with the pinned digest; several versions without a pin are refused) and verifies a signature over it with the trusted key before using anything it says;
2. decodes it strictly and checks the set id, installation, purpose and every component's wrapping key id;
3. reads each chunk by the manifest's name and version, checks its length and SHA-256, unwraps the data key, derives the chunk key and authenticates the chunk before returning any of its bytes.

The writer runs the whole verification after writing (`Finish`): every chunk read back from the destination, digested and authenticated. Errors: `ErrSignature`, `ErrTampered`, `ErrWrongKey`, `ErrMismatch`, `ErrFormat`, `ErrNotFound`, `ErrAmbiguous`, `ErrKeyMaterial`.
