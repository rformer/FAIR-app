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

## Component kinds (F-014 T-24)

The installation writes three kinds of set, all in this format:

- **WAL sets** (`cmd/pgbackup`, the bundled PostgreSQL's CloudNativePG plugin): one set per WAL file (segment, `.partial`, `.history`, `.backup`), component `postgres/wal`, kind `pg-wal`, attributes `file`, `sha256`, `size`. The set id is deterministic: a UUID from SHA-256 of the installation id, the file name and an attempt number 0 to 15 (`pgbackup.WALSetID`). Archiving the same file again succeeds when a complete set (one with a signature) holds the same SHA-256 and is refused when it holds other content; an attempt with objects but no signature is an interrupted one and the next attempt is used. A WAL file is therefore listed by its own small manifest; no manifest lists the whole WAL range.
- **Base backup sets** (`cmd/pgbackup`, asked for through a CloudNativePG `Backup` with method `plugin`): component `postgres/base`, kind `pg-base`, a tar of the data directory (PostgreSQL's low-level API: `pg_backup_start`, the files without `pg_wal`'s and the other excluded contents, `pg_backup_stop`, then `backup_label` and `tablespace_map`). Attributes: `begin_lsn`, `begin_wal`, `end_lsn`, `end_wal`, `timeline`, `wal_segment_size`, and the backup's T: `target_time` (taken after `pg_backup_stop`), `target_lsn` (the insert position then; restore stops there), `target_wal` (its segment, switched and archived before the base set is finished). T is taken while every permanent table is locked in SHARE mode, and the base set also holds `postgres/row-counts`, kind `pg-row-counts`: a `fair.backup.pg-row-counts.v1` JSON document (`tables`: every permanent table's row count at T, by schema-qualified name; attribute `target_lsn`). The data set's index repeats them (`row_counts`); a restore compares them right after recovery, before anything writes (F-014 T-26).
- **Data sets** (`fairctl backup run`, the `fair-backup` CronJob; purpose `data`; the set at T):
  - `postgres`, kind `pg-index`: a `fair.backup.pg-index.v1` JSON document (`base`: set id and manifest digest; `target_time`, `target_lsn`, `timeline`; `wal`: every WAL file from the base's `begin_wal` to `target_wal`, with the timeline's history file above timeline 1, each with its set id and manifest digest). Every pinned set is read back and verified before the data set is written. With `-to DIR` the base backup and the WAL files are also copied in (`postgres/base`, `postgres/wal/<file in lower case>`, attributes `source_set_id`, `source_digest`) and the index says `embedded: true`, so the set restores without the backup bucket. A brought database is kind `pg-external` with only `point_in_time` (the customer's PITR restores to T).
  - `objects/<store>` for `audit-store`, `audit-worm`, `report-store`, kind `objects`: every version last modified at or before T, in key, time and version order, concatenated. Each is listed in the component's `objects` with `store`, `key`, `version_id`, `sha256`, `size`, `offset`, `retain_until` (compliance mode) and `legal_hold`, so a restore puts it back with the same retention and hold.
  - `configuration/install` (`install.status()`: the installation, decisions, releases and their install reports), `configuration/license` (the current licence file's `license`, `signature`, `key_id`), and when run from the administrator's machine `configuration/decisions` and `configuration/platforms` (the package's `platforms.json`), kind `configuration`.
  - The key-escrow key is refused anywhere in a data set's plaintext (`Options.Forbid`).
- **Key snapshots** (`fairctl backup keys -to DIR`; purpose `keys`; wrapped by the key-escrow key): `secret/<namespace>/<name>` (kind `k8s-secret`, a JSON `{namespace, name, data}`; OpenBao entries as namespace `openbao` with the path's slashes as dots) for every entry of the credentials plan but the key-escrow key and the signing key, and `backup-signing-public` (kind `public-key`), the signing key's public half, which a restore trusts before the database is back. The OpenBao raft snapshot (`openbao/raft`, kind `openbao-raft`) is reserved.

Each set is recorded in `install.backup` (set id, purpose, origin `manual` or `scheduled`, destination label, release, operator, T, components, manifest digest, state `running` then `verified` or `failed`) and each signing key's public half in `install.backup_key`; `fairctl backup verify` trusts the recorded key and digest.
