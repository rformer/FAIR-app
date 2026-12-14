# Backup and restore

## What a backup holds

A backup set is everything needed to bring the installation back to one point in time, *T*:
- **PostgreSQL.** Bundled: continuous WAL archiving and scheduled base backups, each segment and stream encrypted before it leaves the database's pod, for point-in-time recovery to *T*. Brought: your own point-in-time backups; `fairctl` records *T* and verifies the restore the same way.
- **Object stores.** For the audit store, the WORM copy and the report store: a listing of every object version written up to *T* (key, version, SHA-256, retain-until, legal hold) and the objects themselves.
- **Configuration.** The decisions, the current licence, the install report and the release's `platforms.json`.

JetStream is not backed up: a restore creates the streams again.

**Keys are never inside a data backup.** The key store's own snapshot (OpenBao's raft snapshot, or the Kubernetes Secrets with `fairctl backup keys`) is encrypted under a separate key-escrow key and written to a different destination.

## Encryption and signatures

Each component of a set is encrypted with AES-256-GCM under its own data key, in chunks whose keys are derived per chunk and bound to the set, the installation, the component and the chunk's position. Data keys are wrapped with your backup key; key snapshots' data keys with the key-escrow key. Both keys are files the key store delivers only to the backup jobs; hold them in a KMS or HSM where the store offers it, and keep copies with separate custodians. The set's manifest is signed with the installation's backup signing key, whose public half is recorded at install.

A set is verified after it is written: the manifest's signature and every chunk read back and checked.

## Destinations

An S3 bucket (versioned; Object Lock recommended), a directory, or removable media (`fairctl backup run -to DIR`). Records of a set name the destination, never its credentials. In air-gapped installations the destination is inside the boundary.

## Commands

| Command | Does |
|---|---|
| `fairctl backup run [-to DIR]` | Takes a set now |
| `fairctl backup schedule` | Creates or shows the `fair-backup` CronJob |
| `fairctl backup list` | Lists sets with *T*, state and verification |
| `fairctl backup verify ID` | Verifies a set |
| `fairctl backup keys -to DIR` | Writes the key store's snapshot under the key-escrow key |

## Freshness

The posture setting `backup.max_age_hours` (default 24, at most 168) bounds the age of the newest verified set. The drift check `backup_freshness` opens a high finding on the Posture page and notifies Platform Admins (the holders of `drift.acknowledge`) when the newest verified data set is older (with none, counted from the installation's record), or when the last scheduled run failed. Key snapshots do not count as data sets. Each finding resolves by itself: the first once a verified set is fresh again, the second once a scheduled run is verified. SaaS instances are backed up by the platform and report nothing. Upgrades require a verified set no older than 24 hours.

## Restoring

Keep three things apart from the sets, with separate custodians: the key snapshot (`fairctl backup keys -to DIR`), the key-escrow key file, and the backup signing public key (`backup_signing_public_key` in the install report). A restore trusts only that public key: a set signed by any other key is refused before anything is read.

```
fairctl restore -decisions FILE -package DIR -key FILE -backup ID -from DIR   -keys DIR -key-set ID -escrow-key FILE -signing-key FILE -new-cluster   [-target-time T] [-override CHECK:SUBJECT=REASON]
```

1. verifies the release package, the licence, the key snapshot and the data set (every manifest signature and every chunk) before anything changes;
2. writes the snapshot's keys into the new cluster's key store (an entry already there with other contents stops the restore), then delivers what a snapshot never holds: the backup signing key is generated anew;
3. recovers the bundled PostgreSQL to *T* (the set's base backup and WAL staged in the new backup bucket under the restored backup key and the new signing key) and compares every table's row count with the counts at *T* before anything writes;
4. closes the installation (`restoring`: every service answers 503 `installation_closed` except health) and records the restore (`restore.started`);
5. creates the buckets and streams, puts every object back with its retain-until date (never shorter) and legal hold, and maps the stores' new version identifiers back in the database (`audit.restore_versions`, `report.restore_versions`; `restore.objects_mapped`);
6. declares the audit trail's gap when checkpoint copies past *T* survive (below);
7. installs the chart (the services start and answer 503 while the installation is closed);
8. verifies: `amcheck` on every B-tree index, the row counts, no row MAC mismatches (`posture.mac_mismatches()`), every object the database references present with its recorded digest, and the audit trail's full verification including archives and WORM copies (`audit verify -once -full`, run in an audit pod). The installation opens only when every check passed (`restore.verified`); otherwise it stays closed with the report (`restore.failed`).

`fairctl restore verify -decisions FILE -package DIR -key FILE` closes the installation again and runs the checks once more (the row counts as first compared); it opens when they pass. The same installation identifier, licence and keys hold on the new cluster. The new cluster carries the decisions' attestations, and the chart's preflight takes the decisions' overrides and any `-override` given; the hard floor is never overridden.

Limits of this build: a restore goes into a new cluster (`-new-cluster`) and to the set's own *T*; the data set is read from a directory (`fairctl backup run -to DIR`, which embeds the bundled database's backups); the bundled OpenBao is not restored (its raft snapshot is not taken); a brought PostgreSQL is restored by you to *T* first, and its row counts are not compared.

### The audit trail after a restore

Checkpoints written after *T* may still exist outside the platform, in the WORM copy and your SIEM. The restore lists them, checks their signatures and that they chain from the restored head, and records the gap (`audit.restore_gap_declared`, high). Numbering resumes after the highest lost sequence, so no audit record number is used twice. Verification accepts only a declared gap whose copies chain; any other gap is still a failure.

## Drills

Test a restore regularly, into a separate cluster, and keep a record of each drill: the procedure and the record's format are in the operations documentation (`docs/operations/restore-drill.md`, records `fair.restore-drill.v1` in `docs/operations/drills/`).
