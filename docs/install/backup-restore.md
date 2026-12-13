# Backup and restore

> **Not yet available in this build.** The backup format and its encryption are implemented ([fair.backup.v1](../formats/fair-backup-v1.md)), but `fairctl restore` answers "not yet available in this build" and exits with code 2. This guide describes the approved design. Until the commands ship, back up a brought database with its own point-in-time recovery and the object stores with their own replication, and keep the key store's backup apart from both.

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

`fairctl restore -backup ID [-target-time T] [-new-cluster]`:
1. verifies the manifest's signature before reading anything else;
2. closes the installation (`restoring`: every service answers 503 `installation_closed` except health);
3. restores the keys from the key snapshot, PostgreSQL to *T*, and every object with its retain-until date (never shorter) and legal hold;
4. maps the stores' new version identifiers back in the database, and re-creates the streams;
5. verifies before opening: index checks on every platform index and the manifest's row counts, no row MAC mismatches, a full audit trail verification including archives and WORM copies, and every object the database references present with its recorded digest.

Any failure keeps the installation closed with the verification report; `fairctl restore verify` runs the checks again. The same installation identifier, licence and keys hold on a new cluster.

### The audit trail after a restore

Checkpoints written after *T* may still exist outside the platform, in the WORM copy and your SIEM. The restore lists them, checks their signatures and that they chain from the restored head, and records the gap (`audit.restore_gap_declared`, high). Numbering resumes after the highest lost sequence, so no audit record number is used twice. Verification accepts only a declared gap whose copies chain; any other gap is still a failure.

## Drills

Test a restore regularly, into a separate cluster, and keep a record of each drill.
