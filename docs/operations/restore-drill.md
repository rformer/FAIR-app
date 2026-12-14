# Restore drill

F-014 AC-42 (design §3.11). A restore that has never been tried is not a backup. Drill one at
least every quarter, and after any change to the backup destination, the key store or the
custodians, into a cluster that is not the production one.

## Before the drill

- The custodians bring what is kept apart from the sets: the key snapshot directory
  (`fairctl backup keys -to DIR`), the key-escrow key file, and the backup signing public
  key (`backup_signing_public_key` in the install report).
- A data set on removable media (`fairctl backup run -to DIR`), or the newest verified one
  copied to a directory. `fairctl backup verify ID` passes on it.
- A new, empty cluster meeting the release's platform requirements, the release package and
  its pinned release key, and a decisions file for the new cluster (its node addresses and,
  where the old cluster's findings named nodes, overrides for the new ones). The licence the
  decisions name is the installation's own.

## Procedure

1. `fairctl preflight` against the new cluster with the decisions; note each finding the
   cluster cannot meet (never the hard floor) as an `-override`.
2. `fairctl restore -decisions … -package … -key … -backup ID -from DIR -keys DIR -key-set
   ID -escrow-key FILE -signing-key FILE -new-cluster [-override …]`. Time it.
3. Check: the command ends with every check passed and the installation `open`; the
   installation identifier and licence are the old ones; a record known to be written just
   before *T* is present and one written after is not; the audit trail's events
   `restore.started`, `restore.objects_mapped`, `restore.verified` are recorded.
4. Prove the gate: change one posture setting row directly in the database (a MAC mismatch)
   and run `fairctl restore verify`. It must fail on `row_macs` and leave the installation
   closed. Put the row back and verify again: it opens.
5. Remove the drill cluster, or keep it closed, so that two installations with one identifier
   never serve users at once.

## Record

Each drill leaves a record in `docs/operations/drills/`, named
`<date>-restore.md`, format `fair.restore-drill.v1`:

| Field | Holds |
|---|---|
| `format` | `fair.restore-drill.v1` |
| `date` | the drill's date (UTC) |
| `release` | the release restored with |
| `run_by` | who ran it (a person, or the test that ran it) |
| `environment` | the drill cluster: distribution, version, dependencies bundled or brought, key store |
| `set` | the data set's id and *T*; the key snapshot's id |
| `restore` | the restore's id (`install.restore`) |
| `durations` | the restore's duration, and the time to the installation opening |
| `checks` | each verification check and its outcome, the first run and the gate's runs |
| `result` | `pass` or `fail` |
| `findings` | what the drill showed, and the changes it led to |

The record holds no key, password or token: name the files the custodians brought, never
their contents.

`TestBackupRestore` (`cmd/fairctl`, `FAIR_TEST_BACKUP_KIND=1`, CI job `install-kind`) runs
steps 1 to 4 on kind on every change: a bundled installation backed up, restored into a
second kind cluster, and the gate shown with a MAC mismatch, a failing audit verification and
a missing referenced object.
