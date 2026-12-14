# fair.decommission-record.v1: the decommissioning record

F-014 T-30 (design §3.14, AC-49, AC-50). `fairctl decommission destroy` writes this record when it has destroyed an installation's data: what was destroyed and when, what is kept and until when, the digests of the final exports, where the audit trail ends and the public keys that verify what remains. It is signed with the installation's export signing key (the posture service's OSCAL export key) just before that key is destroyed, so nothing that holds the private key survives the record. `internal/decommission` is the authority; the schema is `fair-decommission-record-v1.schema.json`.

The record is `decommission-record.json` in the decommissioning directory, beside the final exports (`decommission export`), the kept public keys (`kept-keys/<purpose>-<key id prefix>.pem`) and the resumable progress file `decommission-state.json` (no secrets). `fairctl decommission record -dir DIR [-key PUB]` verifies and prints it; keep the directory for as long as your retention requires.

## The file
| Field | Value |
|---|---|
| `record` | the record (below), an object |
| `signature` | base64 of the ASN.1 DER ECDSA P-256 signature over the SHA-256 of the record's canonical bytes |
| `key_id` | hex SHA-256 of the signing key's public key (SubjectPublicKeyInfo, DER): the record's `export` key |

The canonical bytes are `encoding/json` of the record in the field order below, two-space indentation, no HTML escaping, a final newline (`profilepkg.Encode`, as for licence files). The verifier decodes the file strictly (no unknown fields, no trailing data, at most 16 MiB), checks the signature over the record's canonical bytes with the key given (`-key`, pinned) or else the `export` key the record lists under `key_id`, then checks the record.

## The record
| Field | Value |
|---|---|
| `format` | `fair.decommission-record.v1` |
| `installation_id`, `customer_id`, `mode` | the installation's, from `install.installation` |
| `release` | the fairctl release that destroyed it |
| `operator` | the decisions file's operator |
| `started_at` | when decommissioning started (`install.decommission_started`, recorded by `decommission export`) |
| `completed_at` | when the record was signed |
| `final_exports` | every final export, verified before anything was destroyed: `kind`, `file`, `sha256`, `size`, `verified_at` (below) |
| `trail` | where the audit trail ends (below) |
| `destroyed` | items destroyed, each with `at` |
| `kept` | items kept, each with `until` (the end of its retention lock) or `legal_hold: true`, never `at` |
| `public_keys` | the keys kept to verify what remains: `purpose` (`checkpoint`, `export`, `backup_signing`), `key_id`, `public_key` (PEM); the `export` key is required |

### Final exports
| Kind | File | Verified as |
|---|---|---|
| `risk` | `risk-export.json` | `fair.risk.v1` (F-003), the whole root business unit with archived items |
| `report:register:json`, `report:acceptances:json`, `report:treatment:json` | `report-<kind>.json` | `fair.report.v1` (F-010) |
| `report:register:csv`, `report:acceptances:csv`, `report:treatment:csv` | `report-<kind>-csv.zip` | a ZIP of tables (F-010) |
| `audit` | `audit-export.zip` | the evidence export of the whole trail (F-002-AC-32), verified as `fair-audit-verify verify-export` does, pinned to the trail's checkpoint keys |

Each file's SHA-256 and size are recorded in the database (`install.final_export`, event `install.final_export_recorded`) when it is taken, and checked again by `destroy` before anything is destroyed.

### Trail
| Field | Value |
|---|---|
| `last_segment`, `last_seq`, `chain_hash` | the last checkpoint's segment, sequence number and chain hash: the trail ends there |
| `checkpoint` | that checkpoint: `statement` (the signed statement, an object) and `signature` (base64) |
| `archives` | how many archives hold the trail in the audit store |
| `final_events` | the final run's own events (the last checkpoint, the archives, the verification): `type`, `time`, `target`, `attributes`. No later segment can hold them, so the record does. |

### Items
| Field | Value |
|---|---|
| `kind` | `database`, `object_version`, `key`, `audit_archive`, `cluster_objects` |
| `name` | what it is: a store object as `<key> version <version id>`, a key by its credentials group |
| `location` | where it is or was: a store and bucket, a key store entry, the database's host |
| `at` | destroyed items: when |
| `until` | kept items: the end of the version's retention lock (or the audit archive's `destroy_after`) |
| `legal_hold` | kept items under a legal hold |
| `note` | optional |

Audit records within their total retention or under a legal hold are never destroyed: their archives and write-once copies stay locked in the stores and are listed here. A store version that no lock, hold or audit retention protects is deleted; one count per store is listed under `destroyed`.

## Example
```json
{
  "record": {
    "format": "fair.decommission-record.v1",
    "installation_id": "8b0c3f4e-1d2a-4b5c-9e8f-0a1b2c3d4e5f",
    "customer_id": "customer-1",
    "mode": "self-hosted",
    "release": "1.4.0",
    "operator": "Robin Admin",
    "started_at": "2026-12-01T09:00:00Z",
    "completed_at": "2026-12-01T12:00:00Z",
    "final_exports": [
      {"kind": "audit", "file": "audit-export.zip", "sha256": "<hex>", "size": 1048576, "verified_at": "2026-12-01T10:00:00Z"}
    ],
    "trail": {
      "last_segment": 41, "last_seq": 9000, "chain_hash": "<hex>",
      "checkpoint": {"statement": {"v": 1, "segment": 41}, "signature": "<base64>"},
      "archives": 41,
      "final_events": [{"type": "audit.checkpoint", "time": "2026-12-01T11:00:00Z", "target": "checkpoint:41", "attributes": {"segment": "41"}}]
    },
    "destroyed": [{"kind": "database", "name": "the platform's database", "location": "database fair on db.example.com", "at": "2026-12-01T11:30:00Z"}],
    "kept": [{"kind": "audit_archive", "name": "segment 1 (120 records, sha256 <hex>)", "location": "audit-store: segments/<instance>/1.jsonl.gz version <id>", "until": "2033-12-01T00:00:00Z"}],
    "public_keys": [{"purpose": "export", "key_id": "<hex>", "public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"}]
  },
  "signature": "<base64>",
  "key_id": "<hex>"
}
```
