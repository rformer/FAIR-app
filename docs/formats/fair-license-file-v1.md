# fair.license-file.v1: the licence file

F-014 T-20 (design §3.9, AC-22, AC-23; ADR-021). A licence is one JSON file the vendor issues for one installation and the platform verifies offline, in every deployment mode, against the licence public keys compiled into the release. Nothing calls the vendor. `internal/license` is the authority.

## The file
| Field | Value |
|---|---|
| `license` | the licence (below), an object |
| `signature` | base64 of the ASN.1 DER ECDSA P-256 signature over the SHA-256 of the licence's canonical bytes (`profilepkg.Sign`'s format, without its final newline) |
| `key_id` | hex SHA-256 of the signing key's public key (SubjectPublicKeyInfo, DER) |

The canonical bytes are `encoding/json` of the licence in the field order below, two-space indentation, no HTML escaping, a final newline (`profilepkg.Encode`). The file's own formatting does not matter: the verifier decodes the licence strictly (no unknown fields) and checks the signature over its canonical bytes.

## The licence
| Field | Value |
|---|---|
| `format` | `fair.license-file.v1` |
| `license_id` | the vendor's identifier: letters, digits, `.`, `_`, `-`, at most 128 |
| `customer` | `{id, name}`: `id` as `license_id` (the installation's customer id), `name` 1 to 256 bytes |
| `installation_id` | a lower-case UUID: new in an installation's first licence (it becomes the installation's identifier), the same in every later one; a SaaS instance's id |
| `modes` | the deployment modes it permits, a non-empty subset of `saas`, `self-hosted`, `air-gapped` |
| `issued_at`, `not_before`, `not_after` | instants, UTC, whole seconds: `2027-01-15T00:00:00Z`; `not_before` before `not_after`, `issued_at` not after `not_after` |
| `updates_until` | the last day of the update entitlement, `2028-01-15`: upgrades to a minor line first released later are refused, never patches of a covered minor line |
| `named_users` | optional, positive: shown and reported, never enforced |

## Verification
The first failing check refuses the licence with its reason (recorded as `license.refused` with the reason, never the file, T-21):

| Reason | Refused when |
|---|---|
| `malformed` | not such a file (unknown fields, trailing data, larger than 64 KiB, no licence) |
| `unsigned` | no `signature` or no `key_id` |
| `unknown_key` | `key_id` is not one of the release's licence keys |
| `signature` | the signature does not verify with that key: the licence was altered or signed by another key |
| `invalid` | signed, but not a well-formed licence (above) |
| `key_not_valid` | `issued_at` is after the key's "issued until" instant (a rotated-out key) |
| `other_installation` | `installation_id` is not the recorded installation's (once one is recorded) |
| `mode_not_permitted` | the installation's deployment mode is not in `modes` |
| `not_yet_valid` | the clock is before `not_before` |
| `shorter` | a SaaS instance's renewal ends before the licence it has (the fleet's migration Job never shortens the term, F-014 T-34b) |

A licence past `not_after` verifies: what its dates mean (expiring, grace, limited) is the licence's state (T-21).

## Keys
The licence public keys are `internal/license/keys/keys.json` (`fair.license-keys.v1`), compiled into every binary that verifies licences and so covered by the image digests and the signed release manifest:

```json
{
  "format": "fair.license-keys.v1",
  "keys": [
    {"key_id": "<hex SHA-256 of the SPKI>", "issued_until": "2029-12-31T23:59:59Z", "public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"}
  ]
}
```

A key verifies only licences issued (`issued_at`) at or before its `issued_until`. Rotation adds a new key in a release before it signs anything and keeps the old one, with its cutoff, until every licence it signed has ended (OQ7). `releasegen license key -pub PUB -issued-until T` adds a key; a key already shipped is refused (its cutoff is never changed in place).

## Issuing
The licence key is a dedicated ECDSA P-256 key in AWS KMS (`alias/fair-license`, infra/modules/license-signing; ADR-018 amendment), signed with only by its sign-only role from the licence-issuing workflow in the protected environment `licensing`:

```
releasegen license build -license-id lic-2027-0001 -customer-id acme -customer-name "Acme" \
  -installation 6f1c2a4e-8b3d-4c2a-9e1f-0a1b2c3d4e5f -modes self-hosted,air-gapped \
  -not-before 2027-01-15T00:00:00Z -not-after 2028-01-15T00:00:00Z -updates-until 2028-01-15 -out license.json
releasegen sign -any -kms alias/fair-license -region us-gov-west-1 -in license.json
releasegen public -kms alias/fair-license -region us-gov-west-1 -out license-key.pub
releasegen license file -in license.json -pub license-key.pub -out acme.license
releasegen license verify -in acme.license -mode self-hosted -installation 6f1c2a4e-8b3d-4c2a-9e1f-0a1b2c3d4e5f
```

`license file` checks the signature before writing the file. Tests issue licences the same way with a throwaway key (`sign -any -key FILE`).
