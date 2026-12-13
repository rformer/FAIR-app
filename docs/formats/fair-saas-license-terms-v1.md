# fair.saas-license-terms.v1: a SaaS instance's licence terms

F-014 T-34 (OQ16; F-014 design §3.18; F-012 design §3.6, amended). Every SaaS instance carries a licence (`fair.license-file.v1`, the same file and the same verification as every other mode). Its terms are one JSON file per instance in this repository, `infra/instances/<instance>.license.json`, beside the instance's spec `infra/instances/<instance>.tfvars`, changed by pull request like the spec. They hold no secret. `internal/license` (`ParseTerms`, `Terms.License`, `SaaSInstallationID`) is the authority.

## The file
| Field | Value |
|---|---|
| `format` | `fair.saas-license-terms.v1` |
| `instance` | the instance id: the spec's `instance` and the file's name (3 to 21 lower-case letters, digits and hyphens, starting with a letter) |
| `customer` | `{id, name}`: as the licence's `customer` (`id`: letters, digits, `.`, `_`, `-`, at most 128; `name`: 1 to 256 bytes) |
| `not_after` | the contract term's end, an instant in UTC with whole seconds: `2027-12-31T23:59:59Z` |
| `updates_until` | the last day of the update entitlement, `2027-12-31` |
| `named_users` | optional, positive: shown and reported, never enforced |

Unknown fields are refused. Example: `infra/instances/examples/example.license.json`.

## The licence the terms give
`releasegen license saas -terms FILE -out LICENSE` writes the licence's canonical bytes for signing, issued now (or at `-issued-at`):

| Licence field | Value |
|---|---|
| `license_id` | `saas-<instance>-<issued_at as 20060102T150405Z>` |
| `customer`, `not_after`, `updates_until`, `named_users` | the terms' |
| `installation_id` | the instance's installation identifier (below) |
| `modes` | `["saas"]` |
| `issued_at`, `not_before` | the issue instant |

A term that has ended issues nothing. The licence is signed by the licence key in KMS (`releasegen sign -any -kms alias/fair-license`, ADR-018 amendment 1) in `.github/workflows/license-issue.yml` only, and assembled with `releasegen license file` (`scripts/license-issue.sh issue NAME OUTDIR`). `scripts/license-issue.sh -dry-run` issues the example's licence with a throwaway test key and verifies it.

## The installation identifier
A SaaS instance's installation identifier is derived from its instance id alone (F-014 design §3.18, "installation identifier = the instance id"): the first 16 bytes of SHA-256 over `fair.saas-installation.v1\n` followed by the instance id, made an RFC 9562 version 8 UUID (the version nibble set to 8, the variant bits to `10`), in lower-case canonical form. `releasegen license saas-id -instance NAME` prints it; every licence issued for the instance names the same installation.

## Renewal
The fleet renews a licence when the contract's term is extended: a merged change to the terms' `not_after` issues a new licence, and `fleetctl license-due -terms infra/instances` (daily in `license-issue.yml`) issues for every instance whose terms end later than its licence. A licence ending within 60 days, ended or unusable with no longer term recorded opens the `licence` issue for vendor operations.
