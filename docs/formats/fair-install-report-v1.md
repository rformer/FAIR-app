# fair.install-report.v1: the install report

F-014 T-18a (design §3.4, AC-09, AC-13). The last step of `fairctl install` (`report`) writes what the install did, in two forms beside the install log, and records both in `install.report` with the install's release record, in the transaction that opens the installation (`install.complete`, event `install.completed`). Platform Admins see it on the Posture page (`install.status()`). `internal/installrun.InstallReport` is the authority; `fair-install-report-v1.schema.json` describes the JSON.

- `fair-install-report.json`: the report as JSON (below).
- `fair-install-report.txt`: the same as plain lines, one fact per line (no escape sequences).

The report is built from the decisions file and the install log only (never from a value that looks secret: the database refuses one), so building it again gives the same report: a resumed `report` step records nothing new, and a different report for the same release record is refused.

## Fields
| Field | Value |
|---|---|
| `format` | `fair.install-report.v1` |
| `release`, `manifest_digest`, `package_digest` | the verified release, the SHA-256 of its `release-manifest.json` and `package-manifest.json` |
| `installation_id`, `customer_id` | from the licence |
| `mode`, `profile`, `operator` | the decisions' |
| `started`, `finished` | when `verify` first ran and when `report` first ran (RFC 3339, UTC) |
| `decisions` | every decision recorded in `install.decision`: `key`, `value`, `attested`, `status` (`decided`, or `attested, not verified`), `reason` |
| `attestations` | the attested ones again (node FIPS mode, pod security, storage-class, Secrets and PostgreSQL FIPS encryption), each `attested, not verified` |
| `preflight` | every preflight run of the install: `run_id`, `purpose`, `result`, `digest` (of the report in `install.preflight`), times, `failures` and `not_assessed` findings (check, subject, severity, hard floor, overridden, note) |
| `overrides` | the last run's overrides: check, subject, reason, applied or the refusal, and the deployment exception that records an applied one |
| `provisioned` | per provisioning step, what it created, by name (store entries, roles, buckets, streams, the Helm release); never a value |
| `steps` | each step's first start, last completion and seconds |

## Text form
```
install report (fair.install-report.v1)
release: v1.2.3
release manifest digest: 3f5b…
installation: 8f1d2c3b-4a5e-4f60-9a7b-0c1d2e3f4a5b (customer acme)
mode: self-hosted
profile: fedramp-moderate
operator: Jane Admin
decision currency: "USD"
decision node_fips: {"evidence":"attest"} (attested, not verified: The nodes run the platform team's FIPS-enabled image)
attestation node_fips: The nodes run the platform team's FIPS-enabled image (attested, not verified)
preflight run 6f2c… (install): passed_with_overrides, digest 9a1b…, 2026-12-01T10:00:00Z to 2026-12-01T10:01:00Z
  failed: pod_hardening workload/fair-platform/Deployment/iam [high] (overridden)
override pod_hardening workload/fair-platform/Deployment/iam: applied (vendor fix scheduled); deployment exception 1c2d…
provisioned by provision: bucket/fair-audit, stream/FAIR_IAM
step verify: 2026-12-01T09:59:00Z to 2026-12-01T09:59:05Z (5 s)
```
