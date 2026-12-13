# fair.install-decisions.v1: the decisions file

F-014 T-12 (design §3.4, AC-14). `fairctl install -decisions FILE` and `fairctl preflight -decisions FILE` read every install-time decision from a YAML file instead of asking. `internal/installer.Decisions` is the authority.

## Rules
- **Strict.** One YAML document; unknown fields, aliases and a second document are refused. Every problem is listed by field, not only the first.
- **No secrets.** Credentials are given as the paths of files that hold them (the `*_file` fields), never as values. Before the file is decoded, every key and value is checked: a value that looks secret (a JWT, any PEM block, a bearer or basic credential, a URL with a password, a provider token such as `AKIA…`, `ghp_…`, `hvs.…`, or a long random string mixing upper case, lower case and digits), or a field naming a secret (`password`, `secret`, `token`, `credential`, `access_key`, …) that is not a `*_file` path, refuses the whole file before anything runs. The refusal names the line and field, never the value.
- **Relative paths** resolve against the decisions file's directory.
- Decisions recorded at install are never replaced: resuming with the same value is accepted, a different one refused (`install.record_decision`).

## Fields
| Field | Values |
|---|---|
| `format` | `fair.install-decisions.v1` |
| `operator` | the operator's name, recorded as `operator:<name>` |
| `mode` | `saas`, `self-hosted` or `air-gapped` |
| `profile` | a built-in posture profile |
| `currency` | ISO 4217, e.g. `USD` |
| `license_file` | the path of the licence file (`fair.license-file.v1`, `docs/formats/fair-license-file-v1.md`), required: verified offline with the release's licence keys against `mode` before anything is created (step `decisions`), recorded with the installation, whose identifier it gives (design §3.9; F-014 T-21). A path, never the licence's content |
| `idp` | `kind` (`saml`: `metadata_file`; `oidc`: `issuer`, `client_id`, `client_secret_file`; `keycloak`: the bundled Keycloak), `name`, `domains`; for `saml` and `oidc`, `egress_cidrs` (the IdP's addresses: IPv4 ranges /8 to /32, at most 16, private ranges only when air-gapped) and `egress_ports` (default `[443]`, at most 4): iam's only egress to the IdP (the chart's `network.idpCIDRs`, `network.idpPorts`; F-014 T-18d). OIDC needs them for discovery, keys and tokens; SAML needs none. Without them iam reaches no IdP outside the cluster |
| `admin` | the first Platform Admin: `email`, `subject` (their IdP subject) |
| `scanner` | `access`: `grant` (with `manifest_sha256`, the permission manifest accepted) or `decline` |
| `node_fips` | `evidence`: `probe`, or `attest` with a `reason` |
| `attestations` | `pod_security` (`reason`), `storage_encryption` (`class`, `reason` each), `secrets_encryption` (`reason`: the cluster encrypts Secrets at rest where its API does not show it; preflight `secret_store`), `postgres_fips` (`reason`: a brought, managed PostgreSQL runs its cryptography in FIPS mode where preflight's MD5 test cannot show it; preflight `postgres_fips`; refused with the bundled PostgreSQL); recorded "attested, not verified" |
| `break_glass` | `enabled`; when on, `reason` and `holders` (emails) |
| `overrides` | `check`, `subject`, `reason` each; never the hard floor; none in SaaS |
| `sizes` | `audit_storage_quota` (`500Gi`), `replicas` (Deployment: 2 to 20) |
| `hosts` | `platform`, `ingress`, `keycloak` (bundled Keycloak only), `ingress_cidr`, `api_server_cidr` (IPv4, /8 to /32); `internal_cidrs` (air-gapped only, and required there: the installation's internal networks, private IPv4 ranges inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16, at most 32; the chart narrows notify's and integrate's egress to them, F-014 design §3.7) |
| `registry` | the private registry holding the images |
| `openshift` | `true` on OpenShift, OKD or MicroShift (default `false`): the chart's `platform.openshift` leaves `runAsUser`, `runAsGroup` and `fsGroup` to the restricted-v2 SCC, which assigns them from the namespace's range; every other hardening setting (non-root, read-only root filesystem, no privilege escalation, all capabilities dropped, seccomp `RuntimeDefault`) stays (F-014 T-33b). fips-probe needs the `fair-fips-probe` SCC (`deploy/k8s/openshift/fips-probe-scc.yaml`) when `node_fips.evidence` is `probe` |
| `key_store` | `kind`: `kubernetes-secrets` or `openbao` (brought: `address`, `ca_file`, `token_file`; bundled: none) |
| `tls` | `issuer`: `installation-ca` (default), `cert-manager` (`cert_manager_issuer`) or `files` (`ca_file`, `cert_file`, `key_file`) |
| `dependencies` | `postgres`, `nats`, `object_store`, `keycloak`, `openbao`, `collector`: `bundled: true`, or the brought dependency's endpoint and credential files (below); the bundled `openbao` also takes `unseal` (below) |

Brought dependencies: `postgres` (`host`, `port`, `database`, `admin_user`, `admin_password_file`, `ca_file`; the administrative connection is used only to bootstrap the roles), `nats` (`url` `tls://` or `nats://`, `ca_file`, `credentials_file`), `object_store` (`endpoint` https, `region`, `access_key_file`, `secret_key_file`, `ca_file`, `create_buckets`); for both forms `audit_bucket`, `report_bucket`, where F-002 requires it, `worm_bucket`, and optionally `backup_bucket` (versioned; default `fair-backup`: the bundled PostgreSQL's WAL and base backups and `fairctl backup run`'s sets, F-014 T-24). `collector` brought: an optional `endpoint`. Air-gapped installations refuse public addresses.

The bundled OpenBao (`dependencies.openbao.bundled: true`, `key_store.kind: openbao`; F-014 T-18c, design §3.6, D-OQ9) needs `unseal`, exactly one of:
- `shamir`: `shares` (1 to 10), `threshold` (2 to `shares`; 1 only with a single share) and `custodians`, one output path per share. `fairctl install` initializes OpenBao and writes each unseal key share to its custodian path as a new file, mode 0600, never printing or logging one. The install is refused if a custodian file already exists or its directory is accessible to anyone but its owner (POSIX mode bits: none for group or others). Keep the shares apart (removable media, one per custodian): after an OpenBao server restarts, `threshold` custodians unseal it (docs/install/keys.md).
- `kms`: auto-unseal through the customer's KMS or HSM: `seal_file` (an HCL file holding one `seal` block, which refers to its credentials as `/openbao/seal/<file name>`), `credential_files` (at most 8, mounted at `/openbao/seal/<file name>`), `egress_cidrs` (1 to 8 IPv4 ranges, OpenBao's only egress beyond its peers; private ones when air-gapped) and `recovery` (`shares`, `threshold`, `custodians` as above, for the recovery keys).

fairctl keeps OpenBao's root token in memory only and revokes it when the command ends; a resumed install generates one from the custodian files through OpenBao's authenticated `sys/generate-root-token` endpoints, logged in as the ServiceAccount `openbao/fairctl-generate-root` (docs/install/keys.md), and revokes it likewise. No field is needed for it.

```yaml
dependencies:
  openbao:
    bundled: true
    unseal:
      shamir:
        shares: 3
        threshold: 2
        custodians: [/media/custodian-a/fair-unseal-1, /media/custodian-b/fair-unseal-2, /media/custodian-c/fair-unseal-3]
```

## Example
```yaml
format: fair.install-decisions.v1
operator: Jane Admin
mode: self-hosted
profile: fedramp-moderate
currency: USD
license_file: licence/fair-license.json
idp:
  kind: oidc
  name: Corporate SSO
  issuer: https://login.example.com/
  client_id: fair-platform
  client_secret_file: secrets/oidc-client-secret
  domains: [example.com]
  egress_cidrs: [10.20.30.0/24]
admin:
  email: jane.admin@example.com
  subject: "00u1a2b3c4d5e6f7g8h9"
scanner:
  access: grant
  manifest_sha256: 3f5b9c8a6e0d1f2a4b7c9e0d1f2a3b4c5d6e7f8091a2b3c4d5e6f7a8b9c0d1e2
node_fips:
  evidence: probe
attestations:
  pod_security:
    reason: Restricted pod security is enforced cluster-wide by the platform team's admission policy
  storage_encryption:
    - class: gp3-encrypted
      reason: The storage class uses KMS-encrypted volumes
break_glass:
  enabled: false
overrides: []
sizes:
  audit_storage_quota: 500Gi
  replicas:
    gateway: 3
hosts:
  platform: fair.example.com
  ingress_cidr: 10.20.0.0/16
  api_server_cidr: 10.0.0.0/24
registry: registry.example.com/fair
key_store:
  kind: openbao
  address: https://openbao.example.com:8200
  ca_file: certs/openbao-ca.pem
  token_file: secrets/openbao-admin-token
tls:
  issuer: installation-ca
dependencies:
  postgres:
    host: db.example.com
    port: 5432
    database: fair
    admin_user: fair_admin
    admin_password_file: secrets/postgres-admin-password
    ca_file: certs/postgres-ca.pem
  nats:
    bundled: true
  object_store:
    endpoint: https://s3.example.com
    region: us-east-1
    audit_bucket: fair-audit
    report_bucket: fair-reports
    worm_bucket: fair-audit-worm
    access_key_file: secrets/s3-access-key
    secret_key_file: secrets/s3-secret-key
  keycloak:
    bundled: false
  openbao:
    bundled: false
  collector:
    bundled: true
```
