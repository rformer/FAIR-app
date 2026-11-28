# FAIR Risk Platform

A container-native platform for quantitative FAIR risk analysis, a risk register, and the risk-acceptance lifecycle. It is designed for enterprise risk teams and runs either as vendor-operated SaaS or self-hosted, including air-gapped installs.

The project follows a **spec-driven workflow**: nothing is built without approved requirements and an approved design. See [`specs/`](specs/README.md) and [`CLAUDE.md`](CLAUDE.md).

## Status

**F-001 Phase 0 (Foundations) is complete.**

| Task | What | Where |
|---|---|---|
| T-00a | Audit event contract and stub sinks (JSON lines, RFC 5424 syslog over TCP/TLS (retired by F-002 T-16), memory, fan-out). Sink failures are always surfaced, never dropped. | `pkg/audit` |
| T-00b | Settings registry implementing the F-015 contract (see below) | `pkg/settings` |
| T-00c | CI pipeline (see below) | `.github/workflows/ci.yml`, `Dockerfile` |
| T-01 | `iam` service skeleton (see below) | `cmd/iam`, `internal/` |
| T-02 | Database role model and migration framework (see below) | `db/`, `scripts/` |

**T-00b settings registry** includes:
- strictness ordering for every setting
- the three built-in profiles: FedRAMP Moderate, CMMC L2 (800-171 Rev 2), and Enterprise Baseline
- the hard floor
- tighten-now / loosen-within-bounds / dual-approval rules
- time-limited exceptions with auto-revert and renewal
- SaaS SecOps notification
- fail-closed behavior when audit is unavailable

**T-00c CI** runs gofmt, vet, govulncheck, golangci-lint, race tests in FIPS mode, and Postgres role tests. It then builds the image, verifies it (non-root, read-only filesystem, FIPS on, refuses to start without TLS), produces an SBOM and a Trivy scan, and on `main` pushes the image with a keyless cosign signature and SBOM attestation.

**T-01 `iam` skeleton** provides:
- hardened TLS server: TLS 1.2 hard floor, security headers, timeouts
- `/healthz` and `/readyz`, with readiness checks that never leak dependency errors
- JSON logs and graceful shutdown
- refuses to start without TLS or the FIPS 140 module in production

**T-02 database role model:**
- `fair_owner` and `authz_definer` cannot log in.
- `app_rw` and `app_engine` are NOBYPASSRLS, own nothing, and cannot read the context-key table.
- Migrations are checksummed and refuse to re-apply a modified migration.
- `iam migrate` (T-02b) embeds the migrations, applies them as `app_migrator` under `SET ROLE fair_owner`, and then installs the release permission catalog and built-in roles.
- `iam worker` (T-08) is the scope worker. River jobs (schema `river`) drain the access-change outbox into `authz.user_scope`, publish `iam.scope.changed` to NATS JetStream, and reconcile nightly. It needs `FAIR_DB_PASSWORD_FILE` (app_rw), the libpq variables, `FAIR_NATS_URL` (`tls://` in production) and optionally `FAIR_NATS_CREDS_FILE`. The installer provisions JetStream streams capturing `iam.scope.changed`, `iam.session.revoked` and `iam.user.deactivated` (`scope.Subjects`); the worker refuses to start without them.
- The bootstrap script repairs role drift.

Next up is **Phase 1, the authorization core**: the BU closure table, the signed database context (ADR-007), the RLS harness, and the benchmark gate. See `specs/` for the full task list.

## Layout
```
cmd/iam/            iam service entrypoint (`iam migrate` runs migrations)
cmd/posture/        posture service entrypoint (F-015; connects as app_posture)
cmd/audit/          audit trail service (F-002; connects as app_audit): sequencer, checkpoints
cmd/notify/         notification service (F-009; connects as app_notify): in-app, email and webhook delivery
cmd/integrate/      integrate service (F-011; connects as app_integrate): connectors and their sealed credentials
cmd/audit-verify/   fair-audit-verify, the offline evidence verifier (F-002 T-10; docs/operations/audit-verification.md)
internal/audit      audit service: leader, sequencer, checkpointer; integrity/ (ADR-011) and evidence/ (formats, verification)
internal/objstore   S3-compatible object storage with Object Lock (ADR-012)
internal/auditapi   Audit API (F-002 T-12; api/openapi/audit.yaml), served by the audit service
internal/config     environment config with secure-by-default validation
internal/server     hardened HTTP/TLS server, health and readiness
internal/migrate    embedded migration runner
internal/dbconn     PostgreSQL connection policy (secret files, verified TLS)
internal/scope      scope worker (River jobs, event delivery)
internal/natspub    NATS JetStream publisher
internal/rlstest    RLS negative-test harness for BU-owned tables (T-10)
internal/oscal      OSCAL 1.2.3 parse/validate/marshal (F-015 T-01)
internal/profilegen OSCAL profile resolution, bindings, in-repo profile generation (F-015)
internal/profilepkg signed profile package format: encode, verify, release manifest (F-015 T-06)
cmd/profilegen      build-time tool: `go run ./cmd/profilegen profiles|packages|sign|verify|release-check`
profiles/           in-repo OSCAL profiles (CMMC L2, Enterprise Baseline) and the CMMC mapping table
bindings/           one YAML binding per security setting: defaults, bounds, value origins (F-015 §4.1)
profiles/packages/  generated profile packages and their digest manifest; signed at release (F-015 §4.3)
third_party/oscal   pinned OSCAL schema and NIST content, SHA-256 manifest
internal/access     permission catalog and built-in roles
pkg/audit           security event contract and sinks
pkg/settings        security settings registry and change rules (F-015 contract)
pkg/authz           authorization library contract (implementation in Phase 1)
db/bootstrap        role creation (run once by installer/DBA)
db/migrations       schema migrations, embedded in the binary (run as app_migrator)
db/tests            database security, worker and scale tests
db/rivergen         generates River's schema as migrations
scripts/            db-bootstrap.sh
deploy/k8s          reference hardened manifest (Helm/Zarf bundle comes with F-014)
specs/              approved specs (requirements, designs, tasks, ADRs)
```

## Develop

Requirements: Go 1.26+, PostgreSQL 16+ and `psql` (for the DB tests).

```sh
make test       # unit tests, race detector, FIPS 140 module
make build      # bin/iam (FIPS build)

# Run locally without TLS (development only; refused in production)
FAIR_ENV=development FAIR_ALLOW_PLAINTEXT=true FAIR_LISTEN_ADDR=127.0.0.1:8080 ./bin/iam

# Database security tests against a local server (admin connection via libpq vars)
make test-db PGHOST=localhost PGPORT=5432 PGUSER=postgres PGPASSWORD=...
```

Without a local PostgreSQL or `psql`, run the database tests in Docker:

```sh
docker network create fairtest
docker run -d --name fairpg --network fairtest -e POSTGRES_PASSWORD=pgtest postgres:16
docker run -d --name fairnats --network fairtest nats:2.10 -js
docker run --rm --network fairtest -v "$PWD:/src" -w /src \
  -e PGHOST=fairpg -e PGUSER=postgres -e PGPASSWORD=pgtest -e GOFLAGS=-buildvcs=false \
  -e FAIR_TEST_NATS=nats://fairnats:4222 \
  golang:1.26-bookworm sh -c 'apt-get update -qq && apt-get install -y -qq postgresql-client >/dev/null && make test-db'
```

### Database setup (installer / DBA)

```sh
# 1. Roles (passwords come from files, never literals). Re-run on every
#    upgrade: releases may add roles (F-015 T-08 adds app_posture and
#    posture_definer).
PGDATABASE=fair FAIR_MIGRATOR_PASSWORD_FILE=... FAIR_RW_PASSWORD_FILE=... \
FAIR_ENGINE_PASSWORD_FILE=... FAIR_POSTURE_PASSWORD_FILE=... FAIR_GATEWAY_PASSWORD_FILE=... FAIR_AUDIT_PASSWORD_FILE=... ./scripts/db-bootstrap.sh

# 2. Migrations and release catalog (as app_migrator). In production the
#    server certificate must be verified: PGSSLMODE=verify-full.
PGDATABASE=fair PGSSLMODE=verify-full FAIR_MIGRATOR_PASSWORD_FILE=... ./bin/iam migrate

# 2b. The services' keys (F-001 T-41; docs/install/keys.md): create them, register
#     the DB-context key (as app_migrator), load them into the mode's store (cloud
#     secret manager + External Secrets in SaaS, OpenBao/Vault or Kubernetes Secrets
#     self-hosted and air-gapped; deploy/k8s/keys), then delete the directory.
./bin/iam keys init -dir ./fair-keys
PGDATABASE=fair PGSSLMODE=verify-full FAIR_MIGRATOR_PASSWORD_FILE=... ./bin/iam keys register -dir ./fair-keys

# 3. Posture row-MAC key (F-015 T-09), once per install, as app_migrator with
#    SET ROLE fair_owner. fairctl install generates it in Go from the FIPS module
#    (F-014 T-17, internal/dbbootstrap.InstallMACKey: once, skipped when a key is
#    active) and passes it to posture.add_mac_key; by hand, pass 32+ bytes from
#    the FIPS module or your KMS, never authz.gen_random_bytes (OpenSSL, outside
#    the module). Rotate: add a new key, then
#    SELECT posture.retire_mac_key('<old id>'); rows signed by it still verify.
#    SELECT posture.add_mac_key('k1', '\x<64 hex digits from your KMS>'::bytea);
#    Also record the deployment mode (F-015 T-15). Every service's
#    FAIR_DEPLOYMENT_MODE (saas, self-hosted or air-gapped) must match it,
#    an air-gapped install refuses outbound integrations, and in SaaS mode the posture service
#    also needs FAIR_SECOPS_WEBHOOK_URL and FAIR_SECOPS_SECRET_FILE:
#    SELECT posture.set_deployment_mode('self-hosted');   -- or 'saas', 'air-gapped'

# 4. Select the security profile and seed every setting from it (F-015 T-10;
#    once, audited). iam migrate has already loaded the release's packages.
#    Default: fedramp-moderate; also cmmc-l2-r2, enterprise-baseline.
PGDATABASE=fair PGSSLMODE=verify-full FAIR_DB_PASSWORD_FILE=<app_posture password file> \
  ./bin/posture seed -profile fedramp-moderate

# Later, offline: load a signed release of profile packages (profilegen sign)
# with the bundled release public key.
./bin/posture import -pub release-signing.pub -dir <release dir>

# Deployment drift (F-015 T-27): posture-scanner (deploy/k8s/posture-scanner.yaml,
# image target posture-scanner) reports to posture's scanner channel, which
# posture opens with FAIR_SCANNER_GRPC_ADDR (e.g. :9443),
# FAIR_SCANNER_GRPC_CERT_FILE / _KEY_FILE and FAIR_SCANNER_CLIENT_CA_FILE
# (required in SaaS mode). Live check on kind: scripts/k8s-e2e-scanner.sh.
# The scanner (T-28) also reads the signed platform release manifest from the
# fair-release-manifest ConfigMap (release-manifest.json, .sig and
# release-signing.pub): go run ./cmd/releasegen manifest -release X -images
# images.json -out release-manifest.json, then releasegen sign -key FILE -in
# release-manifest.json. Installer attestations: FAIR_PSA_DEFAULT, node label
# fair-platform.io/fips, StorageClass annotation fair-platform.io/encrypted-at-rest.
# Node FIPS (T-29): deploy/k8s/fips-probe.yaml (image target fips-probe; on
# OpenShift also deploy/k8s/openshift/fips-probe-scc.yaml, and build that
# release's manifest with -deploy deploy/k8s,deploy/k8s/openshift). Nodes
# whose probe is declined are attested with the label fair-platform.io/fips=attested.
# Kubernetes-access consent (T-30): the installer shows
# deploy/k8s/permission-manifest.json and records the decision with
#   ./bin/posture k8s-access grant | decline -reason TEXT | request | revoke -reason TEXT | status
# A later grant (request) waits for an administrator's acknowledgement.
# The gateway (F-001 T-13; image target gateway; contract api/openapi/gateway.yaml)
# holds browser sessions and proxies /api/v1/<service>/ with fresh internal
# credentials. It needs FAIR_DB_PASSWORD_FILE (app_gateway), FAIR_SESSION_PEPPER_FILE,
# FAIR_DB_CONTEXT_KEY_ID_FILE and _FILE (the key in authz.ctx_key), FAIR_JWT_KEYS_DIR
# (signing keys), FAIR_PUBLIC_ORIGIN, FAIR_UPSTREAMS (e.g.
# posture=https://posture.fair-platform:8443) and FAIR_UPSTREAM_CA_FILE.
# OIDC login (F-001 T-16) is served alongside it under /api/v1/auth/oidc/ (an OIDC
# IdP's client secret is a mounted file named by its configuration).
# IdP administration (F-001 T-17; contract api/openapi/iam.yaml): iam serves
# /api/v1/idps when FAIR_JWT_KEYS_DIR holds the gateway's public keys (required in
# production), and home-realm discovery at /api/v1/auth/discover. Metadata is
# uploaded as a file or fetched from a URL (not in air-gapped installs); a change of
# trust anchors must be confirmed by fingerprint.
# Service accounts (F-001 T-33): give iam and the gateway the same
# FAIR_TOKEN_PEPPER_FILE (at least 32 random bytes). Create accounts with
# POST /api/v1/service-accounts, issue a client secret (shown once) or register a
# certificate, then get access tokens from the gateway:
#   curl -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials https://fair.example.com/api/v1/oauth/token
# mTLS clients use the gateway's FAIR_MTLS_LISTEN_ADDR listener, or an ingress
# passing the certificate in FAIR_CLIENT_CERT_HEADER (from FAIR_TRUSTED_PROXIES).
# Break-glass (F-001 T-34) is off by default. To enable it at install, before anyone
# signs in (as app_migrator, like iam migrate):
#   ./bin/iam breakglass enable -reason "..." -holder bg1@example.com="Name" [-holder ...]
# It prints each holder's one-time enrollment code (24 hours); the holder registers a
# security key at /api/v1/auth/breakglass/enroll. Later, enabling needs
# POST /api/v1/breakglass/enable and a second approval; disabling is immediate
# (POST /api/v1/breakglass/disable or ./bin/iam breakglass disable -reason "...").
# Guides: docs/install/breakglass.md; when every IdP is down and break-glass is off,
# docs/operations/idp-outage-recovery.md (an operator's emergency enablement, audited).
# The bundled Keycloak (F-001 T-36): import deploy/keycloak/fair-realm.json and connect
# it as an IdP of kind keycloak (docs/install/keycloak.md).
# Security events (F-001 T-37): every service writes them as JSON lines to stdout (for an
# OpenTelemetry collector or log shipper) and to the audit trail. The audit service
# forwards the trail to a SIEM (F-002 T-16): set the destination with the setting
# audit.syslog_destination (host:port; RFC 5424 over TLS 1.2+, structured data
# [fair@32473 seq chain segment], each record's body as recorded) and its CA with
# FAIR_AUDIT_SYSLOG_CA_FILE on the audit service; and OTLP logs over gRPC with TLS
# (F-002 T-17): audit.otlp_destination (host:port, each record a log record with
# fair.seq, fair.chain, fair.segment) and FAIR_AUDIT_OTLP_CA_FILE. FAIR_AUDIT_SYSLOG_ADDR is retired:
# a service that still has it refuses to start. The event types are
# pkg/audit/catalog.yaml; the envelope is pkg/audit/event.schema.json.
# Logins must show MFA evidence (F-001 T-18) while auth.mfa_required_all is on (the
# default), and always for privileged users; each IdP's rule is set with
# PATCH /api/v1/idps/{id} (mfa_evidence_rule), with standards defaults otherwise.
# Each new session acknowledges the system-use banner (F-001 T-19) before it can do
# anything else while banner.enabled is on (the default); the text is set with
# PUT /api/v1/banner (banner.manage).
# Session network binding (F-001 T-20): set FAIR_CLIENT_IP_HEADER and
# FAIR_TRUSTED_PROXIES to the ingress's header and addresses, and optionally
# FAIR_ASN_DB_DIR to iptoasn.com's ip2asn-v4.tsv / ip2asn-v6.tsv (prefix-only without).
# SCIM 2.0 (F-001 T-21, RFC 7644) is served at <origin>/scim/v2 for IdP provisioning;
# issue each IdP's bearer token with POST /api/v1/idps/{id}/scim-tokens (shown once).
# Users and groups (F-001 T-23b): GET /api/v1/users, /api/v1/groups; disable, enable
# and unlock with POST /api/v1/users/{id}/{action} (user.manage, a reason).
# Group-to-role mappings (F-001 T-24): POST /api/v1/group-mappings maps a SCIM group to
# a role at a BU; members get and lose mapped assignments as they join and leave.
# Separation of duties (F-001 T-27): /api/v1/sod-rules; exceptions through
# /api/v1/sod-exceptions and a second administrator's /api/v1/approvals decision.
# Custom roles (F-001 T-28): /api/v1/roles (create, clone, edit after GET .../diff, retire).
# Promote custom roles between instances (T-29): GET /api/v1/roles/export, then
# POST /api/v1/roles/import?dry_run=true to preview and without it to apply.
# Restricted BUs (F-001 T-30): POST /api/v1/bus/{id}/restriction restricts at once;
# un-restricting and PUT .../rollup-mode loosening answer 202 with an approval,
# applied by POST /api/v1/bus/apply after a second administrator approves it.
# BU tree (F-001 T-31): GET /api/v1/bus/export[?format=csv]; POST /api/v1/bus/import
# with {document | csv, reason}, ?dry_run=true to preview (creates and renames only).
# SAML login (F-001 T-15; ADR-009): the iam service serves /api/v1/auth/saml/ when
# FAIR_PUBLIC_ORIGIN is set (with FAIR_DB_PASSWORD_FILE and FAIR_LOGIN_TICKET_KEYS_DIR,
# its ES256 ticket key); the gateway forwards it given an iam upstream and
# FAIR_LOGIN_TICKET_KEYS_DIR with iam's public key. Live interop with Keycloak
# (needs the DB test containers): scripts/sso-e2e-keycloak.sh
# The Posture API (T-31, contract api/openapi/posture.yaml) is served under
# /api/v1/posture when FAIR_JWT_KEYS_DIR holds the gateway's internal-JWT
# public keys (PEM files named by key id; required in production).
# OSCAL exports (T-33 to T-35) are signed with FAIR_EXPORT_SIGNING_KEY_FILE
# (required in production); create the pair once at install, and give the
# public key to whoever receives exports:
#   ./bin/posture export-key -out /secrets/export.key -pub export.pub
#   ./bin/posture verify-export -pub export.pub -document ar.json -statement st.json -signature sig.txt
# STRIDE suite (F-015 T-36, design §8; needs the DB test containers): make test-stride
# Web UI (T-32): web/ (React + TypeScript, Vite; cd web && npm ci && npm run build).
# The gateway serves it from FAIR_UI_DIR (web/dist), index.html for the app's
# routes: /posture (F-015 T-32) and /audit (F-002 T-14: search, history,
# request view, approval evidence, record proofs; T-15: evidence exports).
# Evidence exports (F-002 T-15) need the audit store: FAIR_AUDIT_STORE_BUCKET with
# _ENDPOINT, _REGION, _ACCESS_KEY_FILE, _SECRET_KEY_FILE (_CA_FILE), an S3 bucket with
# versioning and Object Lock, required in production in every mode. Bundles are spooled
# in TMPDIR, then stored locked for 30 days; check them with fair-audit-verify
# verify-export (docs/operations/audit-verification.md).
# End to end against the real API and database: scripts/ui-e2e.sh (Playwright
# with axe WCAG 2.1 AA scans; needs the DB test containers and node).
# After changing a .proto in api/proto: scripts/gen-proto.sh (see its header).

# The posture service itself (./bin/posture) also needs FAIR_NATS_URL (tls://
# in production; required there) and optionally FAIR_NATS_CREDS_FILE: it
# receives the services' settings heartbeats (core NATS,
# posture.settings.heartbeat) and change events for drift detection (T-25).
```

## Notes
- Phase 0 used only the Go standard library. Phase 1 adds `github.com/jackc/pgx/v5` (T-02b); NATS and River follow (ADR-003).
- GitHub Actions are referenced by tag. Pin them to commit SHAs before the first release (tracked in F-012). Dependabot is configured to keep them current.
- Base images are referenced by tag. Pin them by digest (F-012).
