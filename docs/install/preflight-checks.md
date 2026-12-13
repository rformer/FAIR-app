# Preflight checks reference

This page lists every check `fairctl preflight` runs, by its identifier. It is generated from the release's check registry, so it matches the checks this release runs. Do not edit it by hand: run `FAIR_UPDATE_GOLDEN=1 go test -run TestPreflightChecksDocumented ./internal/preflight/`.

How to read an entry:
- **Runs in** says whether the drift scanner also runs the check after install. Those checks use the same code before and after install, so preflight and the Posture page report the same findings.
- **Modes** are the deployment modes the check runs in.
- **Reads** says what the check connects to. Dependency checks run only when the run has the decisions file's dependencies (`fairctl preflight -decisions` always gives them).
- **Hard floor** says which findings refuse the install with no override, in every mode. Any other failed finding refuses unless you override it by check and subject with a reason. An override becomes a deployment exception that expires (see the [install guide](installing.md#overrides)). SaaS takes no overrides.
- **Before install** says which findings are reported "not assessed" in an install or a standalone check because the release itself creates what they look at. They never pass and never refuse; the in-cluster preflight hook and the first drift run assess them.
- **Remediation** is what the report prints for a failed finding.

The report format is [fair.preflight-report.v1](../formats/fair-preflight-report-v1.md).

## Summary

| Check | What it checks | Runs in | Hard floor |
|---|---|---|---|
| [`pod_security_admission`](#pod_security_admission) | Pod security admission enforces restricted on platform namespaces | Preflight and the drift scanner | No |
| [`network_policy`](#network_policy) | NetworkPolicy default deny and per-workload allow rules | Preflight and the drift scanner | No |
| [`tls_endpoints`](#tls_endpoints) | Platform endpoints use TLS 1.2+, approved suites and current certificates | Preflight and the drift scanner | Some findings |
| [`node_fips`](#node_fips) | Nodes run in FIPS mode | Preflight and the drift scanner | Some findings |
| [`image_digests`](#image_digests) | Running images match the signed release manifest | Preflight and the drift scanner | No |
| [`signature_admission`](#signature_admission) | Admission verifies image signatures | Preflight and the drift scanner | No |
| [`pod_hardening`](#pod_hardening) | Platform pods run non-root with a read-only root filesystem | Preflight and the drift scanner | No |
| [`storage_encryption`](#storage_encryption) | Platform volumes use encrypted storage classes | Preflight and the drift scanner | No |
| [`plaintext_secrets`](#plaintext_secrets) | Secrets come from a secrets store, never plaintext values | Preflight and the drift scanner | Some findings |
| [`platform_rbac`](#platform_rbac) | Platform RBAC unchanged from the release | Preflight and the drift scanner | No |
| [`kubernetes_version`](#kubernetes_version) | Kubernetes version and distribution are supported | Preflight only | No |
| [`network_plugin`](#network_plugin) | The network plugin enforces NetworkPolicies | Preflight only | No |
| [`admission_policy`](#admission_policy) | Signature-verifying admission covers the platform namespaces and fails closed | Preflight only | No |
| [`secret_store`](#secret_store) | The key store is served | Preflight only | No |
| [`clock_skew`](#clock_skew) | Cluster clocks are synchronized | Preflight only | No |
| [`no_egress`](#no_egress) | No egress path from the platform namespaces (air-gapped) | Preflight only | No |
| [`postgres_version`](#postgres_version) | PostgreSQL is version 16 or later | Preflight only | No |
| [`postgres_tls`](#postgres_tls) | PostgreSQL is reachable only over verified TLS 1.2+ | Preflight only | Some findings |
| [`postgres_fips`](#postgres_fips) | PostgreSQL runs its cryptography in FIPS mode | Preflight only | Some findings |
| [`postgres_roles`](#postgres_roles) | The platform's database roles cannot bypass row-level security | Preflight only | Some findings |
| [`keystore_access`](#keystore_access) | Key store credentials and key files are readable by their owner only | Preflight only | Some findings |
| [`audit_store`](#audit_store) | The audit store has Object Lock and is reached over verified TLS 1.2+ | Preflight only | Some findings |
| [`report_store`](#report_store) | The report store is versioned | Preflight only | No |
| [`worm_copy`](#worm_copy) | The write-once checkpoint copy is present where required | Preflight only | No |
| [`nats_tls`](#nats_tls) | NATS JetStream is reachable only over verified TLS 1.2+ | Preflight only | Some findings |
| [`capacity`](#capacity) | The cluster has the capacity the sizing guide requires | Preflight only | No |

## Checks shared with the drift scanner

### `pod_security_admission`

Pod security admission enforces restricted on platform namespaces.

- **Runs in:** Preflight and the drift scanner.
- **Modes:** Every mode.
- **Reads:** The cluster, with the release's objects as they will be applied.
- **Controls:** CM-6, CM-7.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Assessed.
- **Remediation:** Label the namespace pod-security.kubernetes.io/enforce=restricted (or attest a restricted cluster default at install).

### `network_policy`

NetworkPolicy default deny and per-workload allow rules.

- **Runs in:** Preflight and the drift scanner.
- **Modes:** Every mode.
- **Reads:** The cluster, with the release's objects as they will be applied.
- **Controls:** SC-7, AC-4.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Assessed.
- **Remediation:** Apply the platform's default-deny NetworkPolicy and its per-service policies from the release bundle.

### `tls_endpoints`

Platform endpoints use TLS 1.2+, approved suites and current certificates.

- **Runs in:** Preflight and the drift scanner.
- **Modes:** Every mode.
- **Reads:** The cluster, with the release's objects as they will be applied.
- **Controls:** SC-8, SC-13, SC-23.
- **Hard floor:** A finding is on the hard floor when the endpoint speaks plaintext, completes no TLS 1.2 or later handshake, or accepts TLS 1.0 or 1.1. Other findings (suites, certificate expiry, verification) are above it.
- **Before install:** In an install or a standalone check, an endpoint of the release's own Services or ingress that is not served yet is reported not assessed. An endpoint that already exists is probed.
- **Remediation:** Serve the endpoint with the platform TLS settings (TLS 1.2 minimum, ECDHE AES-GCM suites) and renew its certificate.

### `node_fips`

Nodes run in FIPS mode.

- **Runs in:** Preflight and the drift scanner.
- **Modes:** Every mode.
- **Reads:** The cluster, with the release's objects as they will be applied.
- **Controls:** SC-13.
- **Hard floor:** Every finding is on the hard floor under a FedRAMP- or CMMC-derived profile, and under a profile this release does not know. Under other profiles the findings are above it.
- **Before install:** When the release deploys fips-probe, a node without a probe pod yet is reported not assessed. A node FIPS attestation still counts.
- **Remediation:** Run the node in FIPS mode with fips-probe deployed (or, if the probe is declined, attest it at install with the node label fair-platform.io/fips=attested).

### `image_digests`

Running images match the signed release manifest.

- **Runs in:** Preflight and the drift scanner.
- **Modes:** Every mode.
- **Reads:** The cluster, with the release's objects as they will be applied.
- **Controls:** CM-14, SI-7, SR-4.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Assessed.
- **Remediation:** Redeploy the workload from the release bundle, which references every image by its signed digest.

### `signature_admission`

Admission verifies image signatures.

- **Runs in:** Preflight and the drift scanner.
- **Modes:** Every mode.
- **Reads:** The cluster, with the release's objects as they will be applied.
- **Controls:** CM-14, SI-7.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Assessed.
- **Remediation:** Install an image signature verification admission controller (for example the Sigstore policy-controller) enforcing the release signing identity, with failurePolicy Fail, and annotate it fair-platform.io/verifies-image-signatures=true.

### `pod_hardening`

Platform pods run non-root with a read-only root filesystem.

- **Runs in:** Preflight and the drift scanner.
- **Modes:** Every mode.
- **Reads:** The cluster, with the release's objects as they will be applied.
- **Controls:** CM-6, CM-7.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Assessed.
- **Remediation:** Restore the workload's security context from the release bundle (runAsNonRoot, readOnlyRootFilesystem, allowPrivilegeEscalation: false, drop ALL).

### `storage_encryption`

Platform volumes use encrypted storage classes.

- **Runs in:** Preflight and the drift scanner.
- **Modes:** Every mode.
- **Reads:** The cluster, with the release's objects as they will be applied.
- **Controls:** SC-28.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Assessed.
- **Remediation:** Move the platform's volumes to an encrypted storage class, or attest encryption at rest for this class at install.

### `plaintext_secrets`

Secrets come from a secrets store, never plaintext values.

- **Runs in:** Preflight and the drift scanner.
- **Modes:** Every mode.
- **Reads:** The cluster, with the release's objects as they will be applied.
- **Controls:** IA-5, SC-28.
- **Hard floor:** A finding is on the hard floor when a value holds key material or a secret in plaintext. The low finding for a value not delivered by the secrets store is above it.
- **Before install:** Assessed.
- **Remediation:** Move the value into the secrets store (ExternalSecret or a Kubernetes Secret) and reference it as a mounted file; rotate the exposed secret.

### `platform_rbac`

Platform RBAC unchanged from the release.

- **Runs in:** Preflight and the drift scanner.
- **Modes:** Every mode.
- **Reads:** The cluster, with the release's objects as they will be applied.
- **Controls:** AC-6, CM-5.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Assessed.
- **Remediation:** Restore the platform RBAC from the release bundle and investigate who changed it (Kubernetes audit log).

## Preflight-only checks

### `kubernetes_version`

Kubernetes version and distribution are supported.

- **Runs in:** Preflight only.
- **Modes:** Every mode.
- **Reads:** The cluster, read only.
- **Controls:** CM-2, SA-22.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Assessed.
- **Remediation:** Run a Kubernetes minor and distribution that platforms.json lists as supported (upgrade the cluster, or move to a supported distribution).

### `network_plugin`

The network plugin enforces NetworkPolicies.

- **Runs in:** Preflight only.
- **Modes:** Every mode.
- **Reads:** The cluster, read only.
- **Controls:** SC-7, AC-4.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Assessed.
- **Remediation:** Run a network plugin that enforces NetworkPolicies, default deny included (Calico, Cilium, Canal, Antrea, OVN-Kubernetes, OpenShift SDN); kind's kindnet and Flannel do not.

### `admission_policy`

Signature-verifying admission covers the platform namespaces and fails closed.

- **Runs in:** Preflight only.
- **Modes:** Every mode.
- **Reads:** The cluster, read only.
- **Controls:** CM-14, SI-7.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Assessed.
- **Remediation:** Make the image signature verifier's webhook or policy select every platform namespace (for the Sigstore policy-controller, label them policy.sigstore.dev/include=true) for Pod creation, with failurePolicy Fail.

### `secret_store`

The key store is served.

- **Runs in:** Preflight only.
- **Modes:** Every mode.
- **Reads:** The cluster, read only.
- **Controls:** SC-12, SC-28.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** The bundled OpenBao, which the release creates, is reported not assessed before install.
- **Remediation:** Make the chosen key store available: OpenBao initialized, unsealed and reachable over TLS; for Kubernetes Secrets, encryption at rest enabled (and attested in the decisions where the API does not show it) and, in SaaS, the External Secrets Operator installed.

### `clock_skew`

Cluster clocks are synchronized.

- **Runs in:** Preflight only.
- **Modes:** Every mode.
- **Reads:** The cluster, read only.
- **Controls:** AU-8.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Assessed.
- **Remediation:** Synchronize the cluster's and the installer's clocks with NTP, within audit.max_clock_skew.

### `no_egress`

No egress path from the platform namespaces (air-gapped).

- **Runs in:** Preflight only.
- **Modes:** air-gapped only.
- **Reads:** The cluster, read only.
- **Controls:** SC-7, AC-4.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Assessed.
- **Remediation:** Remove egress to addresses outside the cluster and the brought dependencies from the platform namespaces' NetworkPolicies, and proxy settings from the platform workloads.

### `postgres_version`

PostgreSQL is version 16 or later.

- **Runs in:** Preflight only.
- **Modes:** Every mode.
- **Reads:** The dependencies the decisions file names, read only.
- **Controls:** CM-2, SA-22.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Bundled dependencies, the platform roles fairctl creates and the buckets it may create do not exist before install: their findings are reported not assessed. An upgrade assesses them.
- **Remediation:** Run PostgreSQL 16 or later (upgrade the brought server, or use the bundled PostgreSQL).

### `postgres_tls`

PostgreSQL is reachable only over verified TLS 1.2+.

- **Runs in:** Preflight only.
- **Modes:** Every mode.
- **Reads:** The dependencies the decisions file names, read only.
- **Controls:** SC-8, SC-13, SC-23.
- **Hard floor:** A finding is on the hard floor when PostgreSQL speaks plaintext, completes no TLS 1.2 or later handshake, or accepts TLS 1.0 or 1.1. Other findings (suites, certificate, a session accepted without TLS) are above it.
- **Before install:** Bundled dependencies, the platform roles fairctl creates and the buckets it may create do not exist before install: their findings are reported not assessed. An upgrade assesses them.
- **Remediation:** Serve PostgreSQL with ssl on, ssl_min_protocol_version TLSv1.2, approved (ECDHE AES-GCM) suites and a certificate from the CA the decisions name, valid for the host name for more than 30 days; refuse non-TLS connections in pg_hba.conf (hostnossl ... reject).

### `postgres_fips`

PostgreSQL runs its cryptography in FIPS mode.

- **Runs in:** Preflight only.
- **Modes:** Every mode.
- **Reads:** The dependencies the decisions file names, read only.
- **Controls:** SC-13.
- **Hard floor:** A finding is on the hard floor when PostgreSQL is not in FIPS mode under a FedRAMP- or CMMC-derived profile, or under a profile this release does not know.
- **Before install:** Bundled dependencies, the platform roles fairctl creates and the buckets it may create do not exist before install: their findings are reported not assessed. An upgrade assesses them.
- **Remediation:** Run PostgreSQL against OpenSSL with a validated FIPS provider as the default (the bundled PostgreSQL does); for a managed service that cannot show it, attest it in the decisions (attestations.postgres_fips).

### `postgres_roles`

The platform's database roles cannot bypass row-level security.

- **Runs in:** Preflight only.
- **Modes:** Every mode.
- **Reads:** The dependencies the decisions file names, read only.
- **Controls:** AC-3, AC-6.
- **Hard floor:** A finding is on the hard floor when a platform role is a superuser or has BYPASSRLS. Other role findings are above it.
- **Before install:** Bundled dependencies, the platform roles fairctl creates and the buckets it may create do not exist before install: their findings are reported not assessed. An upgrade assesses them.
- **Remediation:** Re-run the database bootstrap (fairctl install, or scripts/db-bootstrap.sh) so every platform role is NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION and owns nothing; connect with an administrative role that has CREATEROLE.

### `keystore_access`

Key store credentials and key files are readable by their owner only.

- **Runs in:** Preflight only.
- **Modes:** Every mode.
- **Reads:** The dependencies the decisions file names, read only.
- **Controls:** SC-12, SC-28, AC-6.
- **Hard floor:** A finding is on the hard floor when a credential file the decisions name, or a mounted key file, is readable by other users.
- **Before install:** Bundled dependencies, the platform roles fairctl creates and the buckets it may create do not exist before install: their findings are reported not assessed. An upgrade assesses them.
- **Remediation:** Give the credential files the decisions name to the installing user only (chmod 0600 or 0640), mount the platform's key Secrets with defaultMode 0440 or 0400, and give a brought OpenBao a valid administrative token.

### `audit_store`

The audit store has Object Lock and is reached over verified TLS 1.2+.

- **Runs in:** Preflight only.
- **Modes:** Every mode.
- **Reads:** The dependencies the decisions file names, read only.
- **Controls:** AU-9, AU-11, SC-8.
- **Hard floor:** A finding is on the hard floor when the store's endpoint speaks plaintext, completes no TLS 1.2 or later handshake, or accepts TLS 1.0 or 1.1, or when the audit bucket has no Object Lock.
- **Before install:** Bundled dependencies, the platform roles fairctl creates and the buckets it may create do not exist before install: their findings are reported not assessed. An upgrade assesses them.
- **Remediation:** Use an audit bucket created with versioning and Object Lock (compliance mode is set per record), served over TLS 1.2+ with a certificate from the decisions' CA, with credentials allowed to read its configuration.

### `report_store`

The report store is versioned.

- **Runs in:** Preflight only.
- **Modes:** Every mode.
- **Reads:** The dependencies the decisions file names, read only.
- **Controls:** SI-12, SC-8.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Bundled dependencies, the platform roles fairctl creates and the buckets it may create do not exist before install: their findings are reported not assessed. An upgrade assesses them.
- **Remediation:** Use a report bucket with versioning enabled, reachable with the decisions' credentials.

### `worm_copy`

The write-once checkpoint copy is present where required.

- **Runs in:** Preflight only.
- **Modes:** Every mode.
- **Reads:** The dependencies the decisions file names, read only.
- **Controls:** AU-9.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Bundled dependencies, the platform roles fairctl creates and the buckets it may create do not exist before install: their findings are reported not assessed. An upgrade assesses them.
- **Remediation:** Name a WORM bucket (versioning and Object Lock) for the checkpoint copies; it is required in SaaS (F-002-AC-10).

### `nats_tls`

NATS JetStream is reachable only over verified TLS 1.2+.

- **Runs in:** Preflight only.
- **Modes:** Every mode.
- **Reads:** The dependencies the decisions file names, read only.
- **Controls:** SC-8, SC-13, SC-23.
- **Hard floor:** A finding is on the hard floor when NATS speaks plaintext, completes no TLS 1.2 or later handshake, or accepts TLS 1.0 or 1.1. Other findings are above it.
- **Before install:** Bundled dependencies, the platform roles fairctl creates and the buckets it may create do not exist before install: their findings are reported not assessed. An upgrade assesses them.
- **Remediation:** Serve NATS with TLS required (tls { ... } without allow_non_tls), TLS 1.2+ and a certificate from the decisions' CA, with JetStream enabled for the platform's account.

### `capacity`

The cluster has the capacity the sizing guide requires.

- **Runs in:** Preflight only.
- **Modes:** Every mode.
- **Reads:** The dependencies the decisions file names, read only.
- **Controls:** AU-4, CP-2.
- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).
- **Before install:** Bundled dependencies, the platform roles fairctl creates and the buckets it may create do not exist before install: their findings are reported not assessed. An upgrade assesses them.
- **Remediation:** Add nodes or capacity so the release's requests fit within the sizing guide's share of allocatable CPU and memory, provide the storage classes its volumes name (or a default), and size the database above the audit storage quota.
