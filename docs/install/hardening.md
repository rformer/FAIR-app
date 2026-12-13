# Hardening

The platform is secure by default (ADR-006): the chart is the reference hardening, its values cannot loosen it, and the preflight refuses an insecure cluster. What remains is the cluster and the dependencies around it. This guide is a checklist in the style of a DISA STIG: each item has a check, the rule that passes it, a fix, and what verifies it. Most items are verified automatically by a preflight check before install and by the posture drift scanner after it; the rest need a manual review.

Severity follows the STIG categories:
- **CAT I**: a failure is on the preflight's hard floor (no override in any mode), or allows direct compromise;
- **CAT II**: a failure refuses the install unless overridden with a reason, and the override becomes an expiring deployment exception;
- **CAT III**: a failure weakens defence in depth.

Record the result of each manual item with your assessment evidence. The checks' controls are in the [preflight checks reference](preflight-checks.md).

## Release and supply chain

### FAIR-SC-01: Verify the release before installing

- **Severity:** CAT I
- **Check:** Was the package verified with a release key obtained apart from the package?
- **Rule:** `fairctl verify -key <key> <package>` exits 0, with a key whose fingerprint you checked through a separate channel.
- **Fix:** Get the key and its fingerprint from the vendor through a channel other than the package; verify again ([verifying a release](../security/verify.md)).
- **Verified by:** Manual review. `fairctl install` and `preflight` also refuse a package that does not verify with the key given.

### FAIR-SC-02: Run only the release's images

- **Severity:** CAT II
- **Check:** Does every platform container run an image by the digest the signed release manifest names?
- **Rule:** No finding.
- **Fix:** Redeploy from the release; never retag or rebuild images.
- **Verified by:** [`image_digests`](preflight-checks.md#image_digests)

### FAIR-SC-03: Verify image signatures at admission

- **Severity:** CAT II
- **Check:** Does an admission controller verify image signatures for every platform namespace and fail closed?
- **Rule:** A recognized verifier (Sigstore policy-controller, Connaisseur, Ratify, or a webhook annotated `fair-platform.io/verifies-image-signatures=true`) selects every platform namespace for Pod creation with `failurePolicy: Fail`, enforcing the release signing identity.
- **Fix:** Install the verifier with the release's policy and label the platform namespaces.
- **Verified by:** [`admission_policy`](preflight-checks.md#admission_policy), [`signature_admission`](preflight-checks.md#signature_admission)

### FAIR-SC-04: Keep the platform's RBAC as released

- **Severity:** CAT II
- **Check:** Do the platform's Roles, ClusterRoles and bindings match the hashes in the release manifest?
- **Rule:** No finding.
- **Fix:** Restore them from the release and find out who changed them (Kubernetes audit log).
- **Verified by:** [`platform_rbac`](preflight-checks.md#platform_rbac)

## Cluster

### FAIR-K8S-01: Run a supported Kubernetes

- **Severity:** CAT II
- **Check:** Is the cluster's minor version and distribution listed in the release's `platforms.json`?
- **Rule:** No finding.
- **Fix:** Upgrade the cluster, or move to a supported distribution.
- **Verified by:** [`kubernetes_version`](preflight-checks.md#kubernetes_version)

### FAIR-K8S-02: Enforce NetworkPolicies

- **Severity:** CAT II
- **Check:** Does the network plugin enforce NetworkPolicies, and do the platform namespaces run default deny with the release's allow rules?
- **Rule:** A recognized enforcing plugin; at install, the probe pod is blocked under default deny and reached once allowed; no `network_policy` finding.
- **Fix:** Install an enforcing plugin (Calico, Cilium, Canal, Antrea, OVN-Kubernetes, the Amazon VPC CNI's network policy agent, Azure NPM); restore the release's policies.
- **Verified by:** [`network_plugin`](preflight-checks.md#network_plugin), [`network_policy`](preflight-checks.md#network_policy)

### FAIR-K8S-03: Enforce restricted pod security

- **Severity:** CAT II
- **Check:** Do the platform namespaces enforce the `restricted` Pod Security Standard, and do platform pods run non-root with a read-only root filesystem, no privilege escalation and all capabilities dropped?
- **Rule:** No finding.
- **Fix:** Label the namespaces `pod-security.kubernetes.io/enforce=restricted` (or attest a restricted cluster default); restore workloads from the release.
- **Verified by:** [`pod_security_admission`](preflight-checks.md#pod_security_admission), [`pod_hardening`](preflight-checks.md#pod_hardening)

### FAIR-K8S-04: Run nodes in FIPS mode

- **Severity:** CAT I under FedRAMP- and CMMC-derived profiles, CAT II otherwise
- **Check:** Does every node run its kernel in FIPS mode?
- **Rule:** `fips-probe` is ready on every node, or node FIPS is attested with evidence.
- **Fix:** Use FIPS node images or boot with `fips=1`; see your distribution's guide.
- **Verified by:** [`node_fips`](preflight-checks.md#node_fips)

### FAIR-K8S-05: Encrypt volumes at rest

- **Severity:** CAT II
- **Check:** Does every platform volume use a storage class that encrypts at rest?
- **Rule:** No finding.
- **Fix:** Use an encrypted class, or attest the class's encryption in the decisions file.
- **Verified by:** [`storage_encryption`](preflight-checks.md#storage_encryption)

### FAIR-K8S-06: Keep secrets out of plain values

- **Severity:** CAT I
- **Check:** Does any platform workload carry key material or a secret as a plaintext value (an environment literal, a ConfigMap)?
- **Rule:** No finding.
- **Fix:** Move the value to the key store, mount it as a file and rotate it.
- **Verified by:** [`plaintext_secrets`](preflight-checks.md#plaintext_secrets)

### FAIR-K8S-07: Protect the key store

- **Severity:** CAT I for files readable by others, CAT II otherwise
- **Check:** Is the key store available and protected: Secrets encrypted in etcd, or OpenBao unsealed over TLS; key files mounted 0440 or stricter; the installer's credential files readable by their owner only?
- **Rule:** No finding.
- **Fix:** Enable etcd encryption (attest it where the API does not show it); fix file modes; unseal OpenBao.
- **Verified by:** [`secret_store`](preflight-checks.md#secret_store), [`keystore_access`](preflight-checks.md#keystore_access)

### FAIR-K8S-08: Limit who can read the platform's Secrets

- **Severity:** CAT I
- **Check:** Who can get or list Secrets in `fair-platform`, `fair-data`, `fair-objects`, `fair-identity` and `openbao`?
- **Rule:** Only cluster administrators you name, and the platform's own ServiceAccounts as released.
- **Fix:** Remove other RoleBindings and ClusterRoleBindings that grant Secret reads.
- **Verified by:** Manual review (`kubectl auth can-i --list` per subject, or your RBAC review tooling).

### FAIR-K8S-09: Keep clocks synchronized

- **Severity:** CAT II
- **Check:** Are the API server, nodes, database and object store within the profile's `audit.max_clock_skew` of each other?
- **Rule:** No finding.
- **Fix:** Synchronize every host with NTP.
- **Verified by:** [`clock_skew`](preflight-checks.md#clock_skew)

### FAIR-K8S-10: Provide the capacity the release needs

- **Severity:** CAT III
- **Check:** Do the release's requests fit within the share of allocatable capacity the sizing guide allows, and do its storage classes exist?
- **Rule:** No finding ([sizing](sizing.md)).
- **Fix:** Add nodes; create the storage classes.
- **Verified by:** [`capacity`](preflight-checks.md#capacity)

### FAIR-K8S-11: Record the Kubernetes audit log

- **Severity:** CAT II
- **Check:** Does the API server write an audit log that covers the platform namespaces, kept and forwarded to your SIEM?
- **Rule:** An audit policy records at least metadata for every request on Secrets, RBAC objects and the platform's workloads.
- **Fix:** Configure the API server's audit policy and log forwarding.
- **Verified by:** Manual review.

## Network

### FAIR-NET-01: Serve every platform endpoint over TLS 1.2 or later

- **Severity:** CAT I for plaintext or TLS below 1.2, CAT II otherwise
- **Check:** Do the platform's endpoints and ingress offer only TLS 1.2 or later, approved suites, and current certificates?
- **Rule:** No finding.
- **Fix:** Configure the ingress controller's TLS profile; renew certificates.
- **Verified by:** [`tls_endpoints`](preflight-checks.md#tls_endpoints)

### FAIR-NET-02: No egress from an air-gapped installation

- **Severity:** CAT II
- **Check:** In air-gapped mode, can any platform namespace reach outside the cluster and the brought dependencies?
- **Rule:** No finding; the install's probe pod cannot connect out.
- **Fix:** Remove egress rules to outside addresses and proxy settings; set `hosts.internal_cidrs`.
- **Verified by:** [`no_egress`](preflight-checks.md#no_egress)

### FAIR-NET-03: Limit who reaches the gateway

- **Severity:** CAT III
- **Check:** Is the gateway reachable only from the networks that need it?
- **Rule:** `hosts.ingress_cidr` names those networks; a firewall or WAF sits in front of the ingress.
- **Fix:** Narrow the range in the decisions file; place the ingress behind your perimeter controls.
- **Verified by:** Manual review.

## Dependencies

### FAIR-DB-01: Run a supported PostgreSQL

- **Severity:** CAT II
- **Check:** Is PostgreSQL 16 or later?
- **Rule:** No finding.
- **Fix:** Upgrade the server or use the bundled PostgreSQL.
- **Verified by:** [`postgres_version`](preflight-checks.md#postgres_version)

### FAIR-DB-02: Reach PostgreSQL only over verified TLS

- **Severity:** CAT I for plaintext or TLS below 1.2, CAT II otherwise
- **Check:** Does PostgreSQL refuse non-TLS connections and offer TLS 1.2 or later with approved suites and a certificate from the named CA?
- **Rule:** No finding.
- **Fix:** `ssl = on`, `ssl_min_protocol_version = 'TLSv1.2'`, `hostnossl … reject`; renew the certificate.
- **Verified by:** [`postgres_tls`](preflight-checks.md#postgres_tls)

### FAIR-DB-03: Run PostgreSQL's cryptography in FIPS mode

- **Severity:** CAT I under FedRAMP- and CMMC-derived profiles, CAT II otherwise
- **Check:** Does PostgreSQL use a validated FIPS provider?
- **Rule:** No finding (or a reasoned attestation for a managed service).
- **Fix:** Use OpenSSL with a validated FIPS provider as the default, or the bundled PostgreSQL.
- **Verified by:** [`postgres_fips`](preflight-checks.md#postgres_fips)

### FAIR-DB-04: No platform role bypasses row-level security

- **Severity:** CAT I
- **Check:** Is any platform role a superuser, `BYPASSRLS`, able to create roles or databases, or an owner of platform tables?
- **Rule:** No finding.
- **Fix:** Re-run the bootstrap (`fairctl install -resume`) so each role is `NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`.
- **Verified by:** [`postgres_roles`](preflight-checks.md#postgres_roles)

### FAIR-DB-05: Retire the administrative database credential

- **Severity:** CAT III
- **Check:** After the install, is the administrative role the installer used still able to sign in with the same password?
- **Rule:** Its password is rotated or the role disabled until the next upgrade.
- **Fix:** Rotate the password and keep it with your privileged credentials.
- **Verified by:** Manual review.

### FAIR-OBJ-01: Lock the audit store

- **Severity:** CAT I
- **Check:** Does the audit bucket have versioning and Object Lock, over TLS 1.2 or later?
- **Rule:** No finding.
- **Fix:** Create the bucket with Object Lock (it cannot be added later) and move the store to TLS.
- **Verified by:** [`audit_store`](preflight-checks.md#audit_store)

### FAIR-OBJ-02: Version the report store and keep the WORM copy

- **Severity:** CAT II
- **Check:** Is the report bucket versioned, and is the checkpoints' WORM bucket present with Object Lock where required?
- **Rule:** No finding.
- **Fix:** Enable versioning; create the WORM bucket with Object Lock.
- **Verified by:** [`report_store`](preflight-checks.md#report_store), [`worm_copy`](preflight-checks.md#worm_copy)

### FAIR-OBJ-03: Know the bundled object store's limits

- **Severity:** CAT III
- **Check:** If the object store is bundled, is software WORM on one replica acceptable for your authorization?
- **Rule:** Accepted in writing, with backups that keep retention and holds; otherwise a brought store with hardware WORM.
- **Fix:** Bring a store with hardware-enforced Object Lock and replication ([object store](dependencies/object-store.md)).
- **Verified by:** Manual review.

### FAIR-MSG-01: Reach NATS only over verified TLS

- **Severity:** CAT I for plaintext or TLS below 1.2, CAT II otherwise
- **Check:** Does NATS require TLS 1.2 or later with a certificate from the named CA, with JetStream enabled?
- **Rule:** No finding.
- **Fix:** Configure `tls { … }` without `allow_non_tls`; enable JetStream.
- **Verified by:** [`nats_tls`](preflight-checks.md#nats_tls)

## Identity and operations

### FAIR-ID-01: Require multi-factor authentication at the identity provider

- **Severity:** CAT I
- **Check:** Does the identity provider require MFA for every user the profile requires, and a phishing-resistant method for privileged users?
- **Rule:** Sign-ins without MFA evidence are refused (`authn.mfa_missing` in the audit trail); privileged users use security keys or smart cards.
- **Fix:** Configure the IdP's policies and the IdP's MFA evidence rule in the platform.
- **Verified by:** Manual review of the IdP's policy and the audit trail.

### FAIR-ID-02: Keep break-glass off unless needed

- **Severity:** CAT II
- **Check:** Are break-glass accounts off, or on only under a posture exception with named holders?
- **Rule:** Off by default; when on, an expiring exception and security keys only ([break-glass](breakglass.md)).
- **Fix:** Turn break-glass off; keep the recovery runbook ready ([IdP-outage recovery](../operations/idp-outage-recovery.md)).
- **Verified by:** Manual review (the Posture page's exceptions).

### FAIR-OPS-01: Keep unseal shares and backup keys apart

- **Severity:** CAT II
- **Check:** Are OpenBao's unseal shares held by separate custodians, and the backup key and key-escrow key stored apart from the backups they protect?
- **Rule:** No one person holds the threshold of shares; keys and data never share a destination.
- **Fix:** Redistribute shares; move keys to separate custody.
- **Verified by:** Manual review.

### FAIR-OPS-02: Forward the audit trail

- **Severity:** CAT II
- **Check:** Is the audit trail forwarded to a SIEM, and is its verification passing?
- **Rule:** `audit.syslog_destination` or `audit.otlp_destination` set; no `audit_integrity` finding open.
- **Fix:** Configure forwarding over TLS; investigate a failed verification ([audit verification](../operations/audit-verification.md)).
- **Verified by:** Manual review (the Posture page's audit trail tile).

### FAIR-OPS-03: Resolve deployment exceptions

- **Severity:** CAT II
- **Check:** Are there open deployment exceptions from preflight overrides?
- **Rule:** Each has an owner, a reason and a plan to fix the finding before it expires.
- **Fix:** Fix the finding; let the exception expire, or renew it with a second approver.
- **Verified by:** Manual review (the Posture page, the POA&M export).
