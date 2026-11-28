# fair.preflight-report.v1

The report of a preflight run (F-014 T-13, T-14; AC-15 to AC-18, AC-21; design §3.7). `fairctl preflight` prints it (text, or `-output json`: `fairctl-preflight.schema.json`), and `fairctl install` and `upgrade` record it in `install.preflight` once the database exists. Schema: `fair-preflight-report-v1.schema.json`. Produced by `internal/preflight`.

## Fields
| Field | Meaning |
|---|---|
| `format` | `fair.preflight-report.v1` |
| `release` | The release checked (the verified release manifest's) |
| `purpose` | `check` (`fairctl preflight` alone), `install` or `upgrade` |
| `mode` | `saas`, `self-hosted` or `air-gapped` |
| `profile` | The posture profile of the decisions (the FIPS hard floor follows its family) |
| `started`, `finished` | RFC 3339, UTC |
| `result` | `passed` (no failure; findings not assessed before install may be listed), `passed_with_overrides` (every failed finding overridden), `refused` (a failed finding not overridden, or a check that could not run) |
| `checks[]` | Every check of the registry, in its order: the drift checks (`source: drift`, F-015's catalog, also run by the drift scanner) then the preflight-only checks (`source: preflight`) |
| `checks[].result` | `passed`, `failed`, `overridden` (every failed finding overridden), `error` (could not run; never passed; `error` says why), `not_applicable` (not in this mode) or `not_assessed` (every finding is about what the release itself creates: not assessed before install) |
| `checks[].findings[]` | `subject` (the object, as the scanner names it), `severity`, `controls` (800-53r5), `detail` (what was found, a JSON object; any value that looks secret is `[redacted]`), `remediation`, `hard_floor` (no override in any mode, AC-19), `overridden`, `not_assessed` and, when set, `not_assessed_reason` |
| `checks[].observations[]` | How a passing subject was assessed: `verified`, `attested` ("attested, not verified") or `recognized` (identified from what the cluster serves, not exercised: `network_plugin` without the install-time probe) |
| `overrides[]` | Each override given (check, subject, reason), whether it `applied`, and otherwise its `refusal`: `matches no failed finding`, `SaaS allows no override`, `on the hard floor: no override`, `not assessed before install` |

## Rules
- A drift check's findings are exactly what the drift scanner reports for the same objects: the same code (`checks.Catalog`) reads the cluster with the release's rendered objects applied over it (`objreader.Overlay`). `TestPreflightMatchesDrift` holds them equal.
- Not assessed before install (design §3.7, "What the release itself creates"). In purposes `install` and `check` (the preflight alone, ahead of an install: the same report, AC-21), a finding is marked `not_assessed` (shown, never passed, never refusing, never overridden) when it is about an object the release creates and the cluster does not yet serve, and says only that it could not be assessed: a `tls_endpoints` finding whose problems are all `unreachable` on an endpoint of one of the release's Services not yet in the cluster, or of its ingress; a `secret_store` finding that the bundled OpenBao (the release's own) is unreachable; a `node_fips` finding of a node with no fips-probe pod while the release deploys fips-probe. An endpoint that already exists is probed and its findings stand; a node attested FIPS (`fair-platform.io/fips=attested`) passes as attested. Purpose `upgrade` marks nothing: it assesses as the drift scanner does.
- Hard floor by finding (design §3.7): `tls_endpoints` with plaintext, no TLS 1.2+ handshake, or TLS 1.0/1.1 accepted; `node_fips` under a FedRAMP- or CMMC-derived (or unknown) profile; `plaintext_secrets` with key material in plain values or arguments. The preflight-only cluster checks (`kubernetes_version`, `network_plugin`, `admission_policy`, `secret_store`, `clock_skew`, `no_egress`) have no finding on the floor; the dependency checks (T-15) add theirs.
- An override applies to its check's failed findings of its subject that are not on the hard floor and not `not_assessed`, never in SaaS. Overrides become deployment exceptions when install records them (T-16).

## The cluster checks (T-14)
| Check | Modes | Reads | Fails when |
|---|---|---|---|
| `kubernetes_version` | all | the API server's `/version` (else the oldest kubelet), the nodes, the package's `platforms.json` | the minor is below `kubernetes.minimum` (high) or newer than the newest tested (medium); a kubelet is below the minimum; the distribution (from version suffixes `+rke2`, `+k3s`, `-eks-`, `-gke.`, OpenShift's `node.openshift.io/os_id`, AKS labels; otherwise upstream `kubernetes`, kind included) is not listed |
| `network_plugin` | all | DaemonSets in every namespace; at install with write access, the probe pair (D-OQ6) | no NetworkPolicy-enforcing plugin is recognized (Calico, Canal, Cilium, Antrea, OVN-Kubernetes, OpenShift SDN, the Amazon VPC CNI's policy agent, Azure NPM); kindnet or Flannel alone; the probe's client reaches its server under default deny |
| `admission_policy` | all | Namespaces, ValidatingAdmissionPolicies, ValidatingWebhookConfigurations | a platform namespace (the release's and the scanner's) is not selected, for Pod creation, by an image signature verifier (as `signature_admission` defines one) with failurePolicy Fail |
| `secret_store` | all | OpenBao's `/v1/sys/health` over verified TLS 1.2+; OpenShift's `APIServer` `cluster`; the External Secrets API | OpenBao unreachable, not trusted, not initialized or sealed; Kubernetes Secrets neither shown (`spec.encryption.type` other than `identity`) nor attested (`attestations.secrets_encryption`) encrypted at rest; in SaaS, the External Secrets API not served |
| `clock_skew` | all | the API server's `Date`, node Ready heartbeats | the API server's clock differs from the installer's by more than `audit.max_clock_skew` (the profile's; round trip and one second allowed); a node's last heartbeat is later than the server's time by more than it |
| `no_egress` | air-gapped | NetworkPolicies and pods of the platform namespaces; the probe's egress client | an egress rule allows every destination and port, or an ipBlock reaching addresses outside the private ranges; a workload sets a proxy variable; the probe's egress client connects out |

## Stored form and digest
The stored form is the report's compact JSON encoding (fields in the order above, detail keys sorted). The digest is the SHA-256 of the stored form, in hex, kept beside it with the run identifier (a version 4 UUID), release, purpose, times and result (`install.record_preflight`). A report any of whose strings looks secret (`installer.LooksSecret`) is refused before it is printed or stored.
