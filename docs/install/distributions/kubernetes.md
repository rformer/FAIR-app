# Upstream Kubernetes

This guide covers clusters built from upstream Kubernetes (kubeadm and similar). The other distribution guides list only what differs from it.

## Versions

The release supports Kubernetes 1.29 and later. It is tested on 1.34, 1.35 and 1.36. The release's `platforms.json` is the authority; the preflight's `kubernetes_version` check reads it and refuses an unsupported minor or distribution.

Upstream Kubernetes is verified by the install matrix in CI, bundled and brought, connected and air-gapped.

## What the cluster needs

| Need | Why | Checked by |
|---|---|---|
| A network plugin that enforces NetworkPolicies, default deny included: Calico, Cilium, Canal, Antrea or OVN-Kubernetes | Every platform namespace runs default deny with per-service allow rules | [`network_plugin`](../preflight-checks.md#network_plugin), [`network_policy`](../preflight-checks.md#network_policy) |
| Pod Security Admission enforcing `restricted` on the platform namespaces (the chart labels them), or a restricted cluster default you attest | Every platform pod runs non-root, read-only, without capabilities | [`pod_security_admission`](../preflight-checks.md#pod_security_admission), [`pod_hardening`](../preflight-checks.md#pod_hardening) |
| An image signature verifier at admission, failing closed, selecting the platform namespaces (for example the Sigstore policy-controller with the release's policy) | Only the release's signed images run | [`admission_policy`](../preflight-checks.md#admission_policy), [`signature_admission`](../preflight-checks.md#signature_admission) |
| Nodes in FIPS mode (`/proc/sys/crypto/fips_enabled` is 1) | The platform's cryptography runs in validated modules | [`node_fips`](../preflight-checks.md#node_fips) |
| A storage class that encrypts at rest for the platform's volumes, or one you attest | Database, NATS, object store and OpenBao volumes hold platform data | [`storage_encryption`](../preflight-checks.md#storage_encryption) |
| Secrets encrypted at rest in etcd (an `EncryptionConfiguration` with a KMS or `aescbc`/`secretbox` provider), when Kubernetes Secrets are the key store | The keys are Secrets | [`secret_store`](../preflight-checks.md#secret_store) |
| Clocks synchronized with NTP | The audit trail's times | [`clock_skew`](../preflight-checks.md#clock_skew) |
| Capacity for the release ([sizing](../sizing.md)) | | [`capacity`](../preflight-checks.md#capacity) |

kind's kindnet and Flannel do not enforce NetworkPolicies; the preflight refuses them.

## Secrets encryption

The API does not show whether etcd encrypts Secrets. If it does, attest it in the decisions file:

```yaml
attestations:
  secrets_encryption:
    reason: kube-apiserver --encryption-provider-config with the KMS v2 provider, reviewed in CHG-1234
```

The install report shows it as "attested, not verified".

## Node FIPS

Boot each node with the kernel's FIPS mode on (for example `fips=1` on RHEL-family nodes, or a FIPS-enabled node image). With `node_fips.evidence: probe`, the `fips-probe` DaemonSet reads the flag on each node through one read-only host path and is ready only when it is 1. It runs alone in the namespace `fair-fips-probe`, which allows the host path (`pod-security.kubernetes.io/enforce: privileged`) and holds nothing else. Under a FedRAMP- or CMMC-derived profile a node without FIPS mode is on the hard floor.

## Ingress

The gateway is the platform's only entry from outside the cluster. The chart creates an Ingress for `hosts.platform`, reachable from `hosts.ingress_cidr`. Use an ingress controller that terminates TLS 1.2 or later with approved suites; the scanner's `tls_endpoints` check probes it.
