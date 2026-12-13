# RKE2

RKE2 with its CIS profile and FIPS images is verified by the install matrix in CI, bundled and brought, and air-gapped. Read the [upstream Kubernetes guide](kubernetes.md) first; this page lists what differs.

## Cluster settings

- **FIPS.** Run RKE2's FIPS images on nodes booted in FIPS mode. `fips-probe` reads the kernel flag; with the kernel flag off, `node_fips` fails whatever the images are.
- **CIS profile.** `profile: cis` enforces Pod Security Admission. RKE2's CIS default is the `restricted` level with exemptions for its own namespaces; the platform namespaces carry `restricted` labels themselves, and `fair-fips-probe` is labelled `privileged` for its one host path. If your admission configuration forbids namespace labels from loosening the default, add `fair-fips-probe` to its exemptions or decline the probe and attest node FIPS.
- **Network plugin.** RKE2's default, Canal (`rke2-canal`), enforces NetworkPolicies; so do Calico and Cilium. The preflight recognizes them by their DaemonSets.
- **Secrets encryption.** RKE2 encrypts Secrets at rest by default (`secrets-encryption: true`). The API does not show it; attest it in the decisions file (`attestations.secrets_encryption`).
- **Storage.** RKE2 has no storage class of its own. Longhorn (`driver.longhorn.io`) and Ceph RBD (`rbd.csi.ceph.com`) classes with `encrypted: "true"` are recognized as encrypted; for any other provisioner, attest encryption per class (`attestations.storage_encryption`).

## Air-gapped RKE2

RKE2's own air-gap install (its image tarballs or a private registry in `registries.yaml`) is separate from the platform's. Point `registries.yaml` at the registry you load the platform's images into ([air-gapped installation](../air-gapped.md)).
