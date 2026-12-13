# Google Kubernetes Engine

GKE is supported with bundled and brought dependencies and is verified by recorded runs for each minor release. Read the [upstream Kubernetes guide](kubernetes.md) first; this page lists what differs.

## Cluster settings

- **Node FIPS.** `fips-probe` reads the kernel's FIPS flag (`/proc/sys/crypto/fips_enabled`) on each node. Check that your node image sets it before choosing `probe`. If the flag is off, `node_fips` fails; under a FedRAMP- or CMMC-derived profile that is on the hard floor, and the install is refused. Attest node FIPS (`node_fips.evidence: attest`) only with a reason that names real evidence that the node's cryptography runs in a validated module; the install report marks it "attested, not verified", and an assessor will ask for that evidence.
- **Network plugin.** GKE Dataplane V2 (its `anetd` DaemonSet, based on Cilium) enforces NetworkPolicies, and so does Calico network policy enforcement. The preflight recognizes both.
- **Secrets encryption.** GKE encrypts etcd at rest; application-layer Secrets encryption with a Cloud KMS key adds a customer-managed key. The API does not show either; attest it in the decisions file (`attestations.secrets_encryption`).
- **Storage.** Persistent disk CSI classes (`pd.csi.storage.gke.io`) are encrypted at rest by the platform; the scanner recognizes them. Use customer-managed encryption keys if your policy requires them.
- **Autopilot.** Autopilot clusters refuse the privileged host path `fips-probe` needs; decline the probe there.

## Brought dependencies on Google Cloud

Cloud SQL for PostgreSQL 16 can be the brought database: require TLS, give the decisions file the server CA, and attest FIPS if the preflight cannot show it. The audit store needs S3 Object Lock; Cloud Storage's S3 interoperability does not provide it, so bring an S3-compatible store with Object Lock or use the bundled one ([object store](../dependencies/object-store.md)).
