# Azure Kubernetes Service

AKS is supported with bundled and brought dependencies and is verified by recorded runs for each minor release. Read the [upstream Kubernetes guide](kubernetes.md) first; this page lists what differs.

## Cluster settings

- **Node FIPS.** Create node pools with FIPS-enabled images (`--enable-fips-image`). `fips-probe` reads the kernel flag on each node.
- **Network plugin.** Use a network policy engine: Azure Network Policy Manager (`azure-npm`), Calico, or Azure CNI powered by Cilium. The preflight recognizes each by its DaemonSet. A cluster created without a network policy engine does not enforce NetworkPolicies and is refused.
- **Secrets encryption.** AKS encrypts etcd at rest; KMS etcd encryption with your Key Vault key adds a customer-managed key. The API does not show either; attest it in the decisions file (`attestations.secrets_encryption`).
- **Storage.** Azure Disk and Azure Files CSI classes are encrypted at rest by the platform; the scanner recognizes their provisioners. Use customer-managed keys (a disk encryption set) if your policy requires them.
- **Ingress.** Use an ingress controller that terminates TLS 1.2 or later with approved suites.

## Brought dependencies on Azure

Azure Database for PostgreSQL flexible server 16 can be the brought database: require TLS 1.2 (`require_secure_transport`, `ssl_min_protocol_version`), give the decisions file its CA, and attest FIPS if the preflight cannot show it. The audit store needs S3 Object Lock; Azure Blob Storage is not an S3 endpoint, so bring an S3-compatible store with Object Lock or use the bundled one ([object store](../dependencies/object-store.md)).
