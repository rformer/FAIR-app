# Amazon EKS

Amazon EKS is supported with bundled and brought dependencies and is verified by recorded runs for each minor release. Read the [upstream Kubernetes guide](kubernetes.md) first; this page lists what differs.

## Cluster settings

- **Node FIPS.** Use a node image that runs in FIPS mode, such as the Bottlerocket FIPS variants. `fips-probe` reads the kernel flag on each node.
- **Network plugin.** The Amazon VPC CNI enforces NetworkPolicies only with its network policy agent enabled (`enableNetworkPolicy: "true"` in the add-on's configuration). The preflight recognizes the agent's container in the `aws-node` DaemonSet and refuses the CNI without it. Calico and Cilium also work.
- **Secrets encryption.** Turn on envelope encryption of Secrets with a KMS key (EKS encrypts Secrets with KMS by default on Kubernetes 1.28 and later). The API does not show it; attest it in the decisions file (`attestations.secrets_encryption`).
- **Storage.** Use an EBS CSI class with `encrypted: "true"` (optionally `kmsKeyId`). The scanner reads that parameter.
- **Private endpoint.** A private API server endpoint works: name its range in `hosts.api_server_cidr` so the scanner's and the preflight's egress policies allow it.
- **Ingress.** Any ingress controller that terminates TLS 1.2 or later works (the AWS Load Balancer Controller with a TLS 1.2 security policy, or NGINX).

## Brought dependencies on AWS

Amazon RDS for PostgreSQL 16 can be the brought database: require TLS (`rds.force_ssl = 1`), give the decisions file the RDS CA bundle, and attest FIPS if the preflight cannot show it ([PostgreSQL](../dependencies/postgres.md)). Amazon S3 can be the audit, WORM and report store: the audit and WORM buckets need Object Lock, enabled when the bucket is created ([object store](../dependencies/object-store.md)). In AWS GovCloud use the FIPS endpoints.
