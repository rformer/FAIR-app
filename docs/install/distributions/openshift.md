# OpenShift

OpenShift is verified by the install matrix in CI on MicroShift with bundled dependencies. Read the [upstream Kubernetes guide](kubernetes.md) first; this page lists what differs. For OKD and OpenShift Local see [OKD](okd.md).

## Cluster settings

- **FIPS.** OpenShift enables FIPS mode only at installation (`fips: true` in `install-config.yaml`); it cannot be turned on later. `fips-probe` needs a privileged host path, which OpenShift's restricted SCCs refuse: apply the release's `deploy/k8s/openshift/fips-probe-scc.yaml`, an SCC bound only to the `fips-probe` ServiceAccount in `fair-fips-probe`, which holds nothing else. Or decline the probe and attest node FIPS.
- **Security context constraints.** Set `openshift: true` in the decisions file (the chart's `platform.openshift`). The pods then name no `runAsUser`, `runAsGroup` or `fsGroup`, and `restricted-v2` assigns them from the namespace's range; every other hardening setting stays (non-root, read-only root filesystem, no privilege escalation, all capabilities dropped, seccomp `RuntimeDefault`). Without it `restricted-v2` refuses the pods' fixed user IDs. The images need no fixed UID: CRI-O adds the assigned user to the container's `/etc/passwd`, and the bundled PostgreSQL's operator leaves the user to the SCC. Do not grant the platform's ServiceAccounts another SCC.
- **Network plugin.** OVN-Kubernetes (the default) and OpenShift SDN enforce NetworkPolicies.
- **Secrets encryption.** Enable etcd encryption (`spec.encryption.type: aescbc` or `aesgcm` on the `APIServer` resource named `cluster`). The preflight reads it there, so no attestation is needed. The chart's in-cluster preflight hook may read `apiservers`.
- **Ingress.** OpenShift serves the gateway through a Route: the release's `deploy/k8s/openshift/gateway-route.yaml` (reencrypt, TLS from the router to the gateway). Set the router's TLS profile to `Intermediate` or stricter so `tls_endpoints` passes.
- **Image signatures.** The preflight recognizes the Sigstore policy-controller, Connaisseur and Ratify by name, or any admission webhook annotated `fair-platform.io/verifies-image-signatures=true`, failing closed (`failurePolicy: Fail`) and selecting the platform namespaces.
- **Storage.** The scanner recognizes encryption for AWS EBS (`encrypted: "true"`), Azure and Google disks, Ceph RBD and Longhorn (`encrypted: "true"`), and Portworx (`secure: "true"`) classes. OpenShift Data Foundation's Ceph classes with cluster-wide encryption need an attestation (`attestations.storage_encryption`).

## Installing

Use `fairctl` as on any distribution ([installing](../installing.md)). Name OpenShift's internal registry or your mirror registry in the decisions file. On disconnected clusters, mirror the images first ([air-gapped installation](../air-gapped.md)).
