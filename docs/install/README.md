# Installation

These guides are for administrators who install and run the FAIR Risk Platform in their own Kubernetes cluster (self-hosted or air-gapped). The SaaS service is installed and run by the vendor.

## Read in this order

1. [Verifying a release](../security/verify.md). Get the release public key (`cosign.pub`) through a channel separate from the package, and verify the package before you use it.
2. [Sizing](sizing.md). Plan nodes, storage and the audit storage quota.
3. Your distribution's guide (below) and the guide for each dependency you bring or bundle.
4. [Air-gapped installation](air-gapped.md), if the cluster has no internet access.
5. [Hardening](hardening.md). Prepare the cluster so the preflight passes, and keep it that way.
6. [Installing with fairctl](installing.md). Write the decisions file, run the preflight, install.
7. [Licensing](licensing.md). The licence file the install needs, its states and its renewal.

After the install: [upgrades](upgrade.md), [backup and restore](backup-restore.md), and [uninstalling and decommissioning](uninstall.md).

Reference: [preflight checks](preflight-checks.md), [the decisions file](../formats/fair-install-decisions-v1.md), [the air-gap package](../formats/fair-airgap-package-v1.md), [the install report](../formats/fair-install-report-v1.md), [the install log](../formats/fair-install-log-v1.md).

## Distributions

The release's `platforms.json` lists the supported Kubernetes versions and distributions, and how each is verified: by the install matrix in CI, or by recorded runs.

- [Upstream Kubernetes](distributions/kubernetes.md)
- [RKE2](distributions/rke2.md)
- [OpenShift](distributions/openshift.md) and [OKD or OpenShift Local](distributions/okd.md)
- [Amazon EKS](distributions/eks.md)
- [Azure Kubernetes Service](distributions/aks.md)
- [Google Kubernetes Engine](distributions/gke.md)

## Dependencies

Each dependency is either bundled (the chart runs a hardened copy in the cluster) or brought (you run it and name it in the decisions file).

- [PostgreSQL](dependencies/postgres.md)
- [NATS JetStream](dependencies/nats.md)
- [Object store](dependencies/object-store.md)
- [Identity provider and the bundled Keycloak](dependencies/keycloak.md)
- [Key store and the bundled OpenBao](dependencies/openbao.md)
- [OpenTelemetry Collector](dependencies/collector.md)

Related guides: [installation keys](keys.md), [the bundled Keycloak realm](keycloak.md), [break-glass](breakglass.md) and [IdP-outage recovery](../operations/idp-outage-recovery.md).

## What this build provides

`fairctl` lists every command of the installer. A command this build does not yet implement says so ("not yet available in this build") and exits with code 2; it never pretends to succeed. In this build:

| Command | Available |
|---|---|
| `fairctl verify`, `fairctl version` | Yes |
| `fairctl preflight` | Yes |
| `fairctl install -decisions`, `install -resume`, `install remove` | Yes |
| `fairctl license install`, `license show` | Yes |
| `fairctl install -interactive` | Not yet: write a decisions file |
| `fairctl registry load` | Not yet: load images with `zarf package mirror-resources` ([air-gapped installation](air-gapped.md)) |
| `fairctl status`, `fairctl report` | Not yet: read the install report files and the Posture page |
| `fairctl upgrade`, `rollback` | Yes ([upgrades](upgrade.md)) |
| `fairctl backup run`, `schedule`, `list`, `verify`, `keys` | Yes ([backup and restore](backup-restore.md)) |
| `fairctl restore …` | Not yet ([backup and restore](backup-restore.md)) |
| `fairctl uninstall`, `decommission export`, `destroy`, `record` | Yes ([uninstalling](uninstall.md)) |

Guides for commands that are not yet available describe the approved design and say so at the top.

## Output and exit codes

Every `fairctl` command prints plain lines, one fact per line, with no colour unless you pass `-color` (never when `NO_COLOR` is set) and no cursor movement, so it works with screen readers and in scripts. `-output json` prints one JSON document per command; the schemas are `fairctl-<command>.schema.json` in [formats](../formats/), and `fairctl-error.schema.json` for a failure before a result exists.

| Exit code | Meaning |
|---|---|
| 0 | Done |
| 1 | Refused: verification or a check failed |
| 2 | Usage error, invalid input, or a command not in this build |
| 3 | Interrupted; resume with `-resume` |
| 4 | The environment (cluster, database, store) is unreachable |
