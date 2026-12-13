# Sizing

This guide gives the minimums the preflight's [`capacity`](preflight-checks.md#capacity) check enforces and how to size the database, the audit storage quota and the object stores. The preflight computes the release's actual requests for your decisions (replicas, bundled dependencies) and prints them in the `capacity` result; use that figure rather than adding up the table below by hand.

## Cluster capacity

The release's CPU and memory requests must fit within **80%** of the allocatable CPU and memory of the schedulable, ready nodes. The rest is headroom for rollouts, the cluster's own pods and growth. The preflight counts only nodes that are ready and carry no `NoSchedule` or `NoExecute` taint.

| Workload | Requests per replica | Notes |
|---|---|---|
| `engine` (the simulation engine) | 4 CPU, 4Gi memory | The largest workload; its limit is 8Gi. Simulation throughput grows with engine replicas. |
| The platform services (gateway, iam, posture, audit, risk, notify, integrate and their workers) | 50m to 100m CPU, 32Mi to 128Mi memory each | Set replicas per Deployment with `sizes.replicas` (2 to 20). |
| `fips-probe` | 5m CPU, 8Mi memory per node | A DaemonSet, when node FIPS evidence is `probe`. |
| Bundled dependencies | Their own requests | PostgreSQL (three instances), NATS (three), OpenBao (three), versitygw, Keycloak and the collector (one each). |

With OpenBao as the key store, each platform pod also runs an OpenBao Agent sidecar with a small request of its own.

## The audit storage quota

The audit trail lives in the database. `sizes.audit_storage_quota` (for example `500Gi`) is how much of the database it may use. The audit service measures it every five minutes:
- at 75% it records a warning and opens the `audit_capacity` finding;
- at 90% the warning becomes critical;
- at 100% the database refuses new audit records from every producer, and because audit failures fail closed, every change in the platform is refused until space is freed or the quota raised.

The quota must be at least **10 GiB**; the preflight refuses less.

How much you need depends on activity and on the posture profile's `audit.retention_online`: records older than that are archived to the audit store and removed from the database. To size it:
1. Start with a quota you have room for, never less than 10 GiB. With the bundled PostgreSQL the database volume follows the quota.
2. After the first weeks, read the trail's size and growth on the Posture page's audit trail tile.
3. Set the quota to the daily growth times `audit.retention_online` in days, plus half again for bursts, and raise it before the 75% warning.

## The database

- **Bundled PostgreSQL.** The chart sizes the database volume as the audit storage quota plus **20 GiB** for the risk data, indexes and WAL. Each of the three instances gets a volume of that size.
- **Brought PostgreSQL.** The preflight cannot see a brought server's disk. Give the database at least the audit storage quota plus 20 GiB of free space, more for large registers and long report retention, and monitor it.

## Object stores

| Store | What it holds | How it grows |
|---|---|---|
| Audit store | Archived audit segments and evidence exports | The trail's growth, kept until `audit.retention_total`; locked, so it cannot shrink sooner |
| WORM copy | Signed checkpoints, one every 15 minutes | Small: a few kilobytes per checkpoint |
| Report store | Generated reports | Report volume, kept for `report.retention_days` |

The bundled object store has one **100 GiB** volume for all three. Bring your own store if you expect more, or need hardware WORM or high availability ([object store](dependencies/object-store.md)).

## Other bundled volumes

| Dependency | Volumes |
|---|---|
| NATS | Three of **10 GiB** |
| OpenBao | Three of **10 GiB** |

Every platform volume needs a storage class that encrypts at rest ([`storage_encryption`](preflight-checks.md#storage_encryption)); the preflight also checks that the storage classes the release's volumes name exist (or that there is a default class).

## Backups

Plan backup storage for the database (base backups and WAL for the recovery window), a copy of every object store version, and the key snapshots, which go to a separate destination ([backup and restore](backup-restore.md)).
