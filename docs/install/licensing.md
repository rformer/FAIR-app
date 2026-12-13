# Licensing

Each installation has a licence: one signed file the vendor issues for that installation. The platform verifies it offline against the licence keys compiled into the release. Nothing ever calls the vendor, in any deployment mode. A licence never changes a security setting, and an ended licence never stops sign-in, audit, posture or access to your data.

## The licence file

The file is [fair.license-file.v1](../formats/fair-license-file-v1.md): the licence (customer, installation identifier, permitted deployment modes, validity dates, update entitlement) and an ECDSA P-256 signature by the vendor's licence key. It holds no secret; keep it with your installation records.

The first licence names a new installation identifier, which becomes the installation's identifier for good. Every later licence for the installation carries the same identifier.

A licence is refused, with the reason recorded (never the file), when:
- it is malformed, unsigned, or signed by a key the release does not know;
- its signature does not verify (it was altered);
- it was issued after its signing key's cut-off date;
- it names another installation;
- it does not permit the installation's deployment mode;
- its `not_before` date is still in the future.

## Installing a licence

At install, name the file in the decisions file (`license_file`). `fairctl install` verifies it before it creates anything.

To renew or replace it later, either:
- run `fairctl license install -decisions decisions.yaml -reason "Renewal for 2028" new-licence.json` (cluster access), or
- as a holder of `license.manage` (Platform Admin), install it on the Posture page with a reason.

The new licence applies within a minute, without a restart. `fairctl license show -decisions decisions.yaml` prints the current licence's state and dates.

## States

The state is computed from the current licence and the clock:

| State | When | Effect |
|---|---|---|
| `valid` | More than 60 days before `not_after` | None |
| `expiring` | 60 days or fewer before `not_after` | Notices to Platform Admins |
| `grace` | Up to 30 days after `not_after` | Everything works; notices continue |
| `limited` | More than 30 days after `not_after` | New items wait for a licence (below); everything else continues |

Platform Admins are notified 60, 30, 14 and 7 days before `not_after`, when the grace period starts and when the limited state starts. Each change of state is recorded once in the audit trail.

## The limited state

In the limited state, only these operations are refused, with HTTP 409 `license_limited`:

| Operation | What it does |
|---|---|
| `POST /api/v1/analyses/runs` | Starts a new simulation run |
| `POST /api/v1/analyses/runs/{id}/reproduce` | Reproduces a run (a new run) |
| `POST /api/v1/scenarios` | Creates a scenario |
| `POST /api/v1/library` | Creates a library entry |
| `POST /api/v1/library/starter/{key}/copy` | Copies a starter entry into the library |
| `POST /api/v1/controls` | Creates a control |
| `POST /api/v1/register/risks` | Creates a register risk |
| `POST /api/v1/risk/imports` | Imports scenarios, library entries and controls |
| `POST /api/v1/imports/{integration}/batches` | Imports an integration batch |
| `POST /api/v1/register/imports` | Imports register risks |
| `POST /api/v1/integrations/{id}/run` | Runs a connector now |
| `POST /api/v1/reports/schedules` | Creates a report schedule |

Connectors do not run on their schedules while the licence is limited. Everything else continues: sign-in, reading and exporting data, new versions of existing items, register exposures and roll-ups, acceptances, notifications, the audit trail, posture and backups. Nothing is deleted or hidden. Installing a valid licence ends the limited state at once.

`named_users` in a licence is shown and reported, never enforced.

## Updates

`updates_until` is the last day of the update entitlement. An upgrade to a release whose minor line was first released after that day is refused; patches of a minor line you are entitled to are always allowed ([upgrades](upgrade.md)).
