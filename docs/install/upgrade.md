# Upgrades

Upgrade with the new release's own `fairctl`, from its package's `tools/`. Never upgrade an installation by running `helm upgrade` yourself.

## Which releases you can upgrade from

A release upgrades from every patch of the two previous minor releases and from earlier patches of its own minor line. Its `package-manifest.json` lists them (`upgrade_from`). `fairctl upgrade` refuses any other source and names the release to upgrade to first. It refuses a downgrade.

Your licence's `updates_until` must cover the release: its minor line must have been first released on or before that day (`minor_first_released` in the package manifest). Patches of a minor line you are entitled to are always allowed ([licensing](licensing.md)).

## Before anything changes

```
fairctl upgrade -package fair-<version>-airgap -key release.pub -decisions decisions.yaml -plan
```

`fairctl upgrade` first:
1. verifies the package with the pinned release key, as `fairctl verify` does;
2. checks the upgrade window and refuses a downgrade;
3. runs the new release's preflight, which assesses everything, bundled dependencies included. Overrides work as at install: in the decisions file, or with `-override CHECK:SUBJECT=REASON`. Overrides are never accepted on the hard floor;
4. checks the licence's update entitlement;
5. requires a verified backup no older than 24 hours. If there is none, it takes one, unless you pass `-take-backup=false`, which makes it refuse instead;
6. refuses while a deployment exception has expired and its finding still fails;
7. checks the scanner's Kubernetes-access consent (below);
8. shows the notes of every release it crosses (from the package's `notes/`), then the plan (`iam migrate -plan`): the pending migrations, the release's profile packages, and the settings that the newer package of your active profile changes. It also shows the expected interruption.

With `-plan` it stops there and changes nothing. With `-output json` it prints the plan and the result as `fairctl-upgrade.schema.json`. When the preflight refuses, the document carries the preflight report.

## Applying

The upgrade's release record is written first, with both releases. The upgrade then:
- adds the keys and credentials the new release needs (as `iam keys upgrade` does);
- re-asserts the database roles;
- creates new buckets and streams;
- runs the migrations;
- records the scanner consent;
- upgrades the chart, whose hooks run the in-cluster preflight.

Writes pause only while the migrations run. During that time the installation is `upgrading`: reads continue, and changes are refused with HTTP 503 `upgrading` and a `Retry-After` header. The installation then opens again.

If the scanner's permission manifest changed and you had granted access, the upgrade refuses until you answer for the new manifest. Either set `scanner.manifest_sha256` in the decisions file to the digest it shows, which grants again, or set `scanner.access: decline`, which revokes the grant.

If a step fails, the upgrade is recorded failed with that step and the installation opens again. Run the same `fairctl upgrade` again to continue, or roll back.

Each upgrade is recorded in the audit trail with both releases (`install.upgrade_started`, then `install.upgrade_completed` or `install.upgrade_failed` with the step), and the trail verifies across it.

## Rolling back

```
fairctl rollback -decisions decisions.yaml -reason "why"
```

`fairctl rollback` returns to the previous release's images, without the chart's hooks, so the previous release's migrations never run against the newer schema. It also restores the previous release's manifest for the posture scanner and records the rollback with both releases and your reason (`install.rolled_back`). It rolls back only the newest upgrade, and only once.

The database schema stays upgraded. Migrations are written expand then contract, so the previous release runs on the new schema. The schema itself goes back only by restoring the backup taken before the upgrade ([backup and restore](backup-restore.md)).
