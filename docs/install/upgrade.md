# Upgrades

> **Not yet available in this build.** `fairctl upgrade` and `fairctl rollback` answer "not yet available in this build" and exit with code 2. This guide describes the approved design so you can plan for it. Until the commands ship, do not upgrade an installation by running `helm upgrade` yourself.

## Which releases you can upgrade from

A release upgrades from every patch of the two previous minor releases and from earlier patches of its own minor line. Its `package-manifest.json` lists them (`upgrade_from`). `fairctl upgrade` refuses any other source and names the release to upgrade to first. It refuses a downgrade.

Your licence's `updates_until` must cover the release: its minor line must have been first released on or before that day (`minor_first_released` in the package manifest). Patches of a minor line you are entitled to are always allowed ([licensing](licensing.md)).

## Before anything changes

`fairctl upgrade -package fair-<version>-airgap` first:
1. verifies the package, as `fairctl verify` does;
2. runs the new release's preflight, which assesses everything, bundled dependencies included; overrides work as at install;
3. checks the licence's update entitlement;
4. requires a verified backup no older than 24 hours, or takes one;
5. refuses while a deployment exception has expired and its finding still fails;
6. shows the notes of every release it crosses (from the package's `notes/`): migrations, settings packages, permission catalog changes, scanner permission changes and security fixes; the pending migrations and the profile package's changes; and the expected interruption.

## Applying

While the upgrade runs, the installation is `upgrading`: reads continue, and changes are refused with HTTP 503 `upgrading` and a `Retry-After` header. Writes pause only while the migrations run. The upgrade re-asserts the database roles, adds keys the new release needs, creates new buckets and streams, and upgrades the chart (whose hooks run the in-cluster preflight and the migrations). If the scanner's permission manifest changed, you are asked to consent again before the new services start. The installation then opens again.

Each upgrade is recorded in the audit trail with both releases (`install.upgrade_started`, `install.upgrade_completed` or `install.upgrade_failed`), and the trail verifies across it.

## Rolling back

`fairctl rollback` returns to the previous release's images on the upgraded database schema. Migrations are written expand then contract, so the previous release runs on the new schema. The schema itself goes back only by restoring the backup taken before the upgrade ([backup and restore](backup-restore.md)).
