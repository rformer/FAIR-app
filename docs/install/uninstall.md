# Uninstalling and decommissioning

> **Not yet available in this build.** `fairctl uninstall` and `fairctl decommission export | destroy | record` answer "not yet available in this build" and exit with code 2. This guide describes the approved design. To remove an install that never opened, use `fairctl install remove` ([installing](installing.md#removing-an-unfinished-install)). Do not delete the database, the object stores or the keys of an installation by hand: they hold audit records you may be required to keep.

Removing the platform and destroying its data are separate steps. Uninstalling removes the workloads and keeps everything that holds data. Decommissioning exports what you must keep, then destroys the rest in a confirmed step.

## Uninstall

`fairctl uninstall` removes the chart's workloads and the cluster objects `fairctl` created, and keeps:
- the database;
- the object stores (audit store, WORM copy, report store);
- the keys in the key store;
- the backups.

It reports each item it kept. Labels and annotations it added for attestations are left in place with a note. You can install the same release again over the kept data.

## Decommission

1. **Export.** `fairctl decommission export` records the start of decommissioning in the audit trail, then takes the final exports: the whole risk data export (`fair.risk.v1`), the register, acceptance and treatment reports as JSON and CSV, and an audit evidence export of the whole trail. Each is verified (the audit export with `fair-audit-verify verify-export`) and its digest kept.
2. **Destroy.** `fairctl decommission destroy -installation ID -confirm ID`, naming the installation identifier twice. It refuses unless the final exports exist and verified. It archives every remaining audit segment and verifies the archives, drops the database, deletes object versions that no retention or legal hold protects, and destroys the keys last. It keeps the public keys needed to verify what remains: the checkpoint keys, the export signing key and the backup signing key. Audit records within their total retention or under a legal hold are never destroyed: their locked objects stay, and the record lists them.
3. **Record.** `fairctl decommission record` writes the signed decommissioning record (`fair.decommission-record.v1`): what was destroyed and when, what is kept and until when, the final exports' digests and the kept public keys. It is signed with the export signing key before that key is destroyed.

Keep the final exports, the record and the kept public keys for as long as your retention requires. `fair-audit-verify` (in the package's `tools/`) verifies the exported trail without the platform.
