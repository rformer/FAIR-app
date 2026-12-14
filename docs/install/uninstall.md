# Uninstalling and decommissioning

Removing the platform and destroying its data are separate steps. Uninstalling removes the workloads and keeps everything that holds data. Decommissioning exports what you must keep, then destroys the rest in a confirmed step. To remove an install that never opened, use `fairctl install remove` ([installing](installing.md#removing-an-unfinished-install)). Do not delete the database, the object stores or the keys of an installation by hand: they hold audit records you may be required to keep.

Every command below takes the decisions file of the install (`-decisions FILE`), which names the database, the stores and the key store, and the kubeconfig (`-kubeconfig`, `-context`).

## Uninstall

`fairctl uninstall -decisions FILE` first records the uninstall in the audit trail (`install.uninstalled`, with what it keeps; if that cannot be recorded, nothing is removed). Then it removes the Helm release and the cluster objects `fairctl` created: the in-cluster preflight hook's leftovers, the hook's decisions ConfigMap and the backup CronJob. It keeps:
- the database (the bundled PostgreSQL Cluster and its volumes are marked to be kept, with the CloudNativePG resource definitions);
- the object stores (audit store, WORM copy, report store);
- the keys and credentials in the key store;
- the backups;
- the install record (ConfigMap `fair-install`) and the platform's namespaces.

It reports each item it kept and where it is. Labels and annotations it added for attestations are left in place with a note. The installation's record in the database is unchanged, so the same release installed again over the kept data serves it.

## Decommission

### 1. Export

```
fairctl decommission export -decisions FILE -dir DIR -api https://HOST [-api-ca FILE] \
  -client-id ID -client-secret-file FILE -reason TEXT
```

It records the start of decommissioning in the audit trail (`install.decommission_started`; the platform keeps serving), then takes the final exports into `DIR` (created with mode 0700):
- the whole risk data export of the root business unit, archived items included (`fair.risk.v1`);
- the register, acceptance and treatment reports as JSON (`fair.report.v1`) and CSV;
- an audit evidence export of the whole trail, made with the audit service's own exporter and checkpoint key.

The risk export and the reports go through the platform's API as a service account, under the same row-level security as any caller: create one for decommissioning with `scenario.view`, `library.view`, `control.view` and `report.export` (by approval) at the root business unit, and grant it access to restricted subtrees you need exported. The client secret is read from the file and never written anywhere. `-api-ca` names the CA that verifies the platform's address (TLS 1.2 or later).

Each export is verified before its digest is recorded (`install.final_export_recorded`): the audit export as `fair-audit-verify verify-export` does, against the trail's checkpoint keys; the others by their format and their digest. Run the command again to retake any export whose file is missing or no longer verifies; the others are kept.

### 2. Destroy

```
fairctl decommission destroy -decisions FILE -dir DIR -installation ID -confirm ID
```

Name the installation identifier twice (`fairctl license show` prints it). Destroy refuses, and destroys nothing, unless:
- both identifiers are the recorded installation's;
- the installation is decommissioning and every final export is recorded and its file in `DIR` verifies;
- no legal hold is active (release holds on the audit trail's holds page first).

It then stops the platform's workloads, archives every remaining audit segment (the archiver's final run: each archive locked until the end of the total retention of its newest record) and verifies the archives. If any audit record would be left only in the database, it stops there. It reads the public keys that verify what remains (the checkpoint keys, the export signing key, the backup signing key) into `DIR/kept-keys`, drops the database, deletes every object version that no retention lock, legal hold or audit retention protects, and destroys the keys, the export signing key last. Audit records within their total retention or under a legal hold are never destroyed: their locked objects stay, and the record lists them with their dates. Finally it removes the platform's workloads as uninstall does.

Every step is recorded in `DIR/decommission-state.json`, so a destroy that was interrupted resumes where it stopped when run again.

### 3. Record

Destroy writes the signed decommissioning record `DIR/decommission-record.json` ([fair.decommission-record.v1](../formats/fair-decommission-record-v1.md)): what was destroyed and when, what is kept and until when, the final exports' digests, where the audit trail ends and the kept public keys. It is signed with the export signing key before that key is destroyed. `fairctl decommission record -dir DIR [-key FILE] [-out FILE]` verifies it (with `-key`, against the export public key you kept) and prints it.

Keep `DIR` (the final exports, the record and the kept public keys) for as long as your retention requires. `fair-audit-verify` (in the package's `tools/`) verifies the exported trail and the archives without the platform.
