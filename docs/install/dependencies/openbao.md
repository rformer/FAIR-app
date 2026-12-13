# Key store and the bundled OpenBao

Every key and credential the services use is a file delivered by the key store. `fairctl install` generates them with the FIPS module and loads them into the store you choose; nothing is printed or stored anywhere else. [Installation keys](../keys.md) lists every key and how to rotate it.

| Key store | Decisions | Delivered by |
|---|---|---|
| Kubernetes Secrets | `key_store.kind: kubernetes-secrets` | Secret volumes, mode 0440, one per service and directory |
| A brought OpenBao or Vault | `key_store.kind: openbao` with `address`, `ca_file`, `token_file` | OpenBao Agent sidecars, one role per ServiceAccount |
| The bundled OpenBao | `key_store.kind: openbao`, `dependencies.openbao.bundled: true` | The same sidecars |

## Kubernetes Secrets

Enable encryption at rest for Secrets in etcd, with a KMS provider where you can. The preflight's [`secret_store`](../preflight-checks.md#secret_store) check needs to see it (OpenShift) or your attestation (`attestations.secrets_encryption`). Restrict who can read Secrets in the platform namespaces: anyone who can read them holds the platform's keys.

## Brought OpenBao or Vault

`fairctl` needs an administrative token (`token_file`) at install. It writes one KV v2 entry per key directory, one policy per service, and a JWT auth method at `auth/kubernetes` that validates the agents' projected ServiceAccount tokens with the cluster's issuer keys, so OpenBao needs no right in the cluster. Each service's role reads only its own entries. After the install, revoke or narrow the administrative token. The preflight's [`keystore_access`](../preflight-checks.md#keystore_access) check verifies the token and the files' modes.

## Bundled OpenBao

The chart runs three OpenBao servers (raft storage, TLS, 10 GiB volumes) in the namespace `openbao`, built from source with the Go FIPS module. `fairctl` initializes and unseals them during the install. Choose how they unseal (`dependencies.openbao.unseal`):

- **Shamir shares.** `fairctl` writes each unseal key share to a custodian path you name, as a new file with mode 0600, and never prints one. Keep the shares apart, one per custodian, on removable media. After a server restarts, `threshold` custodians unseal it.
- **KMS or HSM auto-unseal.** A `seal` block for your KMS or HSM, its credential files, and its addresses as egress. Recovery key shares go to custodians as above.

`fairctl` keeps OpenBao's root token in memory only and revokes it when the command ends. A later run (resume, upgrade) generates a new root token from the custodians' shares through OpenBao's authenticated endpoints, and revokes it at the end. OpenBao's unauthenticated generate-root and rekey endpoints stay off.

The bundled OpenBao's data is backed up by its raft snapshot under the key-escrow key, apart from data backups ([backup and restore](../backup-restore.md)).
