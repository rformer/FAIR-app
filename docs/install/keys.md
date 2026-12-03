# Installation keys

F-001 T-41 (design §10), extended by F-002 T-05, F-003 T-04, F-005 T-10, F-009 T-03 and F-011 T-15. This guide covers the keys and secrets that F-001's services, the audit service (F-002), the risk service (F-003), the simulation engine's channel (F-005), the notify service (F-009) and the integrate service (F-011) hold: where they come from in each deployment mode, how to install them, and how to rotate them. F-015's own keys (the posture MAC key and the export signing key) are covered in the README.

## The rule

Every key is a file in every mode. The mode's secret store is the system of record and delivers the files into each service's `/keys` directory. The services only read files; nothing per request leaves the process.

| Mode | Store | Delivered by |
|---|---|---|
| SaaS | Cloud secret manager, encrypted under the instance's own KMS key | External Secrets Operator → Kubernetes Secrets (`deploy/k8s/keys/saas/external-secrets.yaml`, `secret-mounts.yaml`) |
| Self-hosted | OpenBao or Vault (KV v2) | OpenBao Agent native sidecar (`deploy/k8s/keys/openbao/`) |
| Self-hosted without OpenBao, or air-gapped | Kubernetes Secrets, with etcd envelope encryption | The installer, from `iam keys init` (`secret-mounts.yaml`) |

In production every service refuses to start if a key or secret file it is given is open to other users. A Secret mount needs `defaultMode` 0440; the agent writes 0640.

## The keys

`iam keys init -dir DIR` creates all of them. It uses the FIPS module's random source and writes files 0600 in 0700 directories. It never overwrites an existing file.

| Directory (store entry) | Files | Environment (all modes) |
|---|---|---|
| `gateway/jwt` | `<kid>.pem`: the internal-JWT signing key (ES256) | `FAIR_JWT_KEYS_DIR=/keys/jwt` |
| `gateway/login-ticket` | `<kid>.pem`: iam's ticket keys, public | `FAIR_LOGIN_TICKET_KEYS_DIR=/keys/login-ticket` |
| `gateway/secrets` | `session-pepper`, `token-pepper`, `db-context.key`, `db-context.id` | `FAIR_SESSION_PEPPER_FILE`, `FAIR_TOKEN_PEPPER_FILE`, `FAIR_DB_CONTEXT_KEY_FILE`, `FAIR_DB_CONTEXT_KEY_ID_FILE` (each `/keys/secrets/<file>`) |
| `iam/jwt` | the gateway's JWT keys, public | `FAIR_JWT_KEYS_DIR=/keys/jwt` |
| `iam/login-ticket` | `<kid>.pem`: the login-ticket signing key (ES256) | `FAIR_LOGIN_TICKET_KEYS_DIR=/keys/login-ticket` |
| `iam/secrets` | `token-pepper` (the gateway's) | `FAIR_TOKEN_PEPPER_FILE=/keys/secrets/token-pepper` |
| `posture/jwt` | the gateway's JWT keys, public | `FAIR_JWT_KEYS_DIR=/keys/jwt` |
| `audit/jwt` | the gateway's JWT keys, public | `FAIR_JWT_KEYS_DIR=/keys/jwt` |
| `audit/checkpoint` | `<kid>.pem`: the audit trail's checkpoint signing key (ECDSA P-256, F-002 design §6.3), plus earlier keys, public | `FAIR_AUDIT_CHECKPOINT_KEYS_DIR=/keys/checkpoint` |
| `risk/jwt` | the gateway's JWT keys, public | `FAIR_JWT_KEYS_DIR=/keys/jwt` |
| `risk/engine-client` | `tls.crt`, `tls.key`: the risk service's client certificate for the engine (self-signed ECDSA P-256, valid 397 days); `gate.sha256`: SHA-256 pins of the gate's certificates | `FAIR_ENGINE_CLIENT_DIR=/keys/engine-client` |
| `risk/secrets` | `report-context.key`, `report-context.id`: the delegated, read-only DB context key for report jobs (F-010; registered with purpose `report`, honoured only in read-only transactions for a running report) | `FAIR_REPORT_CONTEXT_KEY_FILE`, `FAIR_REPORT_CONTEXT_KEY_ID_FILE` (each `/keys/secrets/<file>`) |
| `notify/jwt` | the gateway's JWT keys, public | `FAIR_JWT_KEYS_DIR=/keys/jwt` |
| `notify/webhook-secrets` | `<kid>.key`: AES-256 keys the notify service keeps webhook signing secrets under (the newest encrypts, all decrypt) | `FAIR_NOTIFY_SECRETS_DIR=/keys/webhook-secrets` |
| `integrate/jwt` | the gateway's JWT keys, public | `FAIR_JWT_KEYS_DIR=/keys/jwt` |
| `integrate/secrets` | `<kid>.key`: AES-256 keys the integrate service keeps connector credentials under (the newest encrypts, all decrypt) | `FAIR_INTEGRATE_SECRETS_DIR=/keys/secrets` |
| `engine-gate/tls` | `tls.crt`, `tls.key`: engine-gate's server certificate (`engine.fair-platform.svc`); `client.sha256`: pins of the risk service's certificates | `FAIR_ENGINE_GATE_TLS_DIR=/keys/tls` (the gate container only; the engine container holds no keys) |

A key directory made before F-002 has no `audit/`, one made before F-003 no `risk/`, one made before F-005 no engine channel, one made before F-009 no `notify/`, and one made before F-011 no `integrate/`: `iam keys upgrade -dir DIR` adds what is missing (`audit/` with the gateway's JWT public keys and a new checkpoint key, `risk/` with the JWT public keys, `risk/engine-client` and `engine-gate/tls` with new certificates pinning each other, `notify/` with the JWT public keys and a webhook-secrets key, `integrate/` with the JWT public keys and a connector-credentials key) and changes nothing else. It refuses a directory holding only one side of the engine channel. Load the new directories into the store as below.

`iam keys check -dir DIR` checks a whole set:
- every file is present;
- each signer holds exactly one private key, and its verifiers hold the matching public key;
- the token peppers match;
- each side of the engine channel pins the other's certificate, and both certificates are valid now (rotate before they expire);
- nothing is open to other users.

## Installing

1. **Create the keys.** On a trusted workstation, or in an install Job:

   ```sh
   iam keys init -dir ./fair-keys
   ```

2. **Register the DB-context key** in the database, as `app_migrator`, like `iam migrate`. It is audited to the install log.

   ```sh
   PGDATABASE=fair PGSSLMODE=verify-full FAIR_MIGRATOR_PASSWORD_FILE=... iam keys register -dir ./fair-keys
   ```

3. **Load the store.**
   - **SaaS.** Create one secret per directory, `fair/<instance>/<service>/<dir>`: a JSON object with one field per file, encrypted with the instance's KMS key. With AWS:

     ```sh
     umask 077
     for d in gateway/jwt gateway/login-ticket gateway/secrets iam/jwt iam/login-ticket iam/secrets posture/jwt audit/jwt audit/checkpoint risk/jwt risk/engine-client notify/jwt notify/webhook-secrets integrate/jwt integrate/secrets engine-gate/tls; do
       echo '{}' > entry.json
       for f in ./fair-keys/$d/*; do
         jq --arg k "$(basename "$f")" --rawfile v "$f" '. + {($k): $v}' entry.json > next.json && mv next.json entry.json
       done
       aws secretsmanager create-secret --name "fair/$INSTANCE/$d" --kms-key-id "$INSTANCE_KMS_KEY" --secret-string file://entry.json
     done
     rm entry.json
     ```

     The secret values go through files, never through command-line arguments.

     Then apply `saas/external-secrets.yaml` (with your instance id and region) and `secret-mounts.yaml`. The ExternalSecrets use workload identity, never static credentials.
   - **OpenBao or Vault.** Load each directory as one KV v2 entry, then apply the policies and enable Kubernetes auth:

     ```sh
     for d in gateway/jwt gateway/login-ticket gateway/secrets iam/jwt iam/login-ticket iam/secrets posture/jwt audit/jwt audit/checkpoint risk/jwt risk/engine-client notify/jwt notify/webhook-secrets integrate/jwt integrate/secrets engine-gate/tls; do
       args=""; for f in ./fair-keys/$d/*; do args="$args $(basename "$f")=@$f"; done
       bao kv put "secret/fair/$d" $args
     done
     for s in gateway iam posture audit risk; do
       bao policy write "fair-$s" deploy/k8s/keys/openbao/policy-$s.hcl
       bao write "auth/kubernetes/role/fair-$s" bound_service_account_names="$s" \
         bound_service_account_namespaces=fair-platform audience=openbao token_policies="fair-$s" token_ttl=10m
     done
     # engine-gate runs in the engine pod (service account "engine").
     bao policy write fair-engine-gate deploy/k8s/keys/openbao/policy-engine-gate.hcl
     bao write auth/kubernetes/role/fair-engine-gate bound_service_account_names=engine \
       bound_service_account_namespaces=fair-platform audience=openbao token_policies=fair-engine-gate token_ttl=10m
     ```

     Each service's role reads only its own entries. The engine pod has no egress except, with OpenBao, its agent's to OpenBao (`engine-egress-openbao` in `sidecars.yaml`).

     `fairctl install` does all of this itself (F-014 T-18b): with OpenBao as the key store it also writes the platform credentials (role passwords, TLS, store and NATS credentials, the export key, CA certificates) as entries `secret/fair/platform/<name>`, which the agents render into the volumes the services mount; it writes every `policy-*.hcl` (including `posture-scanner`), and mounts at `auth/kubernetes` a JWT auth method that validates the agents' projected tokens (audience `openbao`) offline with the cluster's service-account issuer keys, one role per ServiceAccount (`bound_subject system:serviceaccount:fair-platform:<sa>`), so OpenBao needs no TokenReview right. An existing Kubernetes auth method there is kept and given the same roles. After the cluster rotates its service-account signing keys, run `fairctl install -resume` again (or update `auth/kubernetes/config`). Put OpenBao's CA certificate in the ConfigMap `openbao-ca` (`ca.crt`), then apply `kubectl apply -k deploy/k8s/keys/openbao` and `sidecars.yaml`.
   - **Kubernetes Secrets** (air-gapped, or self-hosted without OpenBao):

     ```sh
     for d in gateway/jwt gateway/login-ticket gateway/secrets iam/jwt iam/login-ticket iam/secrets posture/jwt audit/jwt audit/checkpoint risk/jwt risk/engine-client notify/jwt notify/webhook-secrets integrate/jwt integrate/secrets engine-gate/tls; do
       kubectl -n fair-platform create secret generic "fair-${d%%/*}-${d#*/}" --from-file="./fair-keys/$d"
     done
     ```

     Then apply `secret-mounts.yaml`. Enable etcd encryption at rest for Secrets (the F-015 deployment checks report it).

4. **Delete `./fair-keys`.** The store now holds the only copy.

### The migration's own role

The `iam-migrate` Job and the emergency break-glass Job (`deploy/k8s/breakglass-emergency.yaml`) run as the ServiceAccount `iam-migrate`, bound to the OpenBao role `fair-iam-migrate` (`policy-iam-migrate.hcl`), the only role that reads the migrator's password (`secret/fair/platform/iam-db-migrator`). The long-running `iam` and `iam-worker` pods run as `iam`, whose policy does not name it, and with Kubernetes Secrets no long-running pod mounts `iam-db-migrator` (F-014 T-18c, `TestMigratorOnlyForJobs`). A hand-configured store binds the role like the others:

```sh
bao policy write fair-iam-migrate deploy/k8s/keys/openbao/policy-iam-migrate.hcl
bao write auth/kubernetes/role/fair-iam-migrate bound_service_account_names=iam-migrate \
  bound_service_account_namespaces=fair-platform audience=openbao token_policies=fair-iam-migrate token_ttl=10m
```

With OpenBao, run the emergency break-glass Job with its agent: `kubectl patch --local -f deploy/k8s/breakglass-emergency.yaml --type strategic --patch-file deploy/k8s/keys/openbao/breakglass-emergency.yaml -o yaml | kubectl -n fair-platform create -f -` (fill in its placeholders first, the agent image being the release's OpenBao).

### The bundled OpenBao: initialization and unsealing

With `dependencies.openbao.bundled` (F-014 T-18c, D-OQ9) `fairctl install` initializes OpenBao as `dependencies.openbao.unseal` says (docs/formats/fair-install-decisions-v1.md):

- **Shamir shares.** Each unseal key share is written to its custodian path as a new file, mode 0600, and nowhere else: never printed, logged or recorded. The install refuses a custodian path whose file exists or whose directory is open to group or others. fairctl unseals the three servers itself during the install.
- **KMS seal.** The seal stanza and its credential files become the Secrets `openbao-seal` and `openbao-seal-credentials` in namespace `openbao` (the StatefulSet mounts them), with the egress rule `openbao-egress-kms`; OpenBao unseals itself. The recovery key shares go to their custodian paths like Shamir shares.

OpenBao's root token exists only in fairctl's memory while it runs and is revoked when it ends. A resumed install or a later run generates one from the custodian files through OpenBao's authenticated `sys/generate-root-token` endpoints (F-014 T-18e; the deprecated unauthenticated `sys/generate-root` endpoints stay off, OpenBao 2.6's default): with the administrator's cluster access fairctl requests a ten-minute token for the ServiceAccount `openbao/fairctl-generate-root` (audience `openbao-generate-root`), logs in at `auth/kubernetes` with role `fair-generate-root` (a five-minute OpenBao token whose only policy, `fair-generate-root`, allows the root-token generation and revoking itself), generates the root token with the threshold of shares, revokes the login at once and the root token when it ends. Nothing is written anywhere; the generation still needs the shares.

To administer OpenBao later, the custodians do the same and revoke the root token afterwards:

```sh
kubectl -n openbao port-forward svc/openbao 8200:8200 &
export BAO_ADDR=https://127.0.0.1:8200 BAO_CACERT=openbao-ca.crt
bao write -field=token auth/kubernetes/login role=fair-generate-root \
  jwt="$(kubectl -n openbao create token fairctl-generate-root --audience openbao-generate-root --duration 10m)" | bao login -
bao operator generate-root -init        # then each custodian: bao operator generate-root (a share each)
bao operator generate-root -decode=ENCODED -otp=OTP | bao login -
# ... administer, then: bao token revoke -self
```

If an install was interrupted between OpenBao's initialization and its configuration (the role `fair-generate-root` missing), nothing has been stored in OpenBao yet: delete the `openbao` StatefulSet's PersistentVolumeClaims and the custodian files, and run the install again.

**Unsealing after a restart (Shamir).** An OpenBao server that restarts (a node drain, an upgrade, a crash) comes back sealed and is not ready; the platform's agents keep serving their last rendered files until their tokens expire, then their pods fail to refresh. Threshold custodians unseal each sealed server:

```sh
kubectl -n openbao get pods -l app.kubernetes.io/name=openbao   # sealed servers are not ready
kubectl -n openbao port-forward pod/openbao-1 8200:8200 &
export BAO_ADDR=https://127.0.0.1:8200 BAO_CACERT=openbao-ca.crt   # the CA: kubectl -n fair-platform get configmap openbao-ca
bao operator unseal    # each custodian in turn, typing their share (never on the command line)
```

Repeat for every sealed server. Each share stays on its custodian's media; never copy shares together onto one machine or into the cluster.

## Rotating

Work on a copy of the key directory, taken from the store. Rotation adds a key; the old one keeps verifying until its tokens have expired.

| Kind | Command | Then |
|---|---|---|
| Internal JWT | `iam keys rotate -dir DIR -kind jwt` | Reload `gateway/jwt`, `iam/jwt`, `posture/jwt`, `audit/jwt`, `risk/jwt`, `notify/jwt` and `integrate/jwt`. The old signing key becomes public, and the new key signs once the gateway picks it up. With OpenBao, all seven refresh within a minute. With Secrets, roll out iam, posture, audit, risk, notify and integrate before the gateway. |
| Login ticket | `iam keys rotate -dir DIR -kind login-ticket` | Reload `iam/login-ticket` and `gateway/login-ticket`. With Secrets, roll out the gateway before iam. |
| Audit checkpoint | `iam keys rotate -dir DIR -kind checkpoint` | Reload `audit/checkpoint` and roll out the audit service. The old key becomes public; the service records every key's public half, so checkpoints signed before stay verifiable. Never delete an old checkpoint key from the store. |
| Webhook secrets key | `iam keys rotate -dir DIR -kind notify-secrets` | Reload `notify/webhook-secrets`. Secrets saved from then on are encrypted under the new key; the older keys stay so existing secrets still decrypt. Never delete a key while a webhook's secret may still be under it (rotate each webhook's secret first, F-009). |
| Connector credentials key | `iam keys rotate -dir DIR -kind integrate-secrets` | Reload `integrate/secrets`. Credentials saved from then on are encrypted under the new key; the older keys stay so existing credentials still decrypt. Never delete a key while a connector's credential may still be under it (set each connector's credential again first, F-011). |
| Engine channel | `iam keys rotate -dir DIR -kind engine` | Reload `risk/engine-client` and `engine-gate/tls`, in either order: both certificates are replaced and each side's pins hold the new and the previous certificate. Certificates and pins are re-read on every connection, so no restart is needed. Rotate within a year (certificates are valid 397 days; `iam keys check` fails on an expired one). |
| DB context | `iam keys rotate -dir DIR -kind db-context` | `iam keys register -dir DIR`, reload `gateway/secrets` and roll out the gateway. Then `iam keys retire-db-context -id <old>`: contexts the old key signed stay valid for ten minutes, and the last active key cannot be retired. |
| Report context | `iam keys rotate -dir DIR -kind report-context` | `iam keys register -dir DIR`, reload `risk/secrets` and roll out the risk service. Then `iam keys retire-db-context -id <old>`: report jobs started under the old key finish within its ten minutes; the last active report key cannot be retired. |

- **Removing old keys:** delete the old public `<kid>.pem` files from the store after the tokens they signed have expired (at most the JWT and ticket lifetimes). With OpenBao, a pod restart drops them from `/keys`.
- **Peppers do not rotate.** A new session pepper ends every session; a new token pepper invalidates every service-account secret. Replace them only after a compromise, and then expect that effect.

## Evidence

The CI job `deployment-modes` runs, per mode:
- `TestDeploymentModeMatrix`: keys from `iam keys init` registered and verifying; rotation; IdP metadata by URL refused only when air-gapped; break-glass SecOps alerts only in SaaS.
- `TestDeployManifests`: each mode's manifests deliver exactly this layout.
- In self-hosted mode, `scripts/openbao-e2e.sh`: a live OpenBao, the agent templates rendering the keys, `iam keys check`, least-privilege policies and an in-place rotation.
