# Installing with fairctl

`fairctl` is the installer. It verifies the release, checks the cluster, generates every credential, provisions the dependencies, installs the `fair-platform` Helm chart and records the installation. This guide covers a self-hosted or air-gapped install from the air-gap package. Read your [distribution's guide](README.md#distributions) and the [dependency guides](README.md#dependencies) first.

## Before you start

You need:
- a Kubernetes cluster your distribution's guide describes, with a kubeconfig whose user may create namespaces, cluster-scoped read objects for the bundled PostgreSQL operator, and the platform's objects;
- the release package `fair-<version>-airgap/` unpacked, and the release public key obtained apart from it ([verifying a release](../security/verify.md));
- the licence file the vendor issued for this installation ([licensing](licensing.md));
- a private registry the cluster pulls from;
- for each brought dependency, its endpoint, CA certificate and credential files;
- your identity provider's metadata (SAML) or client registration (OIDC), or the decision to use the bundled Keycloak;
- the first Platform Admin's email and identity provider subject.

`fairctl` for your platform is in the package's `tools/` directory: `fairctl-<version>-<os>-<arch>`. It is built with the Go FIPS 140 module.

## 1. Verify the package

```sh
fairctl verify -key release.pub fair-<version>-airgap
```

The command checks the release manifest, `SHA256SUMS`, the package manifest and every image's signature and attestations, offline. Exit code 0 means verified. `fairctl install` and `fairctl preflight` verify the package again before they do anything.

## 2. Put the images in your registry

The images are in the package's Zarf package, by digest. In this build, `fairctl registry load` is not yet available; use Zarf to push them:

```sh
zarf package mirror-resources fair-<version>-airgap/zarf-package-fair-platform-amd64-<version>.tar.zst \
  --registry-url registry.example.com
```

Give Zarf the registry's push credentials as its documentation describes; keep them out of shell history.

Name the registry in the decisions file (`registry`). The chart names every image by its signed digest, so the registry cannot substitute another image. See [air-gapped installation](air-gapped.md) for a registry inside the boundary.

## 3. Write the decisions file

Every install-time decision is in one YAML file, [fair.install-decisions.v1](../formats/fair-install-decisions-v1.md): the deployment mode and posture profile, the currency, the licence file, the identity provider and first admin, scanner access, node FIPS evidence, attestations, break-glass, overrides, sizes, hosts, the registry, the key store, TLS, and each dependency (bundled, or brought with its endpoint and credential files).

The file holds no secrets. Give every credential as the path of a file that holds it (`*_file` fields). A value that looks secret anywhere refuses the whole file before anything runs. Keep the credential files readable by you only (mode 0600); the preflight's `keystore_access` check refuses files open to other users.

Decisions are recorded at install and never replaced. A resumed install accepts the same value and refuses a different one.

### Scanner access

The posture scanner reads the cluster to report drift on the Posture page. `scanner.access: grant` needs `manifest_sha256`, the SHA-256 of the permission manifest you reviewed (`deploy/k8s/permission-manifest.json` in the release). With `decline`, the deployment checks show "Not assessed".

### Node FIPS evidence

`node_fips.evidence: probe` deploys `fips-probe`, which reads each node's kernel FIPS flag read-only. `attest` records your reason instead and labels the nodes; the reason is recorded "attested, not verified".

## 4. Run the preflight

```sh
fairctl preflight -decisions decisions.yaml -package fair-<version>-airgap -key release.pub
```

The preflight is read-only: it reads the cluster with list and get requests, opens read-only sessions to the brought dependencies, and creates nothing. It runs every check of the [preflight checks reference](preflight-checks.md) over the cluster as it will be once the release is applied, and reports each failure with its check, subject, what was found, the controls and the remediation. Run it as often as you like; a security team can run it alone to review a cluster.

Results:
- **passed**: nothing to do;
- **failed, hard floor**: refuses the install in every mode, with no override (for example plaintext or TLS below 1.2 on a platform connection, an audit bucket without Object Lock, a database role that bypasses row-level security, node FIPS failing under a FedRAMP- or CMMC-derived profile);
- **failed**: refuses unless you override it (below);
- **not assessed**: what the release itself creates (its endpoints, bundled dependencies) cannot be checked before install; shown, never passed. The chart's in-cluster hook and the first drift run assess them.

Exit codes: 0 passed, 1 refused, 2 usage, 4 unreachable. `-output json` prints the report ([fair.preflight-report.v1](../formats/fair-preflight-report-v1.md)).

## Overrides

A failed finding above the hard floor passes only with an override naming its check, its subject and a reason, on the command line or in the decisions file:

```sh
fairctl install … -override network_plugin:cluster/network-plugin="Calico enforcement confirmed by the platform team; CHG-1234"
```

Each override becomes a deployment exception: high severity, owned by the installer, expiring after the profile's `exception.max_duration`, listed in the POA&M export and on the Posture page. Renewing one needs two people (one requests, another holder of `settings.approve` approves). When it expires, the scanner re-checks the finding; a finding that still fails opens a high drift finding, and an upgrade refuses while an expired exception still fails. SaaS installations take no overrides.

## 5. Install

```sh
fairctl install -package fair-<version>-airgap -key release.pub -decisions decisions.yaml
```

The install runs ten steps, each recorded in the install log `fair-install.log` (JSON lines, no secrets; [format](../formats/fair-install-log-v1.md)) and in the ConfigMap `fair-install` in `fair-platform` (step names and states only):

| Step | What it does |
|---|---|
| 1 `verify` | Verifies the package with the key you give |
| 2 `decisions` | Reads and checks the decisions file; verifies the licence against the mode |
| 3 `preflight` | Runs the preflight and applies your overrides |
| 4 `credentials` | Generates every key and password with the FIPS module and loads them into the key store; with the bundled OpenBao, initializes and unseals it |
| 5 `database` | Creates the platform's database roles (SCRAM-SHA-256), runs the release's migrations, records the installation from the licence, the deployment mode, the MAC key and the posture seed |
| 6 `provision` | Creates the buckets (Object Lock for the audit store and WORM copy, versioning for the report store) and the JetStream streams |
| 7 `chart` | Installs the `fair-platform` chart; its hooks run the in-cluster preflight and the migrations (which find nothing to do) |
| 8 `record` | Records the currency, the first identity provider and Platform Admin, scanner consent, attestations, break-glass, the decisions, the preflight runs and deployment exceptions |
| 9 `events` | Submits the install log's events to the audit trail with their original times |
| 10 `report` | Writes the install report and opens the installation |

Generated credentials are written only to the key store. They never appear in output, Helm values or release records, ConfigMaps, the report or the log.

### Resuming

If an install stops (exit code 3, or a failed step), fix the cause and run the same command with `-resume`. It continues from the first step not done. Nothing is generated twice: existing key store entries are kept, and recorded decisions must stay the same.

### Removing an unfinished install

`fairctl install remove -decisions decisions.yaml` removes what the recorded steps created, in reverse order, while the installation is not yet open. In this build it does not yet remove what steps 4 to 7 created (key store entries, database roles, buckets, streams and the Helm release): delete those by hand before installing again with a fresh log, or resume instead.

## After the install

- **Install report.** `fair-install-report.txt` and `fair-install-report.json` beside the install log ([format](../formats/fair-install-report-v1.md)): the release, the package digest, every decision and attestation (marked "attested, not verified"), every preflight result and override, what was provisioned, and timings. Platform Admins see it on the Posture page.
- **Break-glass codes.** If you enabled break-glass, each holder's one-time enrollment code is a file, mode 0600, in `fair-breakglass-codes/` beside the install log. Hand each code to its holder and delete the file ([break-glass](breakglass.md)).
- **OpenBao unseal shares.** With the bundled OpenBao and Shamir unsealing, each custodian file holds one share. Move them to their custodians ([keys](keys.md)).
- **Sign in.** The first Platform Admin signs in through the identity provider you named. Nobody else has access until they grant it.
- **Licence.** The Posture page shows the licence's state and dates. Install a renewed licence with `fairctl license install` or on the Posture page ([licensing](licensing.md)).
- **Posture.** The drift scanner's first run assesses what the preflight could not. Review its findings on the Posture page.
- **Backups.** Plan backups before you rely on the installation ([backup and restore](backup-restore.md)).

## Installing with Helm alone

The chart is also published as `oci://ghcr.io/rformer/charts/fair-platform:<version>` and is in the package as `chart/fair-platform-<version>.tgz`. A bare `helm install` runs the same in-cluster preflight as a pre-install hook, so it also refuses an insecure cluster. It does not generate credentials, bootstrap the database or record the installation: the services refuse to start without them. Use `fairctl`.
