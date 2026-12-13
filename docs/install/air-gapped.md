# Air-gapped installation

An air-gapped installation has no connection to the internet or to the vendor, at install or ever after. Everything it needs is in the air-gap package: the images, the chart, the tools, the reference content, this documentation and the release notes. Nothing in the package names a URL it needs.

## 1. Bring the package across

Outside the boundary, download `fair-<version>-airgap.tar` and its signatures (`.sig`, `.sigstore.json`). Obtain the release public key separately and check its fingerprint ([verifying a release](../security/verify.md)). Carry the tarball, its signatures and the key across by your media transfer procedure.

Inside, unpack and verify:

```sh
tar -xf fair-<version>-airgap.tar
fair-<version>-airgap/tools/fairctl-<version>-linux-amd64 verify -key release.pub fair-<version>-airgap
```

`fairctl verify` needs neither Zarf nor `cosign` and makes no network call. The package's layout is described in [the air-gap package format](../formats/fair-airgap-package-v1.md).

## 2. Load a private registry

Run a registry inside the boundary that the cluster's nodes pull from. Push the package's images to it with Zarf:

```sh
zarf package mirror-resources fair-<version>-airgap/zarf-package-fair-platform-amd64-<version>.tar.zst \
  --registry-url registry.internal.example
```

`fairctl registry load` will do the same without Zarf; it is not yet available in this build. Images keep their digests, and the chart names every image by digest, so the registry cannot substitute one.

## 3. Choose the dependencies

Every dependency can be bundled. If you bring one, it must be inside the boundary: the decisions file refuses public addresses in air-gapped mode. Typical air-gapped choices:
- PostgreSQL, NATS and the object store bundled, or your internal services;
- Kubernetes Secrets (with etcd encryption) or the bundled OpenBao as the key store; Shamir unseal shares to custodians on removable media;
- your internal SAML or OIDC identity provider, or the bundled Keycloak.

## 4. Decisions for air-gapped mode

```yaml
mode: air-gapped
hosts:
  internal_cidrs: [10.0.0.0/8]
registry: registry.internal.example/fair
```

`hosts.internal_cidrs` is required: the installation's internal networks, private IPv4 ranges only. The chart narrows the notify service's mail and webhook egress and the integrate service's connector egress to them, so the platform cannot reach outside.

## 5. Preflight and install

Run the preflight and the install as in [installing with fairctl](installing.md). In air-gapped mode the preflight adds [`no_egress`](preflight-checks.md#no_egress): no platform namespace may allow egress beyond the cluster and the brought dependencies, no workload may carry proxy settings, and during the install a probe pod checks that it cannot connect out.

## 6. After the install

- Notifications by email need a mail relay inside the boundary; webhooks may only reach internal addresses.
- Forward the audit trail to a SIEM inside the boundary (syslog or OTLP over TLS).
- Licences are files: install a renewed licence with `fairctl license install` or on the Posture page ([licensing](licensing.md)). No licence check ever leaves the installation.
- Each release's package holds the release notes of every release you can upgrade from ([upgrades](upgrade.md)).
- Backups go to a destination inside the boundary or to removable media ([backup and restore](backup-restore.md)).
