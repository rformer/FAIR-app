# PostgreSQL

The platform keeps all its data in one PostgreSQL 16 (or later) database. Every application role is subject to row-level security; none is a superuser or has `BYPASSRLS`.

## Bundled

```yaml
dependencies:
  postgres:
    bundled: true
```

The chart runs a three-instance CloudNativePG cluster `fair-db` in the namespace `fair-data`, from the release's PostgreSQL image: OpenSSL's FIPS provider is the default provider, TLS 1.2 or later only, and `pg_hba` refuses connections without TLS. The CloudNativePG operator runs namespace-scoped in `fair-data`: it holds rights in that namespace only. `fairctl` installs its CustomResourceDefinitions and its cluster-scoped read objects before the chart, and the release manifest lists them.

The database volume is sized from the audit storage quota: the quota plus 20 GiB ([sizing](../sizing.md)). Put it on an encrypted storage class.

Backups of the bundled database (continuous WAL archiving and base backups, encrypted under your backup key) come with `fairctl backup`, which is not yet available in this build ([backup and restore](../backup-restore.md)).

## Brought

```yaml
dependencies:
  postgres:
    host: db.example.com
    port: 5432
    database: fair
    admin_user: fair_admin
    admin_password_file: secrets/postgres-admin-password
    ca_file: certs/postgres-ca.pem
```

Requirements, each checked by the preflight:

| Requirement | Check |
|---|---|
| PostgreSQL 16 or later | [`postgres_version`](../preflight-checks.md#postgres_version) |
| TLS only: `ssl = on`, `ssl_min_protocol_version = 'TLSv1.2'`, ECDHE AES-GCM suites, a certificate from the CA you name, valid for the host for more than 30 days; `hostnossl … reject` in `pg_hba.conf` | [`postgres_tls`](../preflight-checks.md#postgres_tls) (plaintext or TLS below 1.2 is on the hard floor) |
| Cryptography in FIPS mode: OpenSSL with a validated FIPS provider as the default. The preflight shows it by `md5()` being refused. A managed service that cannot show it may be attested (`attestations.postgres_fips`) | [`postgres_fips`](../preflight-checks.md#postgres_fips) (on the hard floor under FedRAMP- and CMMC-derived profiles) |
| An administrative role with `CREATEROLE`, used only to create the platform's roles | [`postgres_roles`](../preflight-checks.md#postgres_roles) |

`fairctl install` creates the platform's roles with SCRAM-SHA-256 verifiers (it never sends a password in clear to the server), each `NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`, and runs the migrations as the migration role. The roles' passwords go only to the key store. After the install the administrative connection is not used again; you may rotate or disable that role.

Back up a brought database with point-in-time recovery to your own procedures; the restore procedure records the point in time and verifies the restored database the same way ([backup and restore](../backup-restore.md)).
