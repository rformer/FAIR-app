# NATS JetStream

The services use NATS JetStream for change notices between them: scope and session changes, setting changes, licence changes and the installation's state. It holds no record of its own: the database is the system of record, and every message can be recomputed from it.

## Bundled

```yaml
dependencies:
  nats:
    bundled: true
```

The chart runs three NATS servers in `fair-platform`, built from source with the Go FIPS module, with TLS required and JetStream on, each with a 10 GiB volume. `fairctl` generates their certificates and the services' credentials into the key store.

## Brought

```yaml
dependencies:
  nats:
    url: tls://nats.example.com:4222
    ca_file: certs/nats-ca.pem
    credentials_file: secrets/fair.creds
```

Requirements, checked by [`nats_tls`](../preflight-checks.md#nats_tls):
- TLS required on the client port (a `tls { … }` block without `allow_non_tls`), TLS 1.2 or later, and a certificate from the CA you name. Plaintext or TLS below 1.2 is on the hard floor.
- JetStream enabled for the account the credentials belong to, with room for the platform's streams.

`fairctl install` creates the streams the release lists (the ConfigMap `fair-nats-streams`) in step 6. JetStream is not backed up: a restore creates the streams again.
