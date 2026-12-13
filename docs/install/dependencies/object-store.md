# Object store

The platform writes three kinds of object to an S3-compatible store:
- the **audit store**: archived audit segments and evidence exports, locked with Object Lock in compliance mode until their retention ends;
- the **WORM copy**: the audit trail's signed checkpoints, written once, also under Object Lock (required in SaaS; recommended everywhere);
- the **report store**: generated reports, versioned.

## Bundled

```yaml
dependencies:
  object_store:
    bundled: true
    audit_bucket: fair-audit
    report_bucket: fair-reports
    worm_bucket: fair-audit-worm
```

The chart runs versitygw, rebuilt from source with the Go FIPS module, in the namespace `fair-objects`: one replica, with versioning and Object Lock, TLS 1.2 or later, on a 100 GiB volume. `fairctl` creates the buckets and one account per service, each limited to its own bucket; the root credential goes to no service.

Know its limits before you choose it (ADR-020):
- **Software WORM only.** versitygw enforces the lock, not the hardware. Someone with access to the volume or the node can alter the files beneath it. The audit trail's checkpoints are signed and their copies verified, so such tampering is detected, not prevented.
- **One replica.** It is not highly available; backups that keep retention and legal holds make it durable.

If you need hardware-enforced WORM or high availability, bring your own store.

## Brought

```yaml
dependencies:
  object_store:
    endpoint: https://s3.example.com
    region: us-east-1
    audit_bucket: fair-audit
    report_bucket: fair-reports
    worm_bucket: fair-audit-worm
    access_key_file: secrets/s3-access-key
    secret_key_file: secrets/s3-secret-key
    ca_file: certs/s3-ca.pem
    create_buckets: false
```

Requirements, each checked by the preflight:

| Requirement | Check |
|---|---|
| The audit bucket created with versioning and Object Lock (Object Lock can only be enabled when a bucket is created); TLS 1.2 or later | [`audit_store`](../preflight-checks.md#audit_store) (no Object Lock, plaintext or TLS below 1.2 is on the hard floor) |
| The report bucket versioned | [`report_store`](../preflight-checks.md#report_store) |
| A WORM bucket for checkpoint copies, with Object Lock, where required | [`worm_copy`](../preflight-checks.md#worm_copy) |
| Credentials that can read the buckets' configuration and write objects | the same checks |

With `create_buckets: true`, `fairctl` creates missing buckets with the right settings; the preflight then reports them "not assessed" until they exist. Amazon S3 and other stores that implement S3 Object Lock in compliance mode work. Stores without Object Lock cannot hold the audit store.

Size the audit store for the archived trail over its total retention ([sizing](../sizing.md)).
