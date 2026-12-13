---
format: fair.install-run.v1
release: "<release>"
distribution: <distribution>
distribution_version: "the distribution's own version, e.g. EKS platform version, OKD 4.x build"
kubernetes: "1.36"
date: 2027-01-01
operator: "who ran it"
reviewer: "who reviewed this record (not the operator)"
package_sha256: "SHA-256 of the package's package-manifest.json (sha256sum)"
configurations:
  - { name: bundled, result: passed }
  - { name: brought, result: passed }
steps:
  verify: passed
  preflight: passed
  install: passed
  smoke: passed
  upgrade: not_available
  backup: not_available
  restore: not_available
  ac38: not_available
  uninstall: passed
timings:
  preflight_seconds: 0
  install_seconds: 0
result: passed
---
# Install run: release <release> on <distribution>

Copy this file to `<release>-<distribution>.md` (the release without its
leading `v`, e.g. `1.4.0-eks.md`), fill in the front matter and the sections
below, and have a second person review it. See [README.md](README.md) for
the procedure and every field.

## Environment
- Cluster: region or host, node count and sizes, node image, FIPS mode of
  the nodes (verified by the fips-probe, or attested and why).
- Network plugin and admission policy (signature verifier).
- Brought dependencies (for `brought`): PostgreSQL service and version, object
  store (Object Lock), key store, identity provider.
- Registry the package was loaded into (`fairctl registry load`).

## Steps
One subsection per step, with the commands as run, their exit codes, and
the start and end times. For a failed step, what failed and the issue
raised. For a `not_available` step, the command the release does not yet
have.

## Preflight findings and overrides
Every finding, and every override in the decisions file with its reason
(never on the hard floor).

## Timings
The preflight and the install, against the NFRs (preflight within 5
minutes; install within 60 minutes once the images are in the registry).

## Findings
Anything the run showed that needs a change: issue links.
