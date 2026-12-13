# FAIR Risk Platform documentation

This documentation is versioned with the release it ships in. The air-gap package holds it as a static site in `docs/`: open `docs/index.html` in a browser. It needs no network connection and runs no scripts.

## Installing and running the platform

- [Installation](install/README.md): what to read first, the install with `fairctl`, the guides per Kubernetes distribution and per dependency, air-gapped installation, sizing, hardening, licensing, upgrades, backup and restore, and uninstalling.
- [Preflight checks reference](install/preflight-checks.md): every check the installer runs, with its controls and remediation.
- [Verifying a release](security/verify.md): how to check a release's signatures before you install it.
- [IdP-outage recovery](operations/idp-outage-recovery.md): how to sign in when every identity provider is unavailable.
- [Operations](operations/): runbooks for alerts, audit verification and the vendor's SaaS procedures.

## Using the platform

- [Calibration](guides/calibration.md): calibrated estimates and the calibration exercises.
- [Simulation](guides/simulation.md): how the simulation engine computes risk and what its warnings mean.

## Reference

- [Formats](formats/): the files the platform and its tools read and write, with their JSON schemas.
- [Security](security/): release verification and the penetration test register.

The responsibility matrix (which controls the platform meets and which the customer meets, per deployment mode) and the OSCAL component definition are in the package's `compliance/` directory, beside this site.
