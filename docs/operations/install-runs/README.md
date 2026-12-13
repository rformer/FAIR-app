# Recorded install runs

F-014 T-33 (F-014-AC-06; design §3.17, OQ14, D-OQ7). The install matrix
(`.github/workflows/install-matrix.yml`) installs every release in CI on
kind (the three newest Kubernetes minors of `deploy/platforms.json`; bundled
and brought dependencies; connected and with no egress), on RKE2 and on
MicroShift. The distributions `deploy/platforms.json` marks
`"verification": "recorded"` are installed by hand before each minor
release, and each run is recorded here:

| Distribution | `platforms.json` name | Configurations |
|---|---|---|
| OKD or OpenShift Local (Red Hat OpenShift's restricted-v2 SCC, arbitrary user IDs) | `okd` | bundled, brought |
| Amazon EKS | `eks` | bundled, brought |
| Azure Kubernetes Service | `aks` | bundled, brought |
| Google Kubernetes Engine | `gke` | bundled, brought |

**The release gate requires them for a `.0` release.** `profilegen
release-check` (`internal/installruns`) refuses an `X.Y.0` release (no
pre-release suffix) unless this directory holds, for every recorded
distribution, a file `<release>-<distribution>.md` (the release without its
leading `v`) whose record passed. Patch releases and pre-releases (the
`v0.0.0-test` dry run included) need none.

## Procedure
1. Take the release candidate's air-gap package (`fair-<release>-airgap/`)
   and the pinned release key. Note the SHA-256 of its
   `package-manifest.json`.
2. Prepare the cluster as the distribution's install guide says
   (`docs/install/`), with a Kubernetes minor the release tests
   (`platforms.json` `kubernetes.tested`), FIPS-enabled nodes where the
   profile needs them, and, for `brought`, the dependencies the guide lists.
3. For each configuration: `fairctl verify`, `fairctl registry load`,
   `fairctl preflight` (timed), `fairctl install` (timed from the images being
   in the registry), the smoke requests (sign in through the IdP, open the
   Posture page, create a scenario and run an analysis), then, where the
   release has them, `fairctl upgrade` from the previous release's package,
   `fairctl backup run`, `fairctl restore` onto a new cluster and the AC-38
   checks, and `fairctl uninstall`. A step the release does not have yet is
   `not_available`; `verify`, `preflight`, `install` and `smoke` must pass.
4. Copy [TEMPLATE.md](TEMPLATE.md) to `<release>-<distribution>.md`, fill it
   in, and have someone else review it (`reviewer`; never the operator).
5. Commit it in a pull request before tagging the release.

## Format `fair.install-run.v1`
The file's YAML front matter (between `---` lines; unknown fields refused),
then free Markdown.

| Field | Meaning |
|---|---|
| `format` | `fair.install-run.v1` |
| `release` | the release (`1.4.0`, a leading `v` allowed) |
| `distribution` | the `platforms.json` name |
| `distribution_version` | the distribution's own version or build |
| `kubernetes` | the Kubernetes minor, one the release tests |
| `date` | `YYYY-MM-DD` |
| `operator`, `reviewer` | two different people |
| `package_sha256` | SHA-256 (hex) of the package's `package-manifest.json` |
| `configurations` | `name` and `result` each; every configuration `platforms.json` lists for the distribution, passed |
| `steps` | `verify`, `preflight`, `install`, `smoke`, `upgrade`, `backup`, `restore`, `ac38`, `uninstall`: `passed`, `failed` or `not_available` (not for the first four) |
| `timings` | `preflight_seconds` (at most 300), `install_seconds` (at most 3,600) |
| `result` | `passed` or `failed` |

## Runs
None yet. The first are due before release 0.1.0, itself a `.0` release.
