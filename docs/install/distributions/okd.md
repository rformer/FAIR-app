# OKD and OpenShift Local

OKD and OpenShift Local are supported with bundled and brought dependencies and are verified by recorded runs for each minor release, not by every CI run. The preflight recognizes them by the nodes' `node.openshift.io/os_id` label.

Everything in the [OpenShift guide](openshift.md) applies. In addition:
- OpenShift Local is a single-node development cluster. Use it to evaluate the platform, not for production data: one node gives no availability, and its FIPS mode depends on the host it runs on.
- OKD's Fedora CoreOS or CentOS Stream CoreOS nodes run in FIPS mode only when installed with `fips: true`; check the kernel flag on each node before relying on `fips-probe`.
