#!/usr/bin/env bash
# A local demo for a person to try: the UI harness (the real gateway,
# services, database and simulation engine over seeded sample data) left
# running, with a page at http://localhost:8099/dev/ to sign in as any seeded
# user. It is the test harness, not the installer: sign-in is a stand-in and
# the data is sample data that is thrown away. Needs what scripts/ui-e2e.sh
# needs (docker with the fairpg and fairnats containers, the fair-dbtest image,
# node). Run from the repository root; Ctrl-C stops it.
#   FAIR_UI_PORT=8099             the host port
#   FAIR_UI_HARNESS_MINUTES=480   how long it serves before stopping itself
set -euo pipefail
export FAIR_UI_DEMO=1
export FAIR_UI_NAME=${FAIR_UI_NAME:-fair-demo}
export FAIR_UI_HARNESS_MINUTES=${FAIR_UI_HARNESS_MINUTES:-480}
exec scripts/ui-e2e.sh
