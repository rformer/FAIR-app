#!/usr/bin/env bash
# F-015 T-32: end-to-end tests of the Posture page against the real posture
# service and database.
#   1. builds the web UI (web/dist);
#   2. runs the UI harness (db/tests TestPostureUIHarness) in the DB test
#      container: it seeds a posture scenario and serves the UI and the real
#      Posture API on :8099 behind a test-only dev gateway;
#   3. runs Playwright (with axe WCAG 2.1 AA scans) on the host against it.
# F-005 T-13: the simulation engine runs too: its image (built here, so its
# validation suite runs), with no network, its socket in a volume shared with
# the harness (FAIR_UI_ENGINE_SOCKET).
# F-014 T-31: the offline documentation site (releasegen docs) is built into
# web/.docs-site, and web/e2e/docs.spec.ts runs axe over every page.
# Needs docker with the fairpg/fairnats containers on network fairtest and the
# fair-dbtest image (see README), node and npm. Run from the repository root.
# F-014 T-32: FAIR_UI_NETWORK, FAIR_UI_PG, FAIR_UI_NATS (the database and
# NATS containers), FAIR_UI_PORT (the host port) and FAIR_UI_NAME (the
# harness and engine containers' and volume's prefix) let a run use its own
# containers; arguments are passed to playwright test (e.g. one spec).
set -euo pipefail
export MSYS_NO_PATHCONV=1
ROOT=$(pwd)
HOSTPATH=$ROOT
if command -v cygpath >/dev/null; then HOSTPATH=$(cygpath -m "$ROOT"); fi

(cd web && npm ci --no-audit --no-fund >/dev/null && npm run build >/dev/null)
rm -rf web/.docs-site
docker run --rm -v "$HOSTPATH:/src" -v fair-gocache:/root/.cache -v fair-gomod:/go/pkg/mod -w /src -e GOFLAGS=-buildvcs=false \
  fair-dbtest go run ./cmd/releasegen docs -src docs -out web/.docs-site
rm -f web/.harness-stop
NETWORK=${FAIR_UI_NETWORK:-fairtest}
PG=${FAIR_UI_PG:-fairpg}
NATS=${FAIR_UI_NATS:-fairnats}
PORT=${FAIR_UI_PORT:-8099}
NAME=${FAIR_UI_NAME:-fair-ui}
export FAIR_UI_URL="${FAIR_UI_URL:-http://localhost:$PORT}"
docker start "$PG" "$NATS" >/dev/null
docker rm -f "$NAME-harness" "$NAME-engine" >/dev/null 2>&1 || true
docker build -q --target engine -t fair-engine:ui . >/dev/null
docker volume rm "$NAME-engine" >/dev/null 2>&1 || true
docker volume create "$NAME-engine" >/dev/null
docker run --rm -v "$NAME-engine:/v" --entrypoint /bin/chown fair-dbtest 65532:65532 /v
docker run -d --name "$NAME-engine" --network none --read-only --cap-drop ALL -v "$NAME-engine:/run/engine" \
  fair-engine:ui serve --socket /run/engine/engine.sock --workers 2 >/dev/null
docker run -d --name "$NAME-harness" --network "$NETWORK" -p "${FAIR_UI_BIND:-127.0.0.1}:$PORT:8099" \
  -v "$HOSTPATH:/src" -v fair-gocache:/root/.cache -v fair-gomod:/go/pkg/mod -v "$NAME-engine:/run/engine" -w /src \
  -e PGHOST="$PG" -e PGUSER=postgres -e PGPASSWORD=pgtest -e FAIR_TEST_PG=1 -e FAIR_UI_HARNESS=1 -e GOFLAGS=-buildvcs=false \
  -e FAIR_UI_ENGINE_SOCKET=/run/engine/engine.sock -e FAIR_UI_ORIGIN="$FAIR_UI_URL" \
  -e FAIR_UI_HARNESS_MINUTES="${FAIR_UI_HARNESS_MINUTES:-}" \
  -e FAIR_UI_DEMO_TLS="${FAIR_UI_DEMO_TLS:-}" -e FAIR_UI_DEMO_HOSTS="${FAIR_UI_DEMO_HOSTS:-}" -e FAIR_UI_DEMO_CODE="${FAIR_UI_DEMO_CODE:-}" \
  fair-dbtest go test -count=1 -timeout "$(( ${FAIR_UI_HARNESS_MINUTES:-20} + 10 ))m" -v -run '^TestPostureUIHarness$' ./db/tests/ >/dev/null
cleanup() {
  touch "$ROOT/web/.harness-stop"
  docker wait "$NAME-harness" >/dev/null 2>&1 || true
  docker logs "$NAME-harness" 2>&1 | grep -E "FAIL|panic|scenario seeded|run seeded|ui_harness_test" || true
  docker rm -f "$NAME-harness" "$NAME-engine" >/dev/null 2>&1 || true
  docker volume rm "$NAME-engine" >/dev/null 2>&1 || true
  rm -f "$ROOT/web/.harness-license.json"
}
trap cleanup EXIT

for _ in $(seq 1 150); do
  if curl -fsSk "$FAIR_UI_URL/dev/ready" >/dev/null 2>&1; then break; fi
  if [ "$(docker inspect -f '{{.State.Running}}' "$NAME-harness" 2>/dev/null)" != true ]; then
    docker logs "$NAME-harness" 2>&1 | tail -30
    echo "the UI harness stopped"; exit 1
  fi
  sleep 2
done
curl -fsSk "$FAIR_UI_URL/dev/ready" >/dev/null

# scripts/demo.sh: leave the harness running for a person to use, not Playwright.
if [ "${FAIR_UI_DEMO:-}" = 1 ]; then
  echo
  echo "FAIR demo is running: $FAIR_UI_URL/dev/  (sign in as a seeded user)"
  if [ -n "${FAIR_UI_DEMO_CODE:-}" ]; then echo "Access code: $FAIR_UI_DEMO_CODE   (give it only to the people who should try it)"; fi
  echo "Test data and a stand-in sign-in; not the installer. Press Ctrl-C to stop."
  docker wait "$NAME-harness" >/dev/null || true
  exit 0
fi

cd web
npx playwright install chromium >/dev/null
npx playwright test "$@"
