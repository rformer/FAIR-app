#!/usr/bin/env bash
# A local demo for a person to try: the UI harness (the real gateway,
# services, database and simulation engine over seeded sample data) left
# running, with a page at /dev/ to sign in as any seeded user. It is the test
# harness, not the installer: sign-in is a stand-in and the data is sample
# data that is thrown away. Needs what scripts/ui-e2e.sh needs (docker with
# the fairpg and fairnats containers, the fair-dbtest image, node). Run from
# the repository root; Ctrl-C stops it.
#
#   scripts/demo.sh            this computer only: http://localhost:8099/dev/
#   scripts/demo.sh lan [IP]   also on the local network, as https://IP:8099/dev/
#                              (IP is found for you); see below
#
#   FAIR_UI_PORT=8099             the host port
#   FAIR_UI_HARNESS_MINUTES=480   how long it serves before stopping itself
#
# lan mode: /dev/as/{user} signs anyone in without a password, so it makes a
# random access code for the run that every /dev/ page asks for (printed here;
# give it only to the people who should try the demo), serves https with a
# certificate made for the run (browsers warn once), and listens on every
# network interface. Docker Desktop's own inbound rule often lets the port in
# already (try it from another device first). If Windows blocks it, an
# administrator can allow it for the network type shown by Get-NetConnectionProfile
# (private, or public for a network Windows has not marked private):
#   netsh advfirewall firewall add rule name="FAIR demo" dir=in action=allow protocol=TCP localport=8099 profile=private
# and remove it afterwards:  netsh advfirewall firewall delete rule name="FAIR demo"
set -euo pipefail
export FAIR_UI_DEMO=1
export FAIR_UI_NAME=${FAIR_UI_NAME:-fair-demo}
export FAIR_UI_HARNESS_MINUTES=${FAIR_UI_HARNESS_MINUTES:-480}
if [ "${1:-}" = lan ]; then
  IP=${2:-}
  if [ -z "$IP" ] && command -v powershell.exe >/dev/null; then
    IP=$(powershell.exe -NoProfile -Command "(Get-NetIPConfiguration | Where-Object { \$_.IPv4DefaultGateway -ne \$null -and \$_.NetAdapter.Status -eq 'Up' } | Select-Object -First 1).IPv4Address.IPAddress" | tr -d '\r')
  fi
  if ! [[ "$IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "could not find this computer's network address; run: scripts/demo.sh lan <address>" >&2
    exit 1
  fi
  PORT=${FAIR_UI_PORT:-8099}
  export FAIR_UI_BIND=0.0.0.0
  export FAIR_UI_DEMO_TLS=1
  export FAIR_UI_DEMO_HOSTS=$IP
  export FAIR_UI_URL="https://$IP:$PORT"
  FAIR_UI_DEMO_CODE=$(head -c 5 /dev/urandom | od -An -tx1 | tr -d ' \n')
  export FAIR_UI_DEMO_CODE
fi
exec scripts/ui-e2e.sh
