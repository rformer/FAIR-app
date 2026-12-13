#!/usr/bin/env bash
# F-014 T-34 (OQ16; F-014 design §3.18; F-012 design §3.6 amended): issues
# a SaaS instance's licence from its terms, infra/instances/<name>.license.json
# (fair.saas-license-terms.v1, docs/formats/fair-saas-license-terms-v1.md):
# mode saas, the instance's installation identifier (`releasegen license
# saas-id`), valid from now to the contract term's end. The licence is not
# secret; the signing key never leaves KMS.
#
#   scripts/license-issue.sh issue NAME OUTDIR
#       the licence key in KMS (FAIR_LICENSE_KMS_KEY, AWS_REGION; the
#       credentials of fair-license-signer from the workflow's OIDC token,
#       .github/workflows/license-issue.yml in the environment "licensing"):
#       license saas, sign -any -kms, public -kms, license file, then
#       license verify with the release's embedded licence keys, as the
#       platform verifies it. Writes OUTDIR/NAME.license.json.
#   scripts/license-issue.sh -dry-run [OUTDIR]
#       the onboarding dry run (no AWS): the example instance's terms with
#       a term ending a year from now, signed by a throwaway P-256 test key
#       made here, verified with that key for the example's installation in
#       the mode saas, and refused for another instance and another mode.
#       CI runs it (infra-instances.yml check, ci.yml infra-drift).
# Needs Go and (dry run) openssl.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"
export GOFIPS140="${GOFIPS140:-v1.0.0}"

usage() { echo "usage: $0 issue NAME OUTDIR | -dry-run [OUTDIR]" >&2; exit 1; }
[ $# -ge 1 ] || usage

W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
go build -o "$W/releasegen" ./cmd/releasegen
RG="$W/releasegen"

case "$1" in
  -dry-run)
    [ $# -le 2 ] || usage
    OUT="${2:-$W/out}"
    mkdir -p "$OUT"
    NAME=example
    end="$(date -u -d '+1 year' +%Y-%m-%dT%H:%M:%SZ)"
    sed -E -e 's/("not_after": *)"[^"]*"/\1"'"$end"'"/' -e 's/("updates_until": *)"[^"]*"/\1"'"${end:0:10}"'"/' \
      infra/instances/examples/example.license.json > "$W/terms.json"
    "$RG" license saas -terms "$W/terms.json" -check
    "$RG" license saas -terms "$W/terms.json" -out "$W/license"
    # The throwaway test key, made here and removed with $W.
    openssl ecparam -name prime256v1 -genkey -noout -out "$W/test.key" 2>/dev/null
    chmod 0600 "$W/test.key"
    openssl ec -in "$W/test.key" -pubout -out "$W/test.pub" 2>/dev/null
    "$RG" sign -any -key "$W/test.key" -in "$W/license"
    "$RG" license file -in "$W/license" -pub "$W/test.pub" -out "$OUT/$NAME.license.json"
    echo '{"format": "fair.license-keys.v1", "keys": []}' > "$W/keys.json"
    "$RG" license key -pub "$W/test.pub" -issued-until "$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)" -keys "$W/keys.json" 2>/dev/null
    inst="$("$RG" license saas-id -instance "$NAME")"
    "$RG" license verify -in "$OUT/$NAME.license.json" -mode saas -installation "$inst" -keys "$W/keys.json"
    other="$("$RG" license saas-id -instance example2)"
    if "$RG" license verify -in "$OUT/$NAME.license.json" -mode saas -installation "$other" -keys "$W/keys.json" 2>/dev/null; then
      echo "license-issue: the example's licence verified for another instance" >&2; exit 1
    fi
    if "$RG" license verify -in "$OUT/$NAME.license.json" -mode self-hosted -installation "$inst" -keys "$W/keys.json" 2>/dev/null; then
      echo "license-issue: the example's licence verified for self-hosted" >&2; exit 1
    fi
    echo "license-issue: dry run passed: a test-key licence for $NAME (installation $inst), refused for another instance and mode"
    ;;
  issue)
    [ $# -eq 3 ] || usage
    NAME="$2" OUT="$3"
    [[ "$NAME" =~ ^[a-z][a-z0-9-]{1,19}[a-z0-9]$ ]] || { echo "license-issue: $NAME is not an instance id" >&2; exit 1; }
    TERMS="infra/instances/$NAME.license.json"
    [ -f "$TERMS" ] || { echo "license-issue: $TERMS is missing: the instance's licence terms" >&2; exit 1; }
    : "${FAIR_LICENSE_KMS_KEY:?FAIR_LICENSE_KMS_KEY (alias/fair-license) is required}"
    : "${AWS_REGION:?AWS_REGION is required}"
    mkdir -p "$OUT"
    "$RG" license saas -terms "$TERMS" -out "$W/license"
    "$RG" sign -any -kms "$FAIR_LICENSE_KMS_KEY" -region "$AWS_REGION" -in "$W/license"
    "$RG" public -kms "$FAIR_LICENSE_KMS_KEY" -region "$AWS_REGION" -out "$W/license.pub"
    "$RG" license file -in "$W/license" -pub "$W/license.pub" -out "$OUT/$NAME.license.json"
    # As the platform verifies it: with the release's embedded licence keys.
    "$RG" license verify -in "$OUT/$NAME.license.json" -mode saas -installation "$("$RG" license saas-id -instance "$NAME")"
    ;;
  *) usage ;;
esac
