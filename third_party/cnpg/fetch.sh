#!/usr/bin/env bash
# Fetches the CloudNativePG release manifest pinned below (F-014 T-18b),
# checks its SHA-256, and writes crds.yaml (its CustomResourceDefinition
# documents, in order, unchanged) and LICENSE. Re-run only to change the pin,
# together with the operator image in deploy/bundled/postgres/operator.yaml,
# deploy/third-party-images.json and deploy/bundled/sources.json; then
# update MANIFEST.json's digests (TestCNPGPin checks them).
set -euo pipefail
cd "$(dirname "$0")"

RELEASE=v1.30.2
SHA256=ea4cc355b394e10661d30c6b409cefb19029dd973bccb76b1ed8c789985bc68c
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
curl -sSfL -o "$W/cnpg.yaml" "https://github.com/cloudnative-pg/cloudnative-pg/releases/download/$RELEASE/cnpg-${RELEASE#v}.yaml"
echo "$SHA256  $W/cnpg.yaml" | sha256sum -c -
curl -sSfL -o LICENSE "https://raw.githubusercontent.com/cloudnative-pg/cloudnative-pg/$RELEASE/LICENSE"
awk 'BEGIN { RS = "\n---\n"; ORS = "" }
  /(^|\n)kind: CustomResourceDefinition[ \t]*(\n|$)/ { sub(/^\n+/, ""); sub(/\n+$/, ""); if (n++) print "\n---\n"; print }
  END { print "\n" }' "$W/cnpg.yaml" > crds.yaml
sha256sum crds.yaml LICENSE
