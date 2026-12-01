#!/usr/bin/env bash
# F-001 T-41 (design §10, self-hosted): the key delivery through OpenBao, live.
# F-014 T-18b (design §3.6): with the platform credentials too.
#
# Starts an OpenBao server (dev mode, on its own Docker network) and loads the
# installation's keys and platform credentials into it the way fairctl's
# credentials step does (F-014 T-17, T-18b: internal/credentials generates
# them in memory from the FIPS module and writes each key directory and each
# platform credential as one KV v2 entry, check-and-set 0; run as its
# TestOpenBaoLive), or, with KEYS_FROM=iam, the keys with `iam keys init` and
# `bao kv put` as docs/install/keys.md describes (and stand-in platform
# entries). Then it applies the policies in deploy/k8s/keys/openbao and
# renders every agent's template (deploy/k8s/keys/openbao/*.ctmpl, as the
# sidecars do: keys into /keys, platform credentials into /render/<volume>).
# Kubernetes auth (in a cluster: a JWT auth method fairctl configures) is
# replaced by AppRole, one role per policy; everything else is as deployed.
# Then checks:
#   - the rendered key directories pass `iam keys check` (complete,
#     consistent, not open to others) and hold exactly the files that were
#     loaded; the platform credentials rendered are exactly the loaded ones;
#   - every rendered file is 0640;
#   - each role reads only its own entries;
#   - after `iam keys rotate -kind jwt` and a reload, a new render holds the
#     new signing key and still passes.
# Every step runs in containers as uid 65532 (the services' user), so it runs
# the same on Linux and on Docker Desktop. Needs docker and go.
set -euo pipefail

IMAGE="${OPENBAO_IMAGE:-quay.io/openbao/openbao:2.2.0@sha256:19612d67a4a95d05a7b77c6ebc6c2ac5dac67a8712d8df2e4c31ad28bee7edaa}"
NET=fair-openbao-e2e
SERVER=fair-openbao-e2e
ROOT_TOKEN=e2e-root-token # dev server only; it exists for this run
REPO="$(cd "$(dirname "$0")/.." && pwd)"
W="$(mktemp -d)"
export MSYS_NO_PATHCONV=1

host() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else echo "$1"; fi; }
cleanup() {
  docker rm -f "$SERVER" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  # Files rendered as 65532: remove them from a container.
  docker run --rm -v "$(host "$W"):/w" --entrypoint sh "$IMAGE" -c 'rm -rf /w/*' >/dev/null 2>&1 || true
  rm -rf "$W"
}
trap cleanup EXIT
passed=0
ok() { passed=$((passed + 1)); echo "ok $passed - $*"; }
fail() { echo "FAIL - $*" >&2; exit 1; }

# run as the services' user with the work directory at /w and the OpenBao
# configuration at /etc/openbao.
as65532() {
  docker run --rm --network "$NET" --user 65532:65532 -e BAO_ADDR="http://$SERVER:8200" -e BAO_TOKEN="$ROOT_TOKEN" \
    -v "$(host "$W"):/w" -v "$(host "$REPO/deploy/k8s/keys/openbao"):/etc/openbao:ro" --entrypoint sh "$IMAGE" -c "$1"
}

OB="$REPO/deploy/k8s/keys/openbao"
# The agents (deploy/k8s/keys/openbao/<config>.hcl) and their roles.
AGENTS=""
for f in "$OB"/*.hcl; do
  case "$(basename "$f")" in policy-*) continue ;; esac
  c="$(basename "$f" .hcl)"
  r="$(sed -n 's/^ *role *= *"fair-\([a-z-]*\)".*/\1/p' "$f")"
  [ -n "$r" ] || fail "$c.hcl names no role"
  AGENTS="$AGENTS $c:$r"
done
ROLES="$(for f in "$OB"/policy-*.hcl; do basename "$f" .hcl | sed 's/^policy-//'; done | tr '\n' ' ')"
# volumes <config>: the platform volumes its template renders; pairs
# <config>: "<entry> <volume>" lines.
volumes() { grep -o 'printf "/render/[a-z-]*/' "$OB/$1.ctmpl" | sed 's|printf "/render/||; s|/$||' || true; }
pairs() { sed -n 's|.*secret "secret/data/fair/platform/\([a-z-]*\)".*printf "/render/\([a-z-]*\)/.*|\1 \2|p' "$OB/$1.ctmpl"; }
haskeys() { grep -q 'printf "/keys/' "$OB/$1.ctmpl"; }

KEYS_FROM="${KEYS_FROM:-installer}"
echo "# building iam and the installer's credentials test (linux, FIPS module)"
mkdir -p "$W/bin"
(cd "$REPO" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFIPS140=v1.0.0 go build -o "$(host "$W/bin/iam")" ./cmd/iam)
(cd "$REPO" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFIPS140=v1.0.0 go test -c -o "$(host "$W/bin/credentials.test")" ./internal/credentials)
chmod 0777 "$W"

docker network create "$NET" >/dev/null
docker run -d --name "$SERVER" --network "$NET" -e BAO_DEV_ROOT_TOKEN_ID="$ROOT_TOKEN" "$IMAGE" \
  server -dev -dev-listen-address=0.0.0.0:8200 >/dev/null
for _ in $(seq 1 30); do
  as65532 'bao status >/dev/null 2>&1' && break
  sleep 1
done
as65532 'bao status >/dev/null' || fail "OpenBao did not start"
ok "OpenBao server up"

load() { # load <service/dir>...: one KV entry per directory, a field per file
  for e in "$@"; do
    as65532 "set -e; args=''; for f in /w/src/$e/*; do args=\"\$args \$(basename \$f)=@\$f\"; done; bao kv put secret/fair/$e \$args >/dev/null"
  done
}
# Every service with keys and every directory iam keys init writes for them.
ENTRIES="audit/checkpoint audit/jwt engine-gate/tls gateway/jwt gateway/login-ticket gateway/secrets iam/jwt iam/login-ticket iam/secrets
  integrate/jwt integrate/secrets notify/jwt notify/webhook-secrets posture/jwt risk/engine-client risk/jwt risk/secrets"
JWT_ENTRIES="audit/jwt gateway/jwt iam/jwt integrate/jwt notify/jwt posture/jwt risk/jwt"
if [ "$KEYS_FROM" = iam ]; then
  # The manual steps (docs/install/keys.md), and a stand-in for each
  # platform credential the templates read.
  as65532 '/w/bin/iam keys init -dir /w/src' >/dev/null
  # shellcheck disable=SC2086
  load $ENTRIES
  for c in $AGENTS; do
    pairs "${c%%:*}"
  done | sort -u | while read -r entry _; do
    as65532 "mkdir -p /w/src/platform/$entry && printf 'stand-in for %s\n' $entry > /w/src/platform/$entry/value && bao kv put secret/fair/platform/$entry value=@/w/src/platform/$entry/value >/dev/null"
  done
  ok "iam keys init, loaded with bao kv put (platform credentials stood in)"
else
  # fairctl's credentials step: generated in memory, written through the
  # installer's OpenBao client; /w/src receives what it reads back.
  as65532 "printf %s '$ROOT_TOKEN' > /w/token && FAIR_TEST_OPENBAO_ADDR=http://$SERVER:8200 FAIR_TEST_OPENBAO_TOKEN_FILE=/w/token \
    FAIR_TEST_OPENBAO_KEYS_OUT=/w/src /w/bin/credentials.test -test.run '^TestOpenBaoLive\$' -test.v -test.count=1" >"$W/load.log" 2>&1 ||
    { cat "$W/load.log" >&2; fail "installer-loaded keys"; }
  grep -q -- '--- PASS: TestOpenBaoLive' "$W/load.log" || { cat "$W/load.log" >&2; fail "TestOpenBaoLive did not run"; }
  ok "keys and platform credentials generated and loaded by the installer's credentials step (a second run created nothing)"
fi
as65532 "set -e; bao auth enable approle >/dev/null
  for r in $ROLES; do
    bao policy write fair-\$r /etc/openbao/policy-\$r.hcl >/dev/null
    bao write auth/approle/role/fair-\$r token_policies=fair-\$r token_ttl=10m >/dev/null
    bao read -field=role_id auth/approle/role/fair-\$r/role-id > /w/role-\$r
    bao write -f -field=secret_id auth/approle/role/fair-\$r/secret-id > /w/secret-\$r
  done"
ok "policies and roles written ($ROLES)"

render() { # render <output dir>: each agent, once
  for a in $AGENTS; do
    c="${a%%:*}" r="${a##*:}"
    # The key directories of the agents with keys under <out>/<config> (as
    # iam keys check reads them), the readiness marker of the others apart;
    # the platform volumes under <out>-platform/<config>/<volume>.
    if haskeys "$c"; then k="$W/$1/$c"; else k="$W/$1-marker/$c"; fi
    mkdir -p "$k"
    chmod 0777 "$k"
    mounts="-v $(host "$k"):/keys"
    for v in $(volumes "$c"); do
      mkdir -p "$W/$1-platform/$c/$v"
      chmod 0777 "$W/$1-platform/$c/$v"
      mounts="$mounts -v $(host "$W/$1-platform/$c/$v"):/render/$v"
    done
    cat > "$W/agent-$c.hcl" <<EOF
vault { address = "http://$SERVER:8200" }
auto_auth {
  method "approle" {
    config = {
      role_id_file_path                   = "/w/role-$r"
      secret_id_file_path                 = "/w/secret-$r"
      remove_secret_id_file_after_reading = false
    }
  }
}
template_config { exit_on_retry_failure = true }
template {
  source      = "/etc/openbao/$c.ctmpl"
  destination = "/keys/.rendered"
  perms       = "0640"
}
exit_after_auth = true
EOF
    # shellcheck disable=SC2086
    docker run --rm --network "$NET" --user 65532:65532 -v "$(host "$W"):/w" $mounts \
      -v "$(host "$OB"):/etc/openbao:ro" "$IMAGE" bao agent -config="/w/agent-$c.hcl" >"$W/agent-$c.log" 2>&1 ||
      { cat "$W/agent-$c.log" >&2; fail "OpenBao Agent for $c"; }
    as65532 "grep -qx rendered /w/${k#"$W"/}/.rendered" || { cat "$W/agent-$c.log" >&2; fail "$c: no readiness marker"; }
  done
}
render rendered
ok "OpenBao Agent rendered each agent's keys and platform credentials ($(echo "$AGENTS" | wc -w) agents)"

as65532 '/w/bin/iam keys check -dir /w/rendered' >/dev/null || { as65532 '/w/bin/iam keys check -dir /w/rendered'; fail "rendered keys"; }
ok "rendered keys pass iam keys check (complete, consistent, private)"

sums='cd /w/$0 && find . -path ./platform -prune -o -type f ! -name .rendered -print | sort | xargs sha256sum'
[ "$(as65532 "sh -c '$sums' src")" = "$(as65532 "sh -c '$sums' rendered")" ] || fail "rendered keys differ from the loaded ones"
ok "rendered keys are exactly the loaded ones"

# Each platform volume holds exactly its entry's fields, byte for byte.
n=0
for a in $AGENTS; do
  c="${a%%:*}"
  while read -r entry vol; do
    [ -n "$entry" ] || continue
    s1="$(as65532 "cd /w/src/platform/$entry && find . -type f | sort | xargs sha256sum")"
    s2="$(as65532 "cd /w/rendered-platform/$c/$vol && find . -type f | sort | xargs sha256sum")"
    [ -n "$s1" ] && [ "$s1" = "$s2" ] || fail "$c: /render/$vol differs from fair/platform/$entry"
    n=$((n + 1))
  done <<<"$(pairs "$c")"
done
[ "$n" -gt 0 ] || fail "no platform credential rendered"
ok "every platform credential rendered is exactly its entry ($n volumes)"

modes="$(as65532 'find /w/rendered /w/rendered-platform -type f ! -name .rendered -exec stat -c %a {} \; | sort -u')"
[ "$modes" = "640" ] || fail "rendered modes: $modes"
ok "every rendered file is 0640 (owner rewrites, group reads, others nothing)"

# Least privilege: no role reads another service's keys or a platform
# credential its pods do not mount.
denied() { # denied <role> <path>
  as65532 "tok=\$(bao write -field=token auth/approle/login role_id=\$(cat /w/role-$1) secret_id=\$(cat /w/secret-$1)); BAO_TOKEN=\$tok bao kv get $2 >/dev/null 2>&1" && fail "$1 reads $2"
  return 0
}
denied gateway secret/fair/iam/login-ticket
denied posture secret/fair/gateway/secrets
denied iam secret/fair/gateway/jwt
denied gateway secret/fair/platform/iam-db-migrator
denied risk secret/fair/platform/audit-store
denied posture-scanner secret/fair/platform/posture-db-app
denied engine-gate secret/fair/platform/risk-db-app
ok "each role reads only its own entries"

# Rotation: a new JWT signing key, reloaded and rendered.
new="$(as65532 '/w/bin/iam keys rotate -dir /w/src -kind jwt' | sed -n 's/^added jwt key \([^;]*\);.*/\1/p')"
[ -n "$new" ] || fail "rotate printed no key id"
# shellcheck disable=SC2086
load $JWT_ENTRIES
render rendered # in place: the refresh a running sidecar does
as65532 '/w/bin/iam keys check -dir /w/rendered' >/dev/null || fail "rotated keys"
as65532 "grep -q 'PRIVATE KEY' /w/rendered/gateway/jwt/$new.pem && for d in audit iam integrate notify posture risk; do test -f /w/rendered/\$d/jwt/$new.pem || exit 1; done" ||
  fail "the new key $new was not delivered"
ok "rotation: the new signing key $new is delivered and the set is consistent"

echo "openbao-e2e: all $passed checks passed"
