#!/usr/bin/env bash
# F-014 T-15: the brought dependencies TestPreflightDependencies checks
# (internal/preflight), on their own docker network: PostgreSQL 16 without
# TLS and with TLS required (pg_hba refuses plaintext), versitygw
# (scripts/s3-test-server.sh) for buckets with and without Object Lock, and
# NATS JetStream plain and with TLS. The PostgreSQL and NATS TLS servers
# use the platform's settings (TLS 1.2+, ECDHE AES-GCM suites); the
# upstream versitygw image also accepts ChaCha20 and the S3 test server's
# certificate lasts a day, which audit_store reports on the store's
# endpoint (not on the floor). Test infrastructure only.
#
#   eval "$(scripts/preflight-deps-test.sh start)"   # exports FAIR_TEST_PREFLIGHT_DEPS and FAIR_PFD_*, FAIR_TEST_S3_*
#   go test -run TestPreflightDependencies ./internal/preflight/
#   scripts/preflight-deps-test.sh stop
#
# By default the servers publish their ports on 127.0.0.1 (the test runs on
# the host). IN_NETWORK=1 names them by container name instead, for a test
# run in a container on the same network (NETWORK, default fair-pfd), and
# ENV_DIR names the directory DIR as that container mounts it.
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash on Windows: keep -subj and container paths as written

PG_IMAGE=postgres:16@sha256:3950ad7c3148ca2175ef1b6c36c9efbf78957ae8fbe8b3a5d7c35af50500382f
NATS_IMAGE=nats:2.10@sha256:5498ba57b9471840be3d15b033a4eec554d1c02fa6c2cc0ca2d888637f6c6e2f
NETWORK=${NETWORK:-fair-pfd}
DIR=${DIR:-${TMPDIR:-/tmp}/fair-pfd-test}
ENV_DIR=${ENV_DIR:-$DIR}
P=fair-pfd
here=$(cd "$(dirname "$0")" && pwd)

addr() { # container port-on-host container-port
  if [ "${IN_NETWORK:-}" = 1 ]; then echo "$1:$3"; else echo "127.0.0.1:$2"; fi
}

case "${1:-}" in
start)
  mkdir -p "$DIR/certs"
  chmod 700 "$DIR"
  docker network create "$NETWORK" >/dev/null 2>&1 || true
  # A throwaway CA and one server certificate for PostgreSQL and NATS.
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 -subj "/CN=fair-pfd-test-ca" \
    -keyout "$DIR/ca.key" -out "$DIR/certs/ca.pem" >/dev/null 2>&1
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=localhost" \
    -keyout "$DIR/certs/tls.key" -out "$DIR/cert.csr" >/dev/null 2>&1
  printf 'subjectAltName=DNS:%s-pg-tls,DNS:%s-nats-tls,DNS:localhost,IP:127.0.0.1\n' "$P" "$P" > "$DIR/san.ext"
  openssl x509 -req -in "$DIR/cert.csr" -CA "$DIR/certs/ca.pem" -CAkey "$DIR/ca.key" -CAcreateserial -days 365 \
    -extfile "$DIR/san.ext" -out "$DIR/certs/tls.crt" >/dev/null 2>&1
  printf 'local all all trust\nhostssl all all all scram-sha-256\nhostnossl all all all reject\n' > "$DIR/certs/pg_hba.conf"
  # NATS with TLS required and the platform's suites (TLS 1.2: ECDHE AES-GCM).
  cat > "$DIR/certs/nats-tls.conf" <<'CONF'
port: 4222
jetstream { store_dir: /tmp/js }
tls {
  cert_file: "/certs/tls.crt"
  key_file: "/certs/tls.key"
  cipher_suites: ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"]
}
CONF
  chmod 644 "$DIR/certs/"*
  openssl rand -hex 16 > "$DIR/pg-password"
  chmod 600 "$DIR/pg-password"
  pw=$(cat "$DIR/pg-password")
  for c in pg-plain pg-tls nats-plain nats-tls; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done

  docker run -d --name "$P-pg-plain" --network "$NETWORK" -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD="$pw" "$PG_IMAGE" >/dev/null
  # The key must belong to postgres with mode 0600: copied in before the
  # server starts.
  docker run -d --name "$P-pg-tls" --network "$NETWORK" -p 127.0.0.1:55433:5432 -e POSTGRES_PASSWORD="$pw" \
    -v "$DIR/certs:/certs:ro" --entrypoint sh "$PG_IMAGE" -c \
    'mkdir -p /etc/pgtls && cp /certs/tls.crt /certs/tls.key /certs/pg_hba.conf /etc/pgtls/ && chown -R postgres:postgres /etc/pgtls && chmod 600 /etc/pgtls/tls.key &&
     exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/etc/pgtls/tls.crt -c ssl_key_file=/etc/pgtls/tls.key \
       -c ssl_min_protocol_version=TLSv1.2 -c ssl_ciphers=ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384 \
       -c hba_file=/etc/pgtls/pg_hba.conf' >/dev/null
  docker run -d --name "$P-nats-plain" --network "$NETWORK" -p 127.0.0.1:54222:4222 "$NATS_IMAGE" -js >/dev/null
  docker run -d --name "$P-nats-tls" --network "$NETWORK" -p 127.0.0.1:54223:4222 -v "$DIR/certs:/certs:ro" "$NATS_IMAGE" \
    -c /certs/nats-tls.conf >/dev/null

  # versitygw, on the same network.
  s3=(PORT=57070)
  if [ "${IN_NETWORK:-}" = 1 ]; then
    s3=(NETWORK="$NETWORK" PORT=7070)
  fi
  s3env=$(env "${s3[@]}" NAME="$P-s3" DIR="$DIR/s3" bash "$here/s3-test-server.sh" start)
  [ "${IN_NETWORK:-}" = 1 ] || docker network connect "$NETWORK" "$P-s3" >/dev/null 2>&1 || true

  for c in pg-plain pg-tls; do
    for _ in $(seq 1 60); do
      if docker exec "$P-$c" pg_isready -U postgres -h 127.0.0.1 >/dev/null 2>&1; then break; fi
      sleep 1
    done
  done
  for c in nats-plain nats-tls; do
    for _ in $(seq 1 30); do
      if docker logs "$P-$c" 2>&1 | grep -q "Server is ready"; then break; fi
      sleep 1
    done
  done
  echo "export FAIR_TEST_PREFLIGHT_DEPS=1 FAIR_PFD_PG_PLAIN=$(addr "$P-pg-plain" 55432 5432) FAIR_PFD_PG_TLS=$(addr "$P-pg-tls" 55433 5432)" \
    "FAIR_PFD_NATS_PLAIN=$(addr "$P-nats-plain" 54222 4222) FAIR_PFD_NATS_TLS=$(addr "$P-nats-tls" 54223 4222)" \
    "FAIR_PFD_CA_FILE=$ENV_DIR/certs/ca.pem FAIR_PFD_PG_PASSWORD_FILE=$ENV_DIR/pg-password"
  echo "${s3env//$DIR/$ENV_DIR}"
  ;;
stop)
  for c in pg-plain pg-tls nats-plain nats-tls; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  NAME="$P-s3" DIR="$DIR/s3" bash "$here/s3-test-server.sh" stop
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  rm -rf "$DIR"
  ;;
*)
  echo "usage: $0 start|stop" >&2
  exit 2
  ;;
esac
