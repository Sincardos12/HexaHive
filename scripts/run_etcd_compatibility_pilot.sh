#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="$(mktemp -d)"
CONTAINER_NAME="hexahive-etcd-pilot-${GITHUB_RUN_ID:-local}"
ETCD_IMAGE="gcr.io/etcd-development/etcd:v3.7.5"
ETCD_ENDPOINT="https://127.0.0.1:2379"

cleanup() {
  docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  rm -rf "$CERT_DIR"
}
trap cleanup EXIT

# Disposable CA and endpoint/peer certificates. No private material is stored
# in the repository or emitted in workflow logs.
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 2 \
  -subj "/CN=HexaHive CI Pilot CA" \
  -keyout "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.crt" >/dev/null 2>&1

make_cert() {
  local name="$1" subject="$2" usage="$3"
  openssl req -newkey rsa:3072 -sha256 -nodes -subj "$subject" \
    -keyout "$CERT_DIR/$name.key" -out "$CERT_DIR/$name.csr" >/dev/null 2>&1
  cat > "$CERT_DIR/$name.ext" <<EOF
subjectAltName=DNS:localhost,IP:127.0.0.1
extendedKeyUsage=$usage
keyUsage=digitalSignature,keyEncipherment
EOF
  openssl x509 -req -in "$CERT_DIR/$name.csr" -CA "$CERT_DIR/ca.crt" \
    -CAkey "$CERT_DIR/ca.key" -CAcreateserial -out "$CERT_DIR/$name.crt" \
    -days 2 -sha256 -extfile "$CERT_DIR/$name.ext" >/dev/null 2>&1
}
make_cert server "/CN=localhost" "serverAuth"
make_cert peer "/CN=hexahive-etcd-peer" "serverAuth,clientAuth"
make_cert client "/CN=hexahive-ci-client" "clientAuth"

docker run -d --name "$CONTAINER_NAME" --network host \
  -v "$CERT_DIR:/certs:ro" "$ETCD_IMAGE" \
  etcd \
  --name=etcd0 \
  --data-dir=/tmp/etcd-data \
  --listen-client-urls="$ETCD_ENDPOINT" \
  --advertise-client-urls="$ETCD_ENDPOINT" \
  --listen-peer-urls=https://127.0.0.1:2380 \
  --initial-advertise-peer-urls=https://127.0.0.1:2380 \
  --initial-cluster=etcd0=https://127.0.0.1:2380 \
  --initial-cluster-state=new \
  --cert-file=/certs/server.crt --key-file=/certs/server.key \
  --trusted-ca-file=/certs/ca.crt --client-cert-auth=true \
  --peer-cert-file=/certs/peer.crt --peer-key-file=/certs/peer.key \
  --peer-trusted-ca-file=/certs/ca.crt --peer-client-cert-auth=true >/dev/null

etcdctl_pilot() {
  docker exec "$CONTAINER_NAME" etcdctl \
    --endpoints="$ETCD_ENDPOINT" \
    --cacert=/certs/ca.crt --cert=/certs/client.crt --key=/certs/client.key "$@"
}

ready=0
for attempt in $(seq 1 60); do
  if etcdctl_pilot endpoint health >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [[ "$ready" != "1" ]]; then
  docker logs "$CONTAINER_NAME"
  echo "etcd pilot did not become healthy" >&2
  exit 1
fi

# Bootstrap a root identity, then a least-privilege application role.
etcdctl_pilot user add root:hh-root-ci-password
etcdctl_pilot role add root
etcdctl_pilot user grant-role root root
etcdctl_pilot user add hexahive:hh-app-ci-password
etcdctl_pilot role add hexahive
etcdctl_pilot role grant-permission hexahive readwrite /hexahive/ --prefix
etcdctl_pilot user grant-role hexahive hexahive
etcdctl_pilot auth enable

export ETCD_PILOT_ENDPOINT="$ETCD_ENDPOINT"
export ETCD_PILOT_CA="$CERT_DIR/ca.crt"
export ETCD_PILOT_CLIENT_CERT="$CERT_DIR/client.crt"
export ETCD_PILOT_CLIENT_KEY="$CERT_DIR/client.key"
export ETCD_PILOT_USER="hexahive"
export ETCD_PILOT_PASSWORD="hh-app-ci-password"

cd "$ROOT_DIR"
pytest -q tests/integration/test_etcd3gw_compatibility.py
