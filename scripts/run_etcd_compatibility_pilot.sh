#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="$(mktemp -d)"
CONTAINER_NAME="hexahive-etcd-pilot-${GITHUB_RUN_ID:-local}"
ETCD_IMAGE="gcr.io/etcd-development/etcd:v3.7.5"
ETCD_ENDPOINT="https://127.0.0.1:2379"
ETCD_GRPC_ENDPOINT="https://127.0.0.1:2378"
ETCD_VERSION="3.7.5"

cleanup() {
  sudo nginx -s quit -c "$CERT_DIR/nginx.conf" -p "$CERT_DIR/nginx-prefix" >/dev/null 2>&1 || true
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
make_cert client "/O=HexaHive CI Client" "clientAuth"

docker run -d --name "$CONTAINER_NAME" --network host \
  -v "$CERT_DIR:/certs:ro" "$ETCD_IMAGE" \
  etcd \
  --name=etcd0 \
  --data-dir=/tmp/etcd-data \
  --listen-client-urls=http://127.0.0.1:12379 \
  --advertise-client-urls=http://127.0.0.1:12379 \
  --listen-peer-urls=https://127.0.0.1:2380 \
  --initial-advertise-peer-urls=https://127.0.0.1:2380 \
  --initial-cluster=etcd0=https://127.0.0.1:2380 \
  --initial-cluster-state=new \
  --peer-cert-file=/certs/peer.crt --peer-key-file=/certs/peer.key \
  --peer-trusted-ca-file=/certs/ca.crt --peer-client-cert-auth=true >/dev/null

# etcd's gRPC-gateway is kept on loopback. Nginx enforces external mTLS and
# proxies only to that loopback listener; the gateway never receives client
# certificate identity or relies on CN-based authentication.
sudo apt-get update -qq
sudo apt-get install -y -qq nginx
mkdir -p "$CERT_DIR/nginx-prefix"
cat > "$CERT_DIR/nginx.conf" <<EOF
pid $CERT_DIR/nginx-prefix/nginx.pid;
error_log $CERT_DIR/nginx-prefix/error.log;
events {}
http {
  access_log $CERT_DIR/nginx-prefix/access.log;
  server {
    listen 127.0.0.1:2379 ssl;
    server_name localhost;
    ssl_certificate $CERT_DIR/server.crt;
    ssl_certificate_key $CERT_DIR/server.key;
    ssl_client_certificate $CERT_DIR/ca.crt;
    ssl_verify_client on;
    ssl_verify_depth 2;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 1m;
    location / {
      proxy_pass http://127.0.0.1:12379;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_set_header X-Forwarded-For \$remote_addr;
    }
  }
  # Native etcd gRPC endpoint. etcdctl snapshot save requires the gRPC
  # Snapshot service; the JSON gateway above cannot proxy this RPC.
  server {
    listen 127.0.0.1:2378 ssl http2;
    server_name localhost;
    ssl_certificate $CERT_DIR/server.crt;
    ssl_certificate_key $CERT_DIR/server.key;
    ssl_client_certificate $CERT_DIR/ca.crt;
    ssl_verify_client on;
    ssl_verify_depth 2;
    ssl_protocols TLSv1.2 TLSv1.3;
    location / {
      grpc_pass grpc://127.0.0.1:12379;
      grpc_set_header Host \$host;
    }
  }
}
EOF
sudo nginx -c "$CERT_DIR/nginx.conf" -p "$CERT_DIR/nginx-prefix"

etcdctl_pilot() {
  docker exec "$CONTAINER_NAME" etcdctl \
    --endpoints=http://127.0.0.1:12379 "$@"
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
etcdctl_pilot user add root --new-user-password=hh-root-ci-password
etcdctl_pilot role add root
etcdctl_pilot user grant-role root root
etcdctl_pilot user add hexahive --new-user-password=hh-app-ci-password
etcdctl_pilot role add hexahive
etcdctl_pilot role grant-permission hexahive readwrite /hexahive/ --prefix
etcdctl_pilot user grant-role hexahive hexahive
etcdctl_pilot auth enable

export ETCD_PILOT_ENDPOINT="$ETCD_ENDPOINT"
export ETCD_PILOT_GRPC_ENDPOINT="$ETCD_GRPC_ENDPOINT"
export ETCD_PILOT_CA="$CERT_DIR/ca.crt"
export ETCD_PILOT_CLIENT_CERT="$CERT_DIR/client.crt"
export ETCD_PILOT_CLIENT_KEY="$CERT_DIR/client.key"
export ETCD_PILOT_USER="hexahive"
export ETCD_PILOT_PASSWORD="hh-app-ci-password"
# etcd restricts the Maintenance.Snapshot RPC to the root role.
export ETCD_PILOT_SNAPSHOT_USER="root"
export ETCD_PILOT_SNAPSHOT_PASSWORD="hh-root-ci-password"

# Use the exact same upstream etcd release for host-side snapshot/restore
# tooling and the disposable source container. Verify the release archive
# against the checksum published alongside the official release.
ARCHIVE="etcd-v${ETCD_VERSION}-linux-amd64.tar.gz"
RELEASE_URL="https://github.com/etcd-io/etcd/releases/download/v${ETCD_VERSION}"
curl -fsSL "${RELEASE_URL}/${ARCHIVE}" -o "$CERT_DIR/${ARCHIVE}"
curl -fsSL "${RELEASE_URL}/SHA256SUMS" -o "$CERT_DIR/SHA256SUMS"
(
  cd "$CERT_DIR"
  grep "  ${ARCHIVE}$" SHA256SUMS | sha256sum --check --status
)
mkdir -p "$CERT_DIR/etcd-bin"
tar -xzf "$CERT_DIR/${ARCHIVE}" -C "$CERT_DIR/etcd-bin" \
  --strip-components=1 "etcd-v${ETCD_VERSION}-linux-amd64/etcd" \
  "etcd-v${ETCD_VERSION}-linux-amd64/etcdctl" \
  "etcd-v${ETCD_VERSION}-linux-amd64/etcdutl"
export PATH="$CERT_DIR/etcd-bin:$PATH"
export ETCD_BINARY="$CERT_DIR/etcd-bin/etcd"
export ETCDCTL="$CERT_DIR/etcd-bin/etcdctl"
export ETCDUTL="$CERT_DIR/etcd-bin/etcdutl"

cd "$ROOT_DIR"
pytest -q tests/integration/test_etcd3gw_compatibility.py \
  tests/integration/test_real_etcd_snapshot_recovery.py
