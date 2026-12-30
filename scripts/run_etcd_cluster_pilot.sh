#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="$(mktemp -d)"
PREFIX="hexahive-etcd-cluster-${GITHUB_RUN_ID:-local}"
ETCD_IMAGE="gcr.io/etcd-development/etcd:v3.7.5"
ETCD_ENDPOINT="https://127.0.0.1:2379"
ETCD_ENDPOINTS="http://etcd0:2379,http://etcd1:2379,http://etcd2:2379"
NETWORK="${PREFIX}-bridge"
SUBNET="172.29.240.0/24"
INITIAL_CLUSTER="etcd0=https://etcd0:2380,etcd1=https://etcd1:2380,etcd2=https://etcd2:2380"
NODES=("$PREFIX-0" "$PREFIX-1" "$PREFIX-2")

cleanup() {
  sudo nginx -s quit -c "$CERT_DIR/nginx.conf" -p "$CERT_DIR/nginx-prefix" >/dev/null 2>&1 || true
  for node in "${NODES[@]}"; do docker rm -f "$node" >/dev/null 2>&1 || true; done
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  rm -rf "$CERT_DIR"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 2 \
  -subj "/CN=HexaHive CI Cluster CA" \
  -keyout "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.crt" >/dev/null 2>&1

make_cert() {
  local name="$1" subject="$2" usage="$3"
  openssl req -newkey rsa:3072 -sha256 -nodes -subj "$subject" \
    -keyout "$CERT_DIR/$name.key" -out "$CERT_DIR/$name.csr" >/dev/null 2>&1
  cat > "$CERT_DIR/$name.ext" <<EOF
subjectAltName=DNS:localhost,DNS:etcd0,DNS:etcd1,DNS:etcd2,IP:127.0.0.1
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

# Use a dedicated bridge so the pilot can isolate one member at the Docker network layer.
docker network create --driver bridge --subnet "$SUBNET" "$NETWORK" >/dev/null

# Multi-member clients must use stateless JWT auth tokens. etcd documents
# simple tokens as development-only and stateful per member.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
  -out "$CERT_DIR/auth-private.pem" >/dev/null 2>&1
openssl pkey -in "$CERT_DIR/auth-private.pem" -pubout \
  -out "$CERT_DIR/auth-public.pem" >/dev/null 2>&1

for index in 0 1 2; do
  case "$index" in
    0) client_port=12379; peer_port=12380; tls_client_port=12381 ;;
    1) client_port=12389; peer_port=12390; tls_client_port=12391 ;;
    2) client_port=12399; peer_port=12400; tls_client_port=12401 ;;
  esac
  docker run -d --name "${NODES[$index]}" --network "$NETWORK" --add-host="etcd0:172.29.240.10" --add-host="etcd1:172.29.240.11" --add-host="etcd2:172.29.240.12" --ip "172.29.240.$((10 + index))" \
    -p "127.0.0.1:$client_port:2379" \
    -p "127.0.0.1:$tls_client_port:2381" \
    -v "$CERT_DIR:/certs:ro" "$ETCD_IMAGE" \
    etcd \
    --name="etcd$index" \
    --data-dir="/tmp/etcd-data-$index" \
    --listen-client-urls="http://0.0.0.0:2379,https://0.0.0.0:2381" \
    --advertise-client-urls="http://etcd$index:2379,https://etcd$index:2381" \
    --cert-file=/certs/server.crt --key-file=/certs/server.key \
    --trusted-ca-file=/certs/ca.crt --client-cert-auth=true \
    --listen-peer-urls="https://0.0.0.0:2380" \
    --initial-advertise-peer-urls="https://etcd$index:2380" \
    --initial-cluster="$INITIAL_CLUSTER" \
    --initial-cluster-token="hexahive-ci-${GITHUB_RUN_ID:-local}" \
    --initial-cluster-state=new \
    --auth-token=jwt,priv-key=/certs/auth-private.pem,pub-key=/certs/auth-public.pem,sign-method=RS256,ttl=10m \
    --peer-cert-file=/certs/peer.crt --peer-key-file=/certs/peer.key \
    --peer-trusted-ca-file=/certs/ca.crt --peer-client-cert-auth=true >/dev/null
done

# External client mTLS terminates at the loopback proxy. Host-published client
# ports bind only to loopback; etcd traffic stays inside the dedicated bridge.
# Raft peer traffic uses mutual TLS directly.
sudo apt-get update -qq
sudo apt-get install -y -qq nginx
mkdir -p "$CERT_DIR/nginx-prefix"
cat > "$CERT_DIR/nginx.conf" <<EOF
pid $CERT_DIR/nginx-prefix/nginx.pid;
error_log $CERT_DIR/nginx-prefix/error.log;
events {}
http {
  access_log $CERT_DIR/nginx-prefix/access.log;
  upstream etcd_cluster {
    server 172.29.240.10:2379 max_fails=1 fail_timeout=1s;
    server 172.29.240.11:2379 max_fails=1 fail_timeout=1s;
    server 172.29.240.12:2379 max_fails=1 fail_timeout=1s;
  }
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
    proxy_connect_timeout 1s;
    proxy_read_timeout 4s;
    proxy_next_upstream error timeout http_502 http_503 http_504;
    proxy_next_upstream_tries 3;
    location / {
      proxy_pass http://etcd_cluster;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_set_header X-Forwarded-For \$remote_addr;
    }
  }
}
EOF
sudo nginx -c "$CERT_DIR/nginx.conf" -p "$CERT_DIR/nginx-prefix"

etcdctl_pilot() {
  docker exec "${NODES[0]}" etcdctl --dial-timeout=2s --command-timeout=3s --endpoints="$ETCD_ENDPOINTS" "$@"
}

ready=0
for attempt in $(seq 1 45); do
  if etcdctl_pilot endpoint health >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [[ "$ready" != "1" ]]; then
  for node in "${NODES[@]}"; do docker logs "$node" || true; done
  echo "three-member etcd cluster did not become healthy" >&2
  exit 1
fi

etcdctl_pilot user add root --new-user-password=hh-root-ci-password
etcdctl_pilot role add root
etcdctl_pilot user grant-role root root
etcdctl_pilot user add hexahive --new-user-password=hh-app-ci-password
etcdctl_pilot role add hexahive
etcdctl_pilot role grant-permission hexahive readwrite /hexahive/ --prefix
etcdctl_pilot user grant-role hexahive hexahive
etcdctl_pilot auth enable

export ETCD_PILOT_ENDPOINT="$ETCD_ENDPOINT"
export ETCD_PILOT_SNAPSHOT_ENDPOINT="https://127.0.0.1:12381"
export ETCD_PILOT_CA="$CERT_DIR/ca.crt"
export ETCD_PILOT_CLIENT_CERT="$CERT_DIR/client.crt"
export ETCD_PILOT_CLIENT_KEY="$CERT_DIR/client.key"
export ETCD_PILOT_USER="hexahive"
export ETCD_PILOT_PASSWORD="hh-app-ci-password"
export ETCD_PILOT_ROOT_USER="root"
export ETCD_PILOT_ROOT_PASSWORD="hh-root-ci-password"
export ETCD_PILOT_NODE_PORTS="12379,12389,12399"
export ETCD_PILOT_CONTAINERS="${NODES[0]},${NODES[1]},${NODES[2]}"
export ETCD_PILOT_NETWORK="$NETWORK"

# Reuse the exact etcd 3.7.5 client tools from the pilot image on the host,
# so the Python adapter is exercised with real binaries and the live mTLS/JWT endpoint.
docker cp "${NODES[0]}:/usr/local/bin/etcdctl" "$CERT_DIR/etcdctl"
docker cp "${NODES[0]}:/usr/local/bin/etcdutl" "$CERT_DIR/etcdutl"
chmod 700 "$CERT_DIR/etcdctl" "$CERT_DIR/etcdutl"
export ETCD_PILOT_ETCDCTL="$CERT_DIR/etcdctl"
export ETCD_PILOT_ETCDUTL="$CERT_DIR/etcdutl"

cd "$ROOT_DIR"
pytest -q tests/integration/test_etcd3gw_compatibility.py tests/integration/test_etcd3gw_cluster.py
