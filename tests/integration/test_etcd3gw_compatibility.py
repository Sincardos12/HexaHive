"""Opt-in live etcd3gw compatibility tests.

These tests run only against a disposable etcd pilot started by the dedicated
GitHub Actions workflow. They do not prove multi-member consensus or failover.
"""
from __future__ import annotations

import base64
import os
import uuid

import pytest

requests = pytest.importorskip("requests", reason="install requirements-etcd-pilot.txt for live etcd tests")
etcd3gw_client = pytest.importorskip("etcd3gw.client", reason="install requirements-etcd-pilot.txt for live etcd tests")
etcd3gw_exceptions = pytest.importorskip("etcd3gw.exceptions", reason="install requirements-etcd-pilot.txt for live etcd tests")
Etcd3Client = etcd3gw_client.Etcd3Client
Etcd3Exception = etcd3gw_exceptions.Etcd3Exception


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        pytest.skip(f"{name} is only configured by the etcd pilot workflow")
    return value


@pytest.fixture(scope="module")
def pilot_config() -> dict[str, str]:
    endpoint = _required("ETCD_PILOT_ENDPOINT")
    ca = _required("ETCD_PILOT_CA")
    cert = _required("ETCD_PILOT_CLIENT_CERT")
    key = _required("ETCD_PILOT_CLIENT_KEY")
    user = _required("ETCD_PILOT_USER")
    password = _required("ETCD_PILOT_PASSWORD")
    response = requests.post(
        endpoint + "/v3/auth/authenticate",
        json={"name": user, "password": password},
        verify=ca,
        cert=(cert, key),
        timeout=5,
    )
    assert response.status_code == 200, f"etcd authentication failed: {response.text}"
    token = response.json().get("token")
    assert isinstance(token, str) and token

    return {
        "endpoint": endpoint,
        "ca": ca,
        "cert": cert,
        "key": key,
        "token": token,
    }


def _client(config: dict[str, str], *, authenticated: bool = True) -> Etcd3Client:
    session = requests.Session()
    session.verify = config["ca"]
    session.cert = (config["cert"], config["key"])
    if authenticated:
        # etcd's gRPC-gateway expects the raw token in Authorization, not
        # an HTTP "Bearer " prefix. Token refresh is intentionally not hidden.
        session.headers["Authorization"] = config["token"]
    host = config["endpoint"].removeprefix("https://").split(":", 1)[0]
    port = int(config["endpoint"].rsplit(":", 1)[1])
    return Etcd3Client(
        host=host,
        port=port,
        protocol="https",
        api_path="/v3/",
        timeout=5,
        session=session,
    )


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _transaction(client: Etcd3Client, payload: dict) -> dict:
    # etcd3gw 2.8.0's transaction() passes a JSON string as "data" without
    # setting Content-Type. Use its public post() with json= so the gRPC
    # gateway receives an explicit application/json request.
    return client.post(client.get_url("/kv/txn"), json=payload)


def test_mtls_and_rbac_are_enforced_and_scoped(pilot_config):
    # Nginx rejects a TLS client that presents no client cert at the HTTP layer.
    response = requests.post(
        pilot_config["endpoint"] + "/v3/auth/authenticate",
        json={"name": "hexahive", "password": "hh-app-ci-password"},
        verify=pilot_config["ca"],
        timeout=5,
    )
    assert response.status_code == 400

    client = _client(pilot_config)
    key = f"/hexahive/integration/{uuid.uuid4().hex}".encode()
    client.put(key, b"authorized")

    unauthenticated = _client(pilot_config, authenticated=False)
    with pytest.raises(Etcd3Exception):
        unauthenticated.get(key)

    with pytest.raises(Etcd3Exception):
        client.put(b"/outside/hexahive/pilot", b"must-be-denied")

    assert client.get(key) == [b"authorized"]


def test_atomic_compare_and_append_and_idempotent_retry(pilot_config):
    client = _client(pilot_config)
    prefix = f"/hexahive/integration/{uuid.uuid4().hex}".encode()
    leader_key = prefix + b"/leader"
    command_key = prefix + b"/commands/command-001"
    leader_value = b'{"coordinator_id":"coord-a","epoch":1}'
    command_value = b'{"type":"TEST","value":7}'

    client.put(leader_key, leader_value)
    txn = {
        "compare": [
            {
                "key": _b64(leader_key),
                "target": "VALUE",
                "result": "EQUAL",
                "value": _b64(leader_value),
            },
            {
                "key": _b64(command_key),
                "target": "CREATE",
                "result": "EQUAL",
                "create_revision": 0,
            },
        ],
        "success": [
            {
                "request_put": {
                    "key": _b64(command_key),
                    "value": _b64(command_value),
                }
            }
        ],
        "failure": [],
    }

    first = _transaction(client, txn)
    assert first["succeeded"] is True
    assert int(first["header"]["revision"]) > 0
    assert client.get(command_key) == [command_value]

    # Repeating the exact compare-and-create cannot append a duplicate.
    retry = _transaction(client, txn)
    assert retry.get("succeeded", False) is False
    assert client.get(command_key) == [command_value]


def test_stale_coordinator_compare_is_rejected_after_epoch_change(pilot_config):
    client = _client(pilot_config)
    prefix = f"/hexahive/integration/{uuid.uuid4().hex}".encode()
    leader_key = prefix + b"/leader"
    command_key = prefix + b"/commands/stale"
    old_leader = b'{"coordinator_id":"old","epoch":4}'
    new_leader = b'{"coordinator_id":"new","epoch":5}'
    client.put(leader_key, old_leader)

    # Leadership takeover is a committed write to the authoritative key.
    client.put(leader_key, new_leader)
    stale_txn = {
        "compare": [
            {
                "key": _b64(leader_key),
                "target": "VALUE",
                "result": "EQUAL",
                "value": _b64(old_leader),
            },
            {
                "key": _b64(command_key),
                "target": "CREATE",
                "result": "EQUAL",
                "create_revision": 0,
            },
        ],
        "success": [
            {
                "request_put": {
                    "key": _b64(command_key),
                    "value": _b64(b"stale-command"),
                }
            }
        ],
        "failure": [],
    }
    result = _transaction(client, stale_txn)
    assert result.get("succeeded", False) is False
    assert client.get(command_key) == []


def test_lease_refresh_and_revoke(pilot_config):
    client = _client(pilot_config)
    key = f"/hexahive/integration/{uuid.uuid4().hex}/lease".encode()
    lease = client.lease(ttl=10)
    try:
        client.put(key, b"leased-leader", lease=lease)
        assert client.get(key) == [b"leased-leader"]
        assert lease.refresh() > 0
    finally:
        lease.revoke()
    assert client.get(key) == []
