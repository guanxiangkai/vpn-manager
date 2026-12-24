"""Compatibility tests for existing cloud and service grants during the proxy rollout."""
import sqlite3

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient

from vpn_manager.app import ALLOWED_ORIGIN, create_app
from vpn_manager.bootstrap import bootstrap
from vpn_manager.destination_policy import SYSTEM_ADMIN_USERNAME
from vpn_manager.gateway_sync import GatewayClient, run_once
from vpn_manager.store import Store


SERVICE = [{"destination": "192.168.3.4/32", "protocol": "tcp", "ports": [9443]}]


@pytest.fixture()
def production(tmp_path):
    path = tmp_path / "accounts.sqlite3"
    key = X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    bootstrap(str(path), [
        {"username": SYSTEM_ADMIN_USERNAME, "password": "fixture-owner-password", "role": "admin",
         "networks": ["cloud", "home", "work"]},
        {"username": "member", "password": "fixture-user-password", "role": "user", "networks": ["work"]},
    ], key)
    client = TestClient(create_app(path, gateway_public_key=key), base_url=ALLOWED_ORIGIN)
    result = client.post("/api/auth/login", headers={"Origin": ALLOWED_ORIGIN},
                         json={"username": SYSTEM_ADMIN_USERNAME, "password": "fixture-owner-password"})
    headers = {"Origin": ALLOWED_ORIGIN, "X-CSRF-Token": result.json()["csrf_token"]}
    response = client.patch("/api/admin/users/member", headers=headers,
                            json={"allowed_services": SERVICE, "allowed_destinations": ["192.168.3.4"]})
    assert response.status_code == 200
    return path, client, headers


def test_upgrade_production_v10_preserves_grants_sessions_and_pending_jobs(production):
    path, client, headers = production
    with sqlite3.connect(path) as db:
        db.execute("ALTER TABLE user_networks RENAME TO fixture")
        db.execute("""CREATE TABLE user_networks (
            username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
            network TEXT NOT NULL CHECK(network IN ('home','work','cloud')),
            PRIMARY KEY(username,network))""")
        db.execute("INSERT INTO user_networks SELECT * FROM fixture")
        db.execute("DROP TABLE fixture")
        db.execute("DELETE FROM network_catalog WHERE id='proxy'")
        db.execute("UPDATE schema_metadata SET value='10' WHERE key='schema_version'")
        tables = ("users", "sessions", "gateway_accounts", "gateway_outbox", "user_networks")
        before = {name: db.execute(f"SELECT * FROM {name} ORDER BY rowid").fetchall() for name in tables}
    store = Store(path)
    store.initialize()
    store.initialize()
    with sqlite3.connect(path) as db:
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db.execute("SELECT value FROM schema_metadata WHERE key='schema_version'").fetchone() == ("11",)
        for name in tables:
            assert before[name] == db.execute(f"SELECT * FROM {name} ORDER BY rowid").fetchall()
    assert store.find_user("member")["allowed_services"] == SERVICE
    assert store.find_user(SYSTEM_ADMIN_USERNAME)["networks"] == ["cloud", "home", "work"]
    assert client.get("/api/admin/users").status_code == 200
    assert client.patch("/api/admin/users/member", headers=headers,
                        json={"networks": ["cloud", "proxy"]}).status_code == 403
    upgraded = client.patch(f"/api/admin/users/{SYSTEM_ADMIN_USERNAME}", headers=headers,
                            json={"networks": ["home", "work", "cloud", "proxy"]})
    assert upgraded.status_code == 200
    assert upgraded.json()["networks"] == ["cloud", "home", "proxy", "work"]


def test_proxy_changes_retain_service_scope_until_last_lan_is_removed(production, monkeypatch):
    path, client, headers = production
    observed = []

    def receive(self, request):
        if request["username"] == "member":
            observed.append(request)
        return {**{k: request[k] for k in ("username", "operation_id", "generation")}, "state": "applied"}

    monkeypatch.setattr(GatewayClient, "_request", receive)

    def drain():
        for _ in range(5):
            if not Store(path).pending_gateway_jobs():
                return
            assert run_once(str(path), "test.sock") == 0
        pytest.fail("gateway outbox did not drain")

    drain()
    endpoint = "/api/admin/users/member"
    changed = client.patch(endpoint, headers=headers, json={"networks": ["work", "proxy"]})
    assert changed.status_code == 200
    assert changed.json()["allowed_services"] == SERVICE
    drain()
    assert observed[-1]["allowed_services"] == SERVICE
    assert observed[-1]["networks"] == ["proxy", "work"]
    assert client.patch(endpoint, headers=headers, json={
        "networks": ["proxy"], "allowed_services": SERVICE,
    }).status_code == 422
    assert client.patch(endpoint, headers=headers, json={"networks": ["proxy"]}).status_code == 200
    drain()
    assert observed[-1]["allowed_services"] is None
    assert observed[-1]["allowed_destinations"] is None
    assert observed[-1]["networks"] == ["proxy"]
    assert client.patch(endpoint, headers=headers, json={"allowed_services": SERVICE}).status_code == 422
