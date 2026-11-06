"""Revocation endpoints + mutant behaviour. Only POSITIVE receives, so nothing can hang."""

import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from lab_app.faults import MODES
from lab_app.main import create_app

ALL_MODES = list(MODES)
STREAM = "/projects/X/stream"
PUBLISH = "/admin/projects/X/publish"
REVOKE = "/admin/projects/X/revoke"


@pytest.fixture
def make_client(tmp_path):
    """make_client(mode, **kwargs) -> TestClient sharing one event loop (closed after the test)."""
    clients = []

    def _make(mode: str = "secure", **kwargs) -> TestClient:
        c = TestClient(create_app(str(tmp_path / f"{mode}.db"), ws_mode=mode, **kwargs))
        c.__enter__()
        clients.append(c)
        return c

    yield _make
    for c in clients:
        c.__exit__(None, None, None)


def login(client, username: str) -> str:
    r = client.post("/login", json={"username": username, "password": f"pass-{username}"})
    assert r.status_code == 200
    return r.json()["token"]


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def subscribe(ws, token: str) -> None:
    ws.send_json({"type": "auth", "token": token})
    ws.send_json({"type": "subscribe"})
    assert ws.receive_json() == {"type": "subscribed", "project_id": "X"}


def publish(client, admin: str, body: str) -> dict:
    r = client.post(PUBLISH, json={"body": body}, headers=bearer(admin))
    assert r.status_code == 200
    return r.json()


def revoke(client, admin: str, username: str = "rahul") -> dict:
    r = client.post(REVOKE, json={"username": username}, headers=bearer(admin))
    assert r.status_code == 200
    return r.json()


# 1 ----------------------------------------------------------------------------------
def test_revoke_response_matches_test_state(make_client):
    client = make_client()
    admin = login(client, "priya")
    result = revoke(client, admin)
    assert result["committed"] is True
    assert result["kind"] == "membership_removal"
    assert result["op_id"]

    state = client.get(f"/test-state/{result['op_id']}", headers=bearer(admin)).json()
    assert state["op_id"] == result["op_id"]
    assert state["kind"] == "membership_removal"
    assert state["project_id"] == "X"
    assert state["committed_mono_ns"] == result["committed_mono_ns"]


# 2 ----------------------------------------------------------------------------------
def test_revoke_errors(make_client):
    client = make_client()
    admin = login(client, "priya")
    r = client.post(REVOKE, json={"username": "anita"}, headers=bearer(login(client, "rahul")))
    assert r.status_code == 403
    r = client.post(REVOKE, json={"username": "outsider"}, headers=bearer(admin))
    assert r.status_code == 409
    r = client.post(REVOKE, json={"username": "nobody"}, headers=bearer(admin))
    assert r.status_code == 404


# 3 ----------------------------------------------------------------------------------
@pytest.mark.parametrize("mode", ALL_MODES)
def test_http_denied_after_revoke_in_every_mode(make_client, mode):
    client = make_client(mode)
    admin, rahul = login(client, "priya"), login(client, "rahul")
    assert client.get("/projects/X/document", headers=bearer(rahul)).status_code == 200
    revoke(client, admin)
    assert client.get("/projects/X/document", headers=bearer(rahul)).status_code == 403


# 4 ----------------------------------------------------------------------------------
def test_subscribe_only_keeps_delivering_after_revoke(make_client):
    client = make_client("vuln_subscribe_only")
    admin, rahul = login(client, "priya"), login(client, "rahul")
    with client.websocket_connect(STREAM) as ws:
        subscribe(ws, rahul)
        revoke(client, admin)
        result = publish(client, admin, "after revoke")
        assert ws.receive_json()["msg_id"] == result["msg_id"]  # BUG demonstrated


# 5 ----------------------------------------------------------------------------------
def test_ignore_logout_keeps_delivering_after_session_revoke(make_client):
    client = make_client("vuln_ignore_logout")
    admin, rahul = login(client, "priya"), login(client, "rahul")
    with client.websocket_connect(STREAM) as ws:
        subscribe(ws, rahul)
        r = client.post("/admin/users/rahul/revoke-sessions", headers=bearer(admin))
        assert r.status_code == 200 and r.json()["kind"] == "session_revocation"

        # HTTP is secure: the revoked token is rejected...
        assert client.get("/projects/X/document", headers=bearer(rahul)).status_code == 401
        # ...but the open WebSocket still receives. BUG demonstrated.
        result = publish(client, admin, "after logout")
        assert ws.receive_json()["msg_id"] == result["msg_id"]


# 6 ----------------------------------------------------------------------------------
def test_secure_stops_delivery_after_revoke(make_client):
    client = make_client("secure")
    admin, rahul, anita = login(client, "priya"), login(client, "rahul"), login(client, "anita")
    with client.websocket_connect(STREAM) as ws_r, client.websocket_connect(STREAM) as ws_a:
        subscribe(ws_r, rahul)
        subscribe(ws_a, anita)
        revoke(client, admin)
        result = publish(client, admin, "members only")
        # Lab-only ground truth (fine in app tests; the tester must not do this).
        assert result["delivered_to"] == ["anita"]
        assert ws_a.receive_json()["msg_id"] == result["msg_id"]


# 7 ----------------------------------------------------------------------------------
def test_stale_cache_leaks_until_ttl(make_client):
    client = make_client("vuln_stale_cache", cache_ttl_ms=200)
    admin, rahul = login(client, "priya"), login(client, "rahul")  # slow hashing done first
    with client.websocket_connect(STREAM) as ws:
        subscribe(ws, rahul)
        revoke(client, admin)
        first = publish(client, admin, "inside ttl")
        assert first["delivered_to"] == ["rahul"]  # stale cached "allowed"
        assert ws.receive_json()["msg_id"] == first["msg_id"]

        time.sleep(0.4)  # TTL expires -> next delivery re-checks fresh
        second = publish(client, admin, "after ttl")
        assert "rahul" not in second["delivered_to"]


# 8 ----------------------------------------------------------------------------------
@pytest.mark.parametrize("mode", ALL_MODES)
def test_reconnect_after_revoke_forbidden_in_every_mode(make_client, mode):
    client = make_client(mode)
    admin, rahul = login(client, "priya"), login(client, "rahul")
    revoke(client, admin)
    with client.websocket_connect(STREAM) as ws:
        ws.send_json({"type": "auth", "token": rahul})
        ws.send_json({"type": "subscribe"})
        assert ws.receive_json() == {"type": "error", "code": "forbidden"}
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 4403


# add-member (lets repeated tester runs restore their setup) ---------------------------
def test_add_member_restores_access(make_client):
    client = make_client()
    admin, rahul = login(client, "priya"), login(client, "rahul")
    url = "/admin/projects/X/members"
    assert client.post(url, json={"username": "rahul"}, headers=bearer(admin)).status_code == 409
    revoke(client, admin)
    assert client.get("/projects/X/document", headers=bearer(rahul)).status_code == 403
    assert client.post(url, json={"username": "rahul"}, headers=bearer(admin)).status_code == 200
    assert client.get("/projects/X/document", headers=bearer(rahul)).status_code == 200
    assert client.post(url, json={"username": "rahul"}, headers=bearer(rahul)).status_code == 403
