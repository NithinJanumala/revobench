"""Positive-path WebSocket tests. "Message NOT received" needs a real server + timeouts (later)."""

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from lab_app.main import create_app

STREAM = "/projects/X/stream"
PUBLISH = "/admin/projects/X/publish"


@pytest.fixture
def client(tmp_path):
    # "with" makes HTTP calls and WebSockets share ONE event loop, which the hub needs.
    with TestClient(create_app(str(tmp_path / "lab.db"))) as c:
        yield c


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


def publish(client, admin_token: str, body: str) -> dict:
    r = client.post(PUBLISH, json={"body": body}, headers=bearer(admin_token))
    assert r.status_code == 200
    return r.json()


def test_bad_token_unauthenticated(client):
    with client.websocket_connect(STREAM) as ws:
        ws.send_json({"type": "auth", "token": "garbage"})
        assert ws.receive_json() == {"type": "error", "code": "unauthenticated"}
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 4401


def test_outsider_subscribe_forbidden(client):
    token = login(client, "outsider")
    with client.websocket_connect(STREAM) as ws:
        ws.send_json({"type": "auth", "token": token})
        ws.send_json({"type": "subscribe"})
        assert ws.receive_json() == {"type": "error", "code": "forbidden"}
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 4403


def test_member_receives_published_message(client):
    admin = login(client, "priya")
    with client.websocket_connect(STREAM) as ws:
        subscribe(ws, login(client, "rahul"))
        result = publish(client, admin, "hello")

        msg = ws.receive_json()
        assert msg["type"] == "message"
        assert msg["msg_id"] == result["msg_id"]
        assert msg["body"] == "hello"
        assert result["delivered_to"] == ["rahul"]


def test_two_members_receive_same_message(client):
    admin = login(client, "priya")
    with client.websocket_connect(STREAM) as ws_r, client.websocket_connect(STREAM) as ws_a:
        subscribe(ws_r, login(client, "rahul"))
        subscribe(ws_a, login(client, "anita"))
        result = publish(client, admin, "to both")

        assert ws_r.receive_json()["msg_id"] == result["msg_id"]
        assert ws_a.receive_json()["msg_id"] == result["msg_id"]
        assert result["delivered_to"] == ["anita", "rahul"]


def test_non_admin_cannot_publish(client):
    r = client.post(PUBLISH, json={"body": "nope"}, headers=bearer(login(client, "rahul")))
    assert r.status_code == 403


def test_server_seq_strictly_increases(client):
    admin = login(client, "priya")
    first = publish(client, admin, "one")
    second = publish(client, admin, "two")
    assert second["server_seq"] > first["server_seq"]


def test_unknown_ws_mode_rejected(tmp_path):
    with pytest.raises(ValueError):
        create_app(str(tmp_path / "lab.db"), ws_mode="vulnerable")
