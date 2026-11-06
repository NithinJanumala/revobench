import sqlite3

import pytest
from fastapi.testclient import TestClient

from lab_app.main import create_app

DOC_URL = "/projects/X/document"


@pytest.fixture
def db_path(tmp_path) -> str:
    return str(tmp_path / "lab.db")


@pytest.fixture
def client(db_path) -> TestClient:
    return TestClient(create_app(db_path))


def login(client: TestClient, username: str) -> str:
    r = client.post("/login", json={"username": username, "password": f"pass-{username}"})
    assert r.status_code == 200
    return r.json()["token"]


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_login_good_and_bad(client):
    assert login(client, "rahul")
    r = client.post("/login", json={"username": "rahul", "password": "wrong"})
    assert r.status_code == 401


def test_member_reads_document(client):
    r = client.get(DOC_URL, headers=bearer(login(client, "rahul")))
    assert r.status_code == 200
    assert r.json() == {"project_id": "X", "document": "Project X confidential plan v1"}


def test_non_member_forbidden(client):
    r = client.get(DOC_URL, headers=bearer(login(client, "outsider")))
    assert r.status_code == 403


def test_missing_or_garbage_token(client):
    assert client.get(DOC_URL).status_code == 401
    assert client.get(DOC_URL, headers=bearer("not-a-real-token")).status_code == 401


def test_token_rejected_after_logout(client):
    token = login(client, "rahul")
    assert client.post("/logout", headers=bearer(token)).status_code == 200
    assert client.get(DOC_URL, headers=bearer(token)).status_code == 401


def test_membership_rechecked_every_request(client, db_path):
    token = login(client, "rahul")
    assert client.get(DOC_URL, headers=bearer(token)).status_code == 200

    # Remove rahul's membership directly in the DB, bypassing the app entirely.
    conn = sqlite3.connect(db_path)
    with conn:
        conn.execute(
            "DELETE FROM memberships WHERE project_id = 'X' "
            "AND user_id = (SELECT id FROM users WHERE username = 'rahul')"
        )
    conn.close()

    # Same token is still a valid login, but access to X must now be denied.
    assert client.get(DOC_URL, headers=bearer(token)).status_code == 403


def test_unknown_project_404(client):
    r = client.get("/projects/NOPE/document", headers=bearer(login(client, "rahul")))
    assert r.status_code == 404
