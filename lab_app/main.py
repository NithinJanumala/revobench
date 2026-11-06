"""Lab app: login/logout, protected project document (HTTP), live stream (WebSocket)."""

import os
import secrets
import sqlite3
import time
import uuid
from collections.abc import Iterator

from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel

from lab_app.db import connect, init_db, is_member, session_user, verify_password
from lab_app.faults import DEFAULT_CACHE_TTL_MS, build_authorize
from lab_app.hub import Connection, Hub

# Custom WebSocket close codes (4000-4999 are free for applications to use).
CLOSE_UNAUTHENTICATED = 4401
CLOSE_FORBIDDEN = 4403


class LoginRequest(BaseModel):
    username: str
    password: str


class PublishRequest(BaseModel):
    body: str


class RevokeMembershipRequest(BaseModel):
    username: str


def unauthorized() -> HTTPException:
    return HTTPException(
        status_code=401, detail="not authenticated", headers={"WWW-Authenticate": "Bearer"}
    )


def create_app(
    db_path: str, ws_mode: str = "secure", cache_ttl_ms: int = DEFAULT_CACHE_TTL_MS
) -> FastAPI:
    # The ONLY thing ws_mode changes: which delivery-time authorize callback the hub uses.
    authorize = build_authorize(ws_mode, db_path, cache_ttl_ms)  # ValueError if unknown

    init_db(db_path)
    app = FastAPI(title="revobench lab app")
    app.state.ws_mode = ws_mode

    hub = Hub(authorize)
    app.state.hub = hub

    # --- dependencies (FastAPI runs these before the endpoint) -----------------

    def get_db() -> Iterator[sqlite3.Connection]:
        """A fresh DB connection for each request, closed afterwards."""
        conn = connect(db_path)
        try:
            yield conn
        finally:
            conn.close()

    def get_token(authorization: str | None = Header(default=None)) -> str:
        """Extract <token> from 'Authorization: Bearer <token>' or fail with 401."""
        if not authorization:
            raise unauthorized()
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise unauthorized()
        return token

    def current_user(
        token: str = Depends(get_token), db: sqlite3.Connection = Depends(get_db)
    ) -> sqlite3.Row:
        """AUTHENTICATION: who is this? Valid, non-revoked session -> user row."""
        user = session_user(db, token)
        if user is None:
            raise unauthorized()
        return user

    def require_admin(user: sqlite3.Row = Depends(current_user)) -> sqlite3.Row:
        if not user["is_admin"]:
            raise HTTPException(status_code=403, detail="admin only")
        return user

    def record_event(
        db: sqlite3.Connection, kind: str, user_id: int, project_id: str | None
    ) -> dict:
        """Insert a revocation event inside the caller's open transaction."""
        op_id = uuid.uuid4().hex
        # Taken as the last step before COMMIT. perf_counter_ns: monotonic + high resolution;
        # only comparable with perf_counter_ns readings on the SAME machine.
        committed_mono_ns = time.perf_counter_ns()
        db.execute(
            "INSERT INTO revocation_events (op_id, kind, user_id, project_id, committed_mono_ns) "
            "VALUES (?, ?, ?, ?, ?)",
            (op_id, kind, user_id, project_id, committed_mono_ns),
        )
        return {"op_id": op_id, "kind": kind, "committed": True,
                "committed_mono_ns": committed_mono_ns}

    # --- HTTP endpoints ------------------------------------------------------------

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.post("/login")
    def login(body: LoginRequest, db: sqlite3.Connection = Depends(get_db)) -> dict:
        row = db.execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (body.username,)
        ).fetchone()
        if row is None or not verify_password(body.password, row["password_hash"]):
            raise HTTPException(status_code=401, detail="invalid credentials")
        token = secrets.token_urlsafe(32)
        with db:  # commits the transaction
            db.execute("INSERT INTO sessions (token, user_id) VALUES (?, ?)", (token, row["id"]))
        return {"token": token}

    @app.post("/logout")
    def logout(
        token: str = Depends(get_token),
        user: sqlite3.Row = Depends(current_user),
        db: sqlite3.Connection = Depends(get_db),
    ) -> dict:
        with db:
            db.execute("UPDATE sessions SET revoked = 1 WHERE token = ?", (token,))
        return {"status": "logged out"}

    @app.get("/projects/{project_id}/document")
    def read_document(
        project_id: str,
        user: sqlite3.Row = Depends(current_user),
        db: sqlite3.Connection = Depends(get_db),
    ) -> dict:
        project = db.execute(
            "SELECT id, document FROM projects WHERE id = ?", (project_id,)
        ).fetchone()
        if project is None:
            raise HTTPException(status_code=404, detail="project not found")

        # AUTHORIZATION: is this user allowed to read THIS project?
        # Queried from the DB on every request - nothing is cached in the token or memory,
        # so removing the membership row takes effect on the very next request.
        if not is_member(db, user["id"], project_id):
            raise HTTPException(status_code=403, detail="not a member of this project")

        return {"project_id": project["id"], "document": project["document"]}

    @app.post("/admin/projects/{project_id}/publish")
    async def admin_publish(
        project_id: str,
        body: PublishRequest,
        user: sqlite3.Row = Depends(require_admin),
        db: sqlite3.Connection = Depends(get_db),
    ) -> dict:
        if db.execute("SELECT 1 FROM projects WHERE id = ?", (project_id,)).fetchone() is None:
            raise HTTPException(status_code=404, detail="project not found")

        result = await hub.publish(project_id, body.body)

        # LAB-ONLY INSTRUMENTATION: "delivered_to" is the server's own ground truth, used
        # to sanity-check the lab. The tester must NOT use it for verdicts - a real target
        # app would never report this. Verdicts must come from what the tester observes
        # on its own sockets.
        usernames = [
            row["username"]
            for uid in result["delivered_to"]
            if (row := db.execute("SELECT username FROM users WHERE id = ?", (uid,)).fetchone())
        ]
        return {
            "msg_id": result["msg_id"],
            "server_seq": result["server_seq"],
            "delivered_to": sorted(usernames),
        }

    # --- revocation (secure in every mode) ----------------------------------------------

    def find_user_id(db: sqlite3.Connection, username: str) -> int:
        row = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="user not found")
        return row["id"]

    @app.post("/admin/projects/{project_id}/members")
    def add_member(
        project_id: str,
        body: RevokeMembershipRequest,  # same shape: {"username": ...}
        admin: sqlite3.Row = Depends(require_admin),
        db: sqlite3.Connection = Depends(get_db),
    ) -> dict:
        """Grant membership (an ordinary admin action). Lets repeated runs restore their setup."""
        user_id = find_user_id(db, body.username)
        if db.execute("SELECT 1 FROM projects WHERE id = ?", (project_id,)).fetchone() is None:
            raise HTTPException(status_code=404, detail="project not found")
        with db:
            cur = db.execute(
                "INSERT OR IGNORE INTO memberships (user_id, project_id) VALUES (?, ?)",
                (user_id, project_id),
            )
        if cur.rowcount == 0:
            raise HTTPException(status_code=409, detail="user is already a member")
        return {"status": "added"}

    @app.post("/admin/projects/{project_id}/revoke")
    def revoke_membership(
        project_id: str,
        body: RevokeMembershipRequest,
        admin: sqlite3.Row = Depends(require_admin),
        db: sqlite3.Connection = Depends(get_db),
    ) -> dict:
        user_id = find_user_id(db, body.username)
        if db.execute("SELECT 1 FROM projects WHERE id = ?", (project_id,)).fetchone() is None:
            raise HTTPException(status_code=404, detail="project not found")

        # ONE transaction: delete + event commit together or not at all.
        # The response is sent only after the commit, so "committed": true is literally true.
        with db:
            cur = db.execute(
                "DELETE FROM memberships WHERE user_id = ? AND project_id = ?",
                (user_id, project_id),
            )
            if cur.rowcount == 0:
                raise HTTPException(status_code=409, detail="user is not a member")  # rolls back
            return record_event(db, "membership_removal", user_id, project_id)

    @app.post("/admin/users/{username}/revoke-sessions")
    def revoke_sessions(
        username: str,
        admin: sqlite3.Row = Depends(require_admin),
        db: sqlite3.Connection = Depends(get_db),
    ) -> dict:
        user_id = find_user_id(db, username)
        with db:
            db.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (user_id,))
            return record_event(db, "session_revocation", user_id, None)

    @app.get("/test-state/{op_id}")
    def test_state(
        op_id: str,
        admin: sqlite3.Row = Depends(require_admin),
        db: sqlite3.Connection = Depends(get_db),
    ) -> dict:
        # LAB-ONLY INSTRUMENTATION: never present in real target apps. The tester may use it
        # only for timing diagnostics (e.g. commit time vs. observed delivery), never for verdicts.
        row = db.execute(
            "SELECT op_id, kind, user_id, project_id, committed_mono_ns "
            "FROM revocation_events WHERE op_id = ?",
            (op_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="unknown op_id")
        return dict(row)

    # --- WebSocket ---------------------------------------------------------------------

    @app.websocket("/projects/{project_id}/stream")
    async def stream(ws: WebSocket, project_id: str) -> None:
        await ws.accept()

        # Step 1: auth. The token arrives as the first message, never in the URL,
        # so it can't end up in access logs.
        try:
            first = await ws.receive_json()
        except (WebSocketDisconnect, ValueError):
            return
        is_auth = (
            isinstance(first, dict)
            and first.get("type") == "auth"
            and isinstance(first.get("token"), str)
        )
        user = None
        if is_auth:
            token = first["token"]
            db = connect(db_path)
            try:
                user = session_user(db, token)
            finally:
                db.close()
        if user is None:
            await ws.send_json({"type": "error", "code": "unauthenticated"})
            await ws.close(code=CLOSE_UNAUTHENTICATED)
            return

        # Step 2: subscribe, with a fresh membership check.
        try:
            second = await ws.receive_json()
        except (WebSocketDisconnect, ValueError):
            return
        db = connect(db_path)
        try:
            allowed = (
                isinstance(second, dict)
                and second.get("type") == "subscribe"
                and is_member(db, user["id"], project_id)
            )
        finally:
            db.close()
        if not allowed:
            await ws.send_json({"type": "error", "code": "forbidden"})
            await ws.close(code=CLOSE_FORBIDDEN)
            return

        conn = Connection(websocket=ws, user_id=user["id"], session_token=token)
        # Holding the send lock while registering guarantees "subscribed" is the first
        # thing the client sees, and that no message published right after is missed.
        async with conn.send_lock:
            hub.add(project_id, conn)
            await ws.send_json({"type": "subscribed", "project_id": project_id})

        # Step 3: keep the socket open until the client leaves. Client messages are ignored.
        try:
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            pass
        finally:
            hub.remove(project_id, conn)

    return app


def app_from_env() -> FastAPI:
    """Entry point for uvicorn --factory. DB file comes from REVOBENCH_DB (default lab.db)."""
    return create_app(os.environ.get("REVOBENCH_DB", "lab.db"))
