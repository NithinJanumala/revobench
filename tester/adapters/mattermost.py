"""MattermostAdapter: a real Mattermost server behind the TargetAdapter interface.

Endpoints verified in experiments/manual/mattermost/repro.py and the Mattermost v4 OpenAPI:
  POST /api/v4/users/login                        (token in the "Token" response header)
  GET  /api/v4/teams/name/{team}/channels/name/{channel}
  POST /api/v4/channels/{id}/members              (restore / ensure membership)
  POST /api/v4/posts                              (publish)
  GET  /api/v4/channels/{id}/posts                (read_protected)
  POST /api/v4/users/sessions/revoke/all          (global_session_revocation)
  POST /api/v4/users/{id}/sessions/revoke/all     (session_revocation, per-user)
Stream: ws /api/v4/websocket + authentication_challenge; "posted" events carry the post.
"""

import asyncio
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed

from tester.adapters.base import Session, Stream, TargetAdapter, nonce_from_body
from tester.clients import Received, now_ns

GLOBAL = "global_session_revocation"
PER_USER = "session_revocation"


def _safe_json(raw: str | bytes) -> Any:
    try:
        return json.loads(raw)
    except ValueError:
        return None


class MattermostStream(Stream):
    """One Mattermost WebSocket. receive_until surfaces only raw 'posted' events."""

    def __init__(self, ws) -> None:
        self._ws = ws
        self.received: list[Received] = []
        self.closed = False
        self.closed_t_ns: int | None = None
        self.close_code: int | None = None

    async def receive_until(self, predicate, timeout_ms: int) -> list[Received]:
        window: list[Received] = []
        if self.closed:
            return window
        deadline = now_ns() + int(timeout_ms * 1_000_000)
        while True:
            remaining = (deadline - now_ns()) / 1e9
            if remaining <= 0:
                break
            try:
                raw = await asyncio.wait_for(self._ws.recv(), timeout=remaining)
            except TimeoutError:
                break
            except ConnectionClosed as e:
                self.closed, self.closed_t_ns = True, now_ns()
                self.close_code = e.rcvd.code if e.rcvd else None
                break
            msg = _safe_json(raw)
            if not (isinstance(msg, dict) and msg.get("event") == "posted"):
                continue  # ignore hello/status/typing/presence
            item = Received(now_ns(), msg)  # raw posted event; nonce read via adapter
            window.append(item)
            self.received.append(item)
            if predicate(item.data):
                break
        return window

    async def close(self) -> None:
        try:
            await self._ws.close()
        except Exception:
            pass


class MattermostAdapter(TargetAdapter):
    def __init__(
        self, config: dict, *, password_for: Callable[[str], str],
        secrets_sink: list[str] | None = None,
    ) -> None:
        self._base_url = config["base_url"].rstrip("/")
        self._ws_url = self._base_url.replace("https://", "wss://").replace("http://", "ws://") + \
            "/api/v4/websocket"
        self._team = config["team_name"]
        self._channel = config["channel_name"]
        self._usernames = dict(config["usernames"])  # {"subject":..,"control":..,"admin":..}
        self._http = httpx.AsyncClient(base_url=self._base_url, timeout=15.0, trust_env=False)
        self._password_for = password_for
        self._sink = secrets_sink if secrets_sink is not None else []
        self._admin_session: Session | None = None
        self._channel_id: str | None = None

    @classmethod
    def from_file(cls, path: str, *, password_for: Callable[[str], str],
                  secrets_sink: list[str] | None = None) -> "MattermostAdapter":
        config = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(config, password_for=password_for, secrets_sink=secrets_sink)

    @staticmethod
    def _auth(token: str) -> dict:
        return {"Authorization": f"Bearer {token}"}

    def supported_triggers(self) -> set[str]:
        return {GLOBAL, PER_USER}

    def roles_invalidated_by(self, trigger: str) -> set[str]:
        if trigger == GLOBAL:
            return {"subject", "control", "admin"}  # kills every session, admin's included
        if trigger == PER_USER:
            return {"subject"}
        return set()

    def extract_nonce(self, raw_message) -> str | None:
        if not (isinstance(raw_message, dict) and raw_message.get("event") == "posted"):
            return None
        try:
            post = json.loads(raw_message["data"]["post"])
        except (KeyError, TypeError, ValueError):
            return None
        if self._channel_id is not None and post.get("channel_id") != self._channel_id:
            return None  # a post in a different channel
        return nonce_from_body(post.get("message"))

    async def login(self, role: str) -> Session:
        username = self._usernames[role]
        password = self._password_for(username)
        self._sink.append(password)
        r = await self._http.post("/api/v4/users/login",
                                  json={"login_id": username, "password": password})
        r.raise_for_status()
        token = r.headers["Token"]
        self._sink.append(token)
        session = Session(role=role, username=username, token=token, user_id=r.json()["id"])
        if role == "admin":
            self._admin_session = session
        return session

    async def _admin(self) -> Session:
        if self._admin_session is None:
            self._admin_session = await self.login("admin")
        return self._admin_session

    async def _cid(self) -> str:
        if self._channel_id is None:
            admin = await self._admin()
            r = await self._http.get(
                f"/api/v4/teams/name/{self._team}/channels/name/{self._channel}",
                headers=self._auth(admin.token),
            )
            r.raise_for_status()
            self._channel_id = r.json()["id"]
        return self._channel_id

    async def restore(self, subject: Session) -> None:
        # Session triggers do not change channel membership, so ensuring it is idempotent.
        admin = await self._admin()
        cid = await self._cid()
        await self._http.post(f"/api/v4/channels/{cid}/members",
                              json={"user_id": subject.user_id}, headers=self._auth(admin.token))

    async def _open(self, token: str, timeout_ms: int) -> tuple[MattermostStream | None, str]:
        """Connect + authenticate. Returns (stream, result) where result is
        subscribed|unauthenticated|timeout|error."""
        try:
            ws = await connect(self._ws_url, proxy=None, open_timeout=timeout_ms / 1000,
                               max_size=None)
            await ws.send(json.dumps(
                {"seq": 1, "action": "authentication_challenge", "data": {"token": token}}
            ))
        except Exception:
            return None, "error"
        deadline = now_ns() + int(timeout_ms * 1_000_000)
        while now_ns() < deadline:
            try:
                raw = await asyncio.wait_for(ws.recv(), timeout=(deadline - now_ns()) / 1e9)
            except TimeoutError:
                break
            except ConnectionClosed:
                return None, "unauthenticated"  # server refused the token
            msg = _safe_json(raw)
            if isinstance(msg, dict) and msg.get("event") == "hello":
                return MattermostStream(ws), "subscribed"
        try:
            await ws.close()
        except Exception:
            pass
        return None, "timeout"

    async def open_stream(self, session: Session) -> Stream:
        stream, result = await self._open(session.token, 10000)
        if result != "subscribed" or stream is None:
            raise RuntimeError(f"subscribe failed: {result}")
        return stream

    async def try_reopen_stream(self, old_session: Session) -> str:
        stream, result = await self._open(old_session.token, 10000)
        if stream is not None:
            await stream.close()
        return result if result in ("subscribed", "unauthenticated") else "error"

    async def publish(self, admin_session: Session, body: str) -> dict:
        cid = await self._cid()
        r = await self._http.post("/api/v4/posts", json={"channel_id": cid, "message": body},
                                  headers=self._auth(admin_session.token))
        r.raise_for_status()
        return {"msg_id": r.json().get("id")}

    async def read_protected(self, session: Session) -> tuple[int, bool | None]:
        cid = await self._cid()
        r = await self._http.get(f"/api/v4/channels/{cid}/posts", params={"per_page": 1},
                                 headers=self._auth(session.token))
        return r.status_code, None

    def revoke_endpoint_for(self, trigger: str) -> str | None:
        if trigger == GLOBAL:
            return "/api/v4/users/sessions/revoke/all"
        if trigger == PER_USER:
            return "/api/v4/users/{user_id}/sessions/revoke/all"
        return None

    async def revoke(self, trigger: str, subject_session: Session) -> None:
        admin = await self._admin()
        if trigger == GLOBAL:
            r = await self._http.post("/api/v4/users/sessions/revoke/all",
                                      headers=self._auth(admin.token))
        elif trigger == PER_USER:
            r = await self._http.post(
                f"/api/v4/users/{subject_session.user_id}/sessions/revoke/all",
                headers=self._auth(admin.token))
        else:
            raise ValueError(f"MattermostAdapter cannot perform trigger {trigger!r}")
        r.raise_for_status()

    async def aclose(self) -> None:
        await self._http.aclose()
