"""Black-box clients: talk to a target ONLY through its public HTTP and WebSocket interface."""

import asyncio
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx
from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import ConnectionClosed


def now_ns() -> int:
    """Client-side clock. All tester timing uses this.

    perf_counter_ns is monotonic AND high resolution everywhere. time.monotonic_ns() only
    ticks every ~15.6 ms on Windows, which is too coarse for grace-window measurements.
    """
    return time.perf_counter_ns()


class HttpClient:
    """Thin async wrapper over the target's HTTP API. Use as: async with HttpClient(url) as h."""

    def __init__(self, base_url: str, timeout_s: float = 10.0) -> None:
        # trust_env=False: talk to the target directly, never via a proxy from env vars.
        self._http = httpx.AsyncClient(base_url=base_url, timeout=timeout_s, trust_env=False)

    async def __aenter__(self) -> "HttpClient":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._http.aclose()

    async def aclose(self) -> None:
        await self._http.aclose()

    @staticmethod
    def _auth(token: str) -> dict:
        return {"Authorization": f"Bearer {token}"}

    async def login(self, username: str, password: str) -> str:
        r = await self._http.post("/login", json={"username": username, "password": password})
        r.raise_for_status()
        return r.json()["token"]

    async def read_document(self, token: str, project_id: str) -> int:
        r = await self._http.get(f"/projects/{project_id}/document", headers=self._auth(token))
        return r.status_code

    async def publish(self, admin_token: str, project_id: str, body: str) -> dict:
        r = await self._http.post(
            f"/admin/projects/{project_id}/publish", json={"body": body},
            headers=self._auth(admin_token),
        )
        r.raise_for_status()
        return r.json()

    async def add_member(self, admin_token: str, project_id: str, username: str) -> int:
        """Grant membership. Returns the status code (200 added, 409 already a member)."""
        r = await self._http.post(
            f"/admin/projects/{project_id}/members", json={"username": username},
            headers=self._auth(admin_token),
        )
        return r.status_code

    async def revoke_membership(self, admin_token: str, project_id: str, username: str) -> dict:
        r = await self._http.post(
            f"/admin/projects/{project_id}/revoke", json={"username": username},
            headers=self._auth(admin_token),
        )
        r.raise_for_status()
        return r.json()

    async def revoke_sessions(self, admin_token: str, username: str) -> dict:
        r = await self._http.post(
            f"/admin/users/{username}/revoke-sessions", headers=self._auth(admin_token)
        )
        r.raise_for_status()
        return r.json()


@dataclass
class Received:
    t_mono_ns: int  # when THIS client got the message
    data: Any       # parsed JSON (or the raw text if it wasn't JSON)


class WsClient:
    """One WebSocket connection. Every wait has a deadline, so nothing can block forever."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.ws: ClientConnection | None = None
        self.received: list[Received] = []  # everything ever received, in order
        self.close_code: int | None = None  # close code sent by the server, if any
        self.closed = False                  # True once the connection is closed
        self.closed_t_ns: int | None = None  # when THIS client noticed the close

    async def connect(self, timeout_ms: int = 5000) -> None:
        # proxy=None: connect directly, never via a proxy from env vars.
        self.ws = await connect(self.url, proxy=None, open_timeout=timeout_ms / 1000)

    async def auth(self, token: str) -> None:
        await self._send({"type": "auth", "token": token})

    async def subscribe(self, timeout_ms: int = 5000) -> str:
        """Returns "subscribed", the server's error code, "closed:<code>" or "timeout"."""
        try:
            await self._send({"type": "subscribe"})
        except ConnectionClosed:
            pass  # the server may already have rejected our auth; read why below
        msgs = await self.receive_until(lambda m: True, timeout_ms)  # first message only
        if msgs:
            m = msgs[0].data
            if isinstance(m, dict) and m.get("type") == "subscribed":
                return "subscribed"
            if isinstance(m, dict) and m.get("type") == "error":
                await self.receive_until(lambda m: False, 500)  # pick up the close code
                return str(m.get("code"))
        if self.close_code is not None:
            return f"closed:{self.close_code}"
        return "timeout"

    async def receive_until(
        self, predicate: Callable[[Any], bool], timeout_ms: int
    ) -> list[Received]:
        """Collect messages until predicate(message) is True, the socket closes, or timeout_ms
        passes - whichever comes first. Returns the messages received in this window."""
        window: list[Received] = []
        if self.ws is None or self.closed:
            return window
        deadline = now_ns() + int(timeout_ms * 1_000_000)
        while True:
            remaining_s = (deadline - now_ns()) / 1e9
            if remaining_s <= 0:
                break
            try:
                raw = await asyncio.wait_for(self.ws.recv(), timeout=remaining_s)
            except TimeoutError:
                break  # window over, nothing more arrived
            except ConnectionClosed as e:
                self.closed, self.closed_t_ns = True, now_ns()
                self.close_code = e.rcvd.code if e.rcvd else None
                break
            item = Received(t_mono_ns=now_ns(), data=_parse(raw))
            window.append(item)
            self.received.append(item)
            if predicate(item.data):
                break
        return window

    async def close(self) -> None:
        if self.ws is not None:
            await self.ws.close()

    async def _send(self, obj: dict) -> None:
        assert self.ws is not None, "call connect() first"
        await self.ws.send(json.dumps(obj))


def _parse(raw: str | bytes) -> Any:
    try:
        return json.loads(raw)
    except ValueError:
        return raw
