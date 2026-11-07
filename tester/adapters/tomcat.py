"""TomcatAdapter: Apache Tomcat under the revobench test webapp (experiments/manual/tomcat).

Target of CVE-2026-73180 (F4 lifecycle): after changeSessionId + logout, the fixed version
closes the subject's WebSocket; the vulnerable version leaves it open. The test webapp uses
container-managed FORM authentication, so the WS handshake is authenticated FROM the HTTP
session (cookie only) and the socket is bound to the session we then invalidate.

trigger = "logout": one revocation call that does /change-session then /logout, so R_ack is the
moment the logged-out state is established.

deny_http_read quirk: FORM auth serves the login PAGE (HTTP 200) for an unauthenticated read.
`read_protected` returns (200, denied=True) in that case, and the oracle's denied-flag path
treats it as denial.
"""

import asyncio
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidStatus

from tester.adapters.base import Session, Stream, TargetAdapter, nonce_from_body
from tester.clients import Received, now_ns


# A response body that contains j_security_check IS the FORM login page served by Tomcat for
# an unauthenticated request. We use that as the denied signal regardless of status code.
LOGIN_PAGE_MARKER = "j_security_check"


class TomcatStream(Stream):
    """One Tomcat WebSocket. receive_until surfaces broadcast text messages (any string)."""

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
            text = raw if isinstance(raw, str) else raw.decode(errors="replace")
            if text.startswith("DIAG "):
                continue  # diagnostic frame from the test endpoint; not a broadcast
            item = Received(now_ns(), text)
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


class TomcatAdapter(TargetAdapter):
    """Target under test: the revobench Tomcat webapp. Config: base_url, usernames per role."""

    session_revocation_is_global = False  # logout kills only the subject's session

    def __init__(
        self, config: dict, *, password_for: Callable[[str], str],
        secrets_sink: list[str] | None = None,
    ) -> None:
        self._base_url = config["base_url"].rstrip("/")
        self._ws_url = self._base_url.replace("https://", "wss://").replace("http://", "ws://") \
            + "/app/stream"
        self._usernames = dict(config["usernames"])
        self._password_for = password_for
        self._sink = secrets_sink if secrets_sink is not None else []
        self._clients: dict[str, httpx.AsyncClient] = {}
        self._admin_session: Session | None = None

    @classmethod
    def from_file(cls, path: str, *, password_for: Callable[[str], str],
                  secrets_sink: list[str] | None = None) -> "TomcatAdapter":
        config = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(config, password_for=password_for, secrets_sink=secrets_sink)

    def supported_triggers(self) -> set[str]:
        return {"logout"}

    def roles_invalidated_by(self, trigger: str) -> set[str]:
        return {"subject"} if trigger == "logout" else set()

    def extract_nonce(self, raw_message: Any) -> str | None:
        return nonce_from_body(raw_message) if isinstance(raw_message, str) else None

    def revoke_endpoint_for(self, trigger: str) -> str | None:
        return "/app/change-session + /app/logout" if trigger == "logout" else None

    async def login(self, role: str) -> Session:
        username = self._usernames[role]
        password = self._password_for(username)
        self._sink.append(password)
        client = httpx.AsyncClient(base_url=self._base_url, timeout=15.0,
                                   trust_env=False, follow_redirects=True)
        # FORM login: initial GET establishes the session; j_security_check completes auth.
        await client.get("/app/whoami")
        r = await client.post("/app/j_security_check",
                              data={"j_username": username, "j_password": password})
        r.raise_for_status()
        me = await client.get("/app/whoami")
        if me.status_code != 200 or LOGIN_PAGE_MARKER in me.text:
            await client.aclose()
            raise RuntimeError(f"{role}={username} FORM login failed")
        jsessionid = client.cookies.get("JSESSIONID") or ""
        self._sink.append(jsessionid)
        self._clients[role] = client
        session = Session(role=role, username=username, token=jsessionid, user_id=jsessionid)
        if role == "admin":
            self._admin_session = session
        return session

    async def restore(self, subject: Session) -> None:
        # A new FORM login per run starts from scratch; no server-side restore step needed.
        return None

    async def open_stream(self, session: Session) -> Stream:
        # Cookie-only handshake: Tomcat restores the principal from the session, so the socket
        # is an authenticated connection BOUND to that session (the key for CVE-2026-73180).
        ws = await connect(self._ws_url, open_timeout=10,
                           additional_headers=[("Cookie", f"JSESSIONID={session.token}")])
        return TomcatStream(ws)

    async def publish(self, admin_session: Session, body: str) -> dict:
        client = self._clients[admin_session.role]
        r = await client.post("/app/publish", params={"body": body})
        r.raise_for_status()
        return {"msg_id": None}  # test webapp doesn't mint msg ids

    async def read_protected(self, session: Session) -> tuple[int, bool | None]:
        """FORM-auth aware: denied=True when the response body is the login page itself."""
        client = self._clients.get(session.role)
        if client is None:
            # No session client (session was invalidated); use a bare client with the cookie.
            async with httpx.AsyncClient(base_url=self._base_url, timeout=15.0,
                                         trust_env=False, follow_redirects=True) as c:
                r = await c.get("/app/whoami",
                                cookies={"JSESSIONID": session.token} if session.token else None)
        else:
            r = await client.get("/app/whoami")
        denied = (LOGIN_PAGE_MARKER in r.text)
        return r.status_code, denied

    async def revoke(self, trigger: str, subject_session: Session) -> None:
        if trigger != "logout":
            raise ValueError(f"TomcatAdapter cannot perform trigger {trigger!r}")
        client = self._clients[subject_session.role]
        # The CVE precondition: changeSessionId AFTER the WebSocket handshake. Then logout
        # invalidates the session; the fixed version closes the bound socket on invalidate.
        (await client.post("/app/change-session")).raise_for_status()
        (await client.post("/app/logout")).raise_for_status()

    async def try_reopen_stream(self, old_session: Session) -> str:
        """Reconnect with the OLD JSESSIONID. After logout FORM auth refuses the WS upgrade
        (typically HTTP 302 to login.html or HTTP 403), which websockets raises as InvalidStatus."""
        try:
            ws = await connect(self._ws_url, open_timeout=10,
                               additional_headers=[("Cookie", f"JSESSIONID={old_session.token}")])
        except InvalidStatus as e:
            # Tomcat FORM-auth refuses an unauthenticated WS handshake by SERVING the login
            # page with HTTP 200 (not 101), which websockets raises as InvalidStatus. Any
            # non-101 status during the handshake means the socket was not accepted; we treat
            # 403 as explicit forbid and the common denial statuses (200 login page, 302
            # redirect, 401) as "unauthenticated".
            code = e.response.status_code
            if code == 403:
                return "forbidden"
            if code in (200, 302, 401):
                return "unauthenticated"
            return "error"
        except Exception:
            return "error"
        await ws.close()
        return "subscribed"

    async def aclose(self) -> None:
        for client in self._clients.values():
            try:
                await client.aclose()
            except Exception:
                pass
