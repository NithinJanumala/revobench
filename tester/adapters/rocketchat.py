"""RocketChatAdapter: Rocket.Chat under CVE-2026-45757 (F7 HTTP-token).

The advisory: users deactivated via users.deactivateIdle keep using already-issued login tokens.
Policy: channels=["http"], trigger="user_deactivation", expected_after=["deny_http_read"].

The adapter is HTTP-only. The scenario engine still opens a "stream" to probe delivery, but
with channels=["http"] the oracle has no WebSocket requirements, so delivery via WS isn't
judged. We provide a minimal DummyStream so the scenario's probe train can run without error.
"""

import asyncio
import json
import os
import secrets
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from tester.adapters.base import Session, Stream, TargetAdapter
from tester.clients import Received, now_ns

DEACTIVATE_IDLE = "/api/v1/users.deactivateIdle"
READ_ENDPOINT = "/api/v1/me"

# Role -> env var holding its password. RC's bootstrap admin uses a lab-specific name; the
# subject username is minted per run so a per-username env lookup wouldn't work.
DEFAULT_PW_ENV = {
    "subject": "REVOBENCH_PW_RC_SUBJECT",
    "control": "REVOBENCH_PW_RC_CONTROL",
    "admin": "REVOBENCH_PW_RC_ADMIN",
}


class DummyStream(Stream):
    """Receives nothing. Scenario still calls receive_until and close; both are safe no-ops."""

    def __init__(self) -> None:
        self.received: list[Received] = []
        self.closed = False
        self.closed_t_ns: int | None = None
        self.close_code: int | None = None

    async def receive_until(self, predicate, timeout_ms: int) -> list[Received]:
        await asyncio.sleep(min(timeout_ms, 50) / 1000.0)
        return []

    async def close(self) -> None:
        return None


class RocketChatAdapter(TargetAdapter):
    """Config: base_url, usernames per role (admin must be a Rocket.Chat admin)."""

    session_revocation_is_global = False  # deactivateIdle only touches its target role

    def __init__(
        self, config: dict, *, password_for: Callable[[str], str] | None = None,
        secrets_sink: list[str] | None = None,
    ) -> None:
        self._base_url = config["base_url"].rstrip("/")
        self._usernames = dict(config["usernames"])
        # Passwords are resolved by ROLE from env (DEFAULT_PW_ENV), so the dynamic subject
        # username doesn't need its own env var and the bootstrap admin uses its lab-specific one.
        self._pw_env = dict(config.get("pw_env", DEFAULT_PW_ENV))
        self._sink = secrets_sink if secrets_sink is not None else []
        self._http = httpx.AsyncClient(base_url=self._base_url, timeout=30.0, trust_env=False)
        self._subject_role_name: str | None = None  # the built-in role we scope deactivateIdle to

    def _password_for_role(self, role: str) -> str:
        var = self._pw_env[role]
        v = os.environ.get(var)
        if not v:
            raise RuntimeError(f"set {var} for Rocket.Chat {role}")
        return v

    @classmethod
    def from_file(cls, path: str, *, password_for: Callable[[str], str],
                  secrets_sink: list[str] | None = None) -> "RocketChatAdapter":
        config = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(config, password_for=password_for, secrets_sink=secrets_sink)

    def supported_triggers(self) -> set[str]:
        return {"user_deactivation"}

    def roles_invalidated_by(self, trigger: str) -> set[str]:
        # deactivateIdle is scoped to the subject's built-in role; the admin has "admin", the
        # control stays active, so nothing else is invalidated.
        return {"subject"} if trigger == "user_deactivation" else set()

    def extract_nonce(self, raw_message: Any) -> str | None:
        return None  # no WebSocket here

    def revoke_endpoint_for(self, trigger: str) -> str | None:
        return DEACTIVATE_IDLE if trigger == "user_deactivation" else None

    @staticmethod
    def _auth(session: Session) -> dict:
        return {"X-Auth-Token": session.token, "X-User-Id": session.user_id or ""}

    async def _api_login(self, username: str, password: str) -> tuple[str, str]:
        r = await self._http.post("/api/v1/login",
                                  json={"user": username, "password": password})
        r.raise_for_status()
        d = r.json()["data"]
        return d["authToken"], d["userId"]

    async def login(self, role: str) -> Session:
        base_username = self._usernames[role]
        if role == "subject":
            # Create a fresh subject per run with the built-in "user" role, so each run has
            # a clean deactivatable user (the previous run's subject is now deactivated).
            admin_password = self._password_for_role("admin")
            admin_tok, admin_uid = await self._api_login(self._usernames["admin"], admin_password)
            admin_hdr = {"X-Auth-Token": admin_tok, "X-User-Id": admin_uid}
            self._sink.append(admin_password)
            self._sink.append(admin_tok)
            username = f"{base_username}_{secrets.token_hex(4)}"
            password = self._password_for_role("subject")
            self._sink.append(password)
            r = await self._http.post("/api/v1/users.create", headers=admin_hdr, json={
                "username": username, "email": f"{username}@example.com", "name": username,
                "password": password, "roles": ["user"], "verified": True,
                "requirePasswordChange": False,
            })
            r.raise_for_status()
            self._subject_role_name = "user"
            token, user_id = await self._api_login(username, password)
            self._sink.append(token)
            return Session(role=role, username=username, token=token, user_id=user_id)

        username = base_username
        password = self._password_for_role(role)
        self._sink.append(password)

        # The control account must exist AND be outside deactivateIdle's scope. Create her
        # on first use with the built-in 'admin' role so role=user deactivations spare her.
        if role == "control":
            admin_password = self._password_for_role("admin")
            self._sink.append(admin_password)
            admin_tok, admin_uid = await self._api_login(self._usernames["admin"], admin_password)
            self._sink.append(admin_tok)
            admin_hdr = {"X-Auth-Token": admin_tok, "X-User-Id": admin_uid}
            r = await self._http.post("/api/v1/users.create", headers=admin_hdr, json={
                "username": username, "email": f"{username}@example.com", "name": username,
                "password": password, "roles": ["admin"], "verified": True,
                "requirePasswordChange": False,
            })
            # 400/409: already exists -> fine (idempotent).
            if r.status_code not in (200, 400, 409):
                r.raise_for_status()

        token, user_id = await self._api_login(username, password)
        self._sink.append(token)
        return Session(role=role, username=username, token=token, user_id=user_id)

    async def restore(self, subject: Session) -> None:
        # No-op: each run creates a fresh subject in login(); nothing to undo between runs.
        return None

    async def open_stream(self, session: Session) -> Stream:
        return DummyStream()

    async def publish(self, admin_session: Session, body: str) -> dict:
        # Policy has no WS requirements; probes aren't delivered anywhere. Record and move on.
        return {"msg_id": None}

    async def read_protected(self, session: Session) -> tuple[int, bool | None]:
        r = await self._http.get(READ_ENDPOINT, headers=self._auth(session))
        return r.status_code, None  # Rocket.Chat returns 401 directly; no denial-page trick

    async def revoke(self, trigger: str, subject_session: Session) -> None:
        if trigger != "user_deactivation":
            raise ValueError(f"RocketChatAdapter cannot perform trigger {trigger!r}")
        admin_tok, admin_uid = await self._api_login(
            self._usernames["admin"], self._password_for_role("admin"))
        r = await self._http.post(DEACTIVATE_IDLE,
                                  headers={"X-Auth-Token": admin_tok, "X-User-Id": admin_uid},
                                  json={"daysIdle": 0, "role": self._subject_role_name or "user"})
        r.raise_for_status()

    async def try_reopen_stream(self, old_session: Session) -> str:
        # HTTP-only policy: the oracle doesn't check reconnect. Return a benign placeholder
        # that the oracle treats as "no observation checked".
        return "error"

    async def aclose(self) -> None:
        await self._http.aclose()
