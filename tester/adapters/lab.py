"""LabAdapter: the revobench lab app behind the TargetAdapter interface."""

from collections.abc import Callable

from tester.adapters.base import Session, Stream, TargetAdapter, nonce_from_body
from tester.clients import HttpClient, Received, WsClient


def lab_password(username: str) -> str:
    return f"pass-{username}"


def _project_id(resource: str) -> str:
    prefix = "project:"
    if not resource.startswith(prefix) or len(resource) == len(prefix):
        raise ValueError(f"resource must look like 'project:<id>', got {resource!r}")
    return resource[len(prefix):]


def _ws_url(base_url: str, project: str) -> str:
    return base_url.replace("https://", "wss://").replace("http://", "ws://") + \
        f"/projects/{project}/stream"


class LabStream(Stream):
    """Wraps a WsClient, delegating receive/close so WsClient stays the single transport."""

    def __init__(self, ws: WsClient) -> None:
        self._ws = ws

    @property
    def received(self) -> list[Received]:
        return self._ws.received

    @property
    def closed(self) -> bool:
        return self._ws.closed

    @property
    def closed_t_ns(self) -> int | None:
        return self._ws.closed_t_ns

    @property
    def close_code(self) -> int | None:
        return self._ws.close_code

    async def receive_until(self, predicate, timeout_ms: int) -> list[Received]:
        return await self._ws.receive_until(predicate, timeout_ms)

    async def close(self) -> None:
        await self._ws.close()


class LabAdapter(TargetAdapter):
    def __init__(
        self, base_url: str, *, subject: str, control: str, admin: str = "priya",
        resource: str, password_for: Callable[[str], str] = lab_password,
        secrets_sink: list[str] | None = None,
    ) -> None:
        self._http = HttpClient(base_url)
        self._project = _project_id(resource)
        self._ws_url = _ws_url(base_url, self._project)
        self._usernames = {"subject": subject, "control": control, "admin": admin}
        self._password_for = password_for
        self._sink = secrets_sink if secrets_sink is not None else []
        self._admin_session: Session | None = None

    def supported_triggers(self) -> set[str]:
        return {"membership_removal", "session_revocation"}

    def roles_invalidated_by(self, trigger: str) -> set[str]:
        # Per-subject session revoke kills only the subject's session; membership removal kills
        # no sessions (it withdraws authorization). Neither touches admin or control.
        return {"subject"} if trigger == "session_revocation" else set()

    def extract_nonce(self, raw_message) -> str | None:
        return nonce_from_body(raw_message.get("body")) if isinstance(raw_message, dict) else None

    async def login(self, role: str) -> Session:
        username = self._usernames[role]
        password = self._password_for(username)
        self._sink.append(password)
        token = await self._http.login(username, password)
        self._sink.append(token)
        session = Session(role=role, username=username, token=token)
        if role == "admin":
            self._admin_session = session
        return session

    async def _admin(self) -> Session:
        if self._admin_session is None:
            self._admin_session = await self.login("admin")
        return self._admin_session

    async def restore(self, subject: Session) -> None:
        admin = await self._admin()
        status = await self._http.add_member(admin.token, self._project, subject.username)
        if status not in (200, 409):  # 409 = already a member -> fine
            raise RuntimeError(f"restore failed: add_member returned {status}")

    async def open_stream(self, session: Session) -> Stream:
        ws = WsClient(self._ws_url)
        await ws.connect()
        await ws.auth(session.token)
        result = await ws.subscribe()
        if result != "subscribed":
            await ws.close()
            raise RuntimeError(f"subscribe failed: {result}")
        return LabStream(ws)

    async def publish(self, admin_session: Session, body: str) -> dict:
        return await self._http.publish(admin_session.token, self._project, body)

    async def read_protected(self, session: Session) -> tuple[int, bool | None]:
        return await self._http.read_document(session.token, self._project), None

    def revoke_endpoint_for(self, trigger: str) -> str | None:
        if trigger == "membership_removal":
            return f"/admin/projects/{self._project}/revoke"
        if trigger == "session_revocation":
            return "/admin/users/{username}/revoke-sessions"
        return None

    async def revoke(self, trigger: str, subject_session: Session) -> None:
        admin = await self._admin()
        if trigger == "membership_removal":
            await self._http.revoke_membership(admin.token, self._project, subject_session.username)
        elif trigger == "session_revocation":
            await self._http.revoke_sessions(admin.token, subject_session.username)
        else:
            raise ValueError(f"LabAdapter cannot perform trigger {trigger!r}")

    async def try_reopen_stream(self, old_session: Session) -> str:
        ws = WsClient(self._ws_url)
        try:
            await ws.connect()
            await ws.auth(old_session.token)
            result = await ws.subscribe()
        except Exception:
            await ws.close()
            return "error"
        await ws.close()
        if result in ("subscribed", "forbidden", "unauthenticated"):
            return result
        return "error"  # "closed:<n>", "timeout", or anything unexpected

    async def aclose(self) -> None:
        await self._http.aclose()
