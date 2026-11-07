"""The adapter interface: the common vocabulary the scenario engine speaks to any target.

`run_revoke` only ever calls these methods, so it never knows which system is underneath.
Each concrete adapter translates them into one system's HTTP/WebSocket dialect.
"""

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from tester.clients import Received


@dataclass
class Session:
    """A logged-in role. `username` is the real identity (used to label observations)."""

    role: str                   # "subject" | "control" | "admin"
    username: str
    token: str
    user_id: str | None = None  # target-specific id, when a target needs one


class Stream(ABC):
    """A subscribed live connection. Stores the raw messages it received and tracks close,
    exactly as WsClient does. The scenario reads nonces via TargetAdapter.extract_nonce."""

    received: list[Received]
    closed: bool
    closed_t_ns: int | None
    close_code: int | None

    @abstractmethod
    async def receive_until(self, predicate: Callable[[Any], bool], timeout_ms: int) -> list[Received]:
        ...

    @abstractmethod
    async def close(self) -> None:
        ...


class TargetAdapter(ABC):
    """One system under test, behind the tester's common vocabulary."""

    ROLES = ("subject", "control", "admin")

    @abstractmethod
    async def login(self, role: str) -> Session:
        """Authenticate the given role; return its Session (records password+token for leak-checks)."""

    @abstractmethod
    async def open_stream(self, session: Session) -> Stream:
        """Connect + authenticate + subscribe to the protected resource. Raises on failure."""

    @abstractmethod
    async def publish(self, admin_session: Session, body: str) -> dict:
        """Publish `body` to the protected resource. May return {"msg_id": ...}."""

    @abstractmethod
    async def revoke(self, trigger: str, subject_session: Session) -> None:
        """Perform the revocation. The scenario records t_ack around this call."""

    @abstractmethod
    async def restore(self, subject: Session) -> None:
        """Make the subject authorized again (idempotent). No-op where a fresh login suffices."""

    @abstractmethod
    async def read_protected(self, session: Session) -> tuple[int, bool | None]:
        """Read the protected resource over plain HTTP; return (status_code, denied).
        `denied=True` lets an adapter report a semantic denial that a bare status code misses
        (e.g. Tomcat FORM auth serving the login PAGE with HTTP 200 for unauthenticated reads).
        `denied=None` means "no semantic signal; judge by status_code alone"."""

    @abstractmethod
    async def try_reopen_stream(self, old_session: Session) -> str:
        """Attempt a fresh subscribe with `old_session`. Returns one of:
        "subscribed" | "forbidden" | "unauthenticated" | "error"."""

    def revoke_endpoint_for(self, trigger: str) -> str | None:
        """The exact HTTP endpoint path used by revoke(trigger, ...), recorded in evidence."""
        return None

    @abstractmethod
    def roles_invalidated_by(self, trigger: str) -> set[str]:
        """Which roles' sessions this trigger also kills (e.g. a global revoke kills all three)."""

    @abstractmethod
    def extract_nonce(self, raw_message: Any) -> str | None:
        """The probe/pre nonce carried by a raw delivered message, or None if it carries none
        (a non-probe message, or one for a different resource)."""

    @abstractmethod
    def supported_triggers(self) -> set[str]:
        """Trigger values this adapter can perform."""

    async def aclose(self) -> None:
        """Release held resources. Default no-op."""


def nonce_from_body(body: Any) -> str | None:
    """Shared body convention: 'probe:<k>:<nonce>' or 'pre:<nonce>' -> <nonce>; else None."""
    if not isinstance(body, str):
        return None
    parts = body.split(":")
    if len(parts) == 3 and parts[0] == "probe" and parts[1].isdigit():
        return parts[2]
    if len(parts) == 2 and parts[0] == "pre":
        return parts[1]
    return None
