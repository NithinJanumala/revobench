"""In-memory fan-out hub: tracks WebSocket subscribers per project and delivers messages."""

import asyncio
import itertools
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from fastapi import WebSocket


@dataclass(eq=False)  # eq=False -> compared/hashed by identity, so it can live in a set
class Connection:
    websocket: WebSocket
    user_id: int
    session_token: str
    # When the subscribe-time authorization check passed (perf_counter_ns: monotonic, high resolution).
    authorized_at_ns: int = field(default_factory=time.perf_counter_ns)
    # Only one coroutine may send on a socket at a time; this lock enforces that.
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


# authorize(conn, project_id) -> True if this connection may receive this project's data NOW.
Authorize = Callable[[Connection, str], Awaitable[bool]]


class Hub:
    def __init__(self, authorize: Authorize) -> None:
        self.subscribers: dict[str, set[Connection]] = {}
        self._authorize = authorize
        self._seq = itertools.count(1)  # global, strictly increasing server_seq

    def add(self, project_id: str, conn: Connection) -> None:
        self.subscribers.setdefault(project_id, set()).add(conn)

    def remove(self, project_id: str, conn: Connection) -> None:
        subs = self.subscribers.get(project_id)
        if subs is not None:
            subs.discard(conn)
            if not subs:
                del self.subscribers[project_id]

    async def publish(self, project_id: str, body: str) -> dict:
        msg = {
            "type": "message",
            "msg_id": uuid.uuid4().hex,
            "project_id": project_id,
            "body": body,
            "server_seq": next(self._seq),
            "created_mono_ns": time.perf_counter_ns(),
        }
        delivered_to: list[int] = []

        # Iterate over a snapshot: the set may change while we await below.
        for conn in list(self.subscribers.get(project_id, ())):
            try:
                # DELIVERY-TIME AUTHORIZATION: asked for every subscriber, for every message.
                if not await self._authorize(conn, project_id):
                    continue
                async with conn.send_lock:
                    await conn.websocket.send_json(msg)
                delivered_to.append(conn.user_id)
            except Exception:
                # Socket is dead (client vanished) or the auth check itself failed.
                # Drop it (fail closed) and keep going: one bad connection must never
                # stop delivery to the others.
                self.remove(project_id, conn)

        return {**msg, "delivered_to": delivered_to}
