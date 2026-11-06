"""Delivery-time authorization: the secure reference plus single-fault mutants.

Each ws_mode maps to a factory that builds the hub's authorize(conn, project_id) callback.
Every mutant differs from the secure version in exactly this ONE function; the subscribe-time
checks, the HTTP endpoints and the revocation endpoints are identical in all modes.
"""

import time
import weakref
from collections.abc import Callable

from lab_app.db import connect, is_member, session_user
from lab_app.hub import Authorize, Connection

DEFAULT_CACHE_TTL_MS = 3000


def make_secure(db_path: str, cache_ttl_ms: int) -> Authorize:
    """Reference (no fault): re-checks session AND membership fresh from SQLite on every send."""

    async def authorize(conn: Connection, project_id: str) -> bool:
        db = connect(db_path)
        try:
            user = session_user(db, conn.session_token)
            return (
                user is not None
                and user["id"] == conn.user_id
                and is_member(db, conn.user_id, project_id)
            )
        finally:
            db.close()

    return authorize


def make_vuln_subscribe_only(db_path: str, cache_ttl_ms: int) -> Authorize:
    """F1 - handshake-only authorization.

    Mechanism: access is checked once at subscribe; delivery never re-checks, so a revoked
    user keeps receiving on the socket they already have open.
    Imitates: Flagpost GHSA-p679-w29c-326x (authorization enforced only at WebSocket handshake).
    """

    async def authorize(conn: Connection, project_id: str) -> bool:
        return True  # FAULT: no delivery-time check at all

    return authorize


def make_vuln_stale_cache(db_path: str, cache_ttl_ms: int) -> Authorize:
    """F2 - cached authorization decision.

    Mechanism: each connection's last "allowed" decision (starting with the subscribe check)
    is reused for cache_ttl_ms before being re-checked, so revocation takes effect late.
    Imitates: Mattermost CVE-2026-9162 (cached authorization outlives a permission change).
    """
    secure = make_secure(db_path, cache_ttl_ms)
    ttl_ns = cache_ttl_ms * 1_000_000
    # conn -> (decision, when it was decided). Weak keys: entries vanish with the connection.
    cache: weakref.WeakKeyDictionary[Connection, tuple[bool, int]] = weakref.WeakKeyDictionary()

    async def authorize(conn: Connection, project_id: str) -> bool:
        now = time.perf_counter_ns()
        decision, decided_at = cache.get(conn, (True, conn.authorized_at_ns))
        if now - decided_at < ttl_ns:
            return decision  # FAULT: trusts an old answer
        decision = await secure(conn, project_id)
        cache[conn] = (decision, now)
        return decision

    return authorize


def make_vuln_ignore_logout(db_path: str, cache_ttl_ms: int) -> Authorize:
    """F3 - live session survives session revocation.

    Mechanism: delivery re-checks project membership but never checks whether the session
    was revoked, so logging out (or revoking sessions) does not stop the open socket.
    Imitates: OpenClaw CVE-2026-34503 (live WebSocket session survives token revocation).
    """

    async def authorize(conn: Connection, project_id: str) -> bool:
        db = connect(db_path)
        try:
            # FAULT: no session_user() check - only membership.
            return is_member(db, conn.user_id, project_id)
        finally:
            db.close()

    return authorize


MODES: dict[str, Callable[[str, int], Authorize]] = {
    "secure": make_secure,
    "vuln_subscribe_only": make_vuln_subscribe_only,
    "vuln_stale_cache": make_vuln_stale_cache,
    "vuln_ignore_logout": make_vuln_ignore_logout,
}


def build_authorize(ws_mode: str, db_path: str, cache_ttl_ms: int) -> Authorize:
    try:
        factory = MODES[ws_mode]
    except KeyError:
        raise ValueError(f"unsupported ws_mode {ws_mode!r}; supported: {list(MODES)}") from None
    return factory(db_path, cache_ttl_ms)
