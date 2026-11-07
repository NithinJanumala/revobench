"""Scenarios: drive a TargetAdapter through a revocation and RECORD what happens. No verdicts.

The engine is generic: `run_revoke(adapter, policy, target_label)` speaks only the adapter
vocabulary, so the same steps run against the lab app or Mattermost. All times are tester-side
now_ns() readings.

Observation events (subject = whose action/socket, by username):
  login, setup_membership, ws_subscribe, pre_probe_publish, pre_probe_result, http_read_before,
  revoke_ack (t = when the revoke response arrived = R_ack),
  admin_relogin / ws_resubscribe (only when the trigger also killed those roles' sessions),
  probe_publish (t = send time; detail k, nonce, t_publish_resp),
  ws_message (t = receive time; detail kind/k/nonce) for every post after R_ack,
  ws_closed (t = when the close was noticed; close_code), ws_listen_end (still_open),
  http_read_after, ws_reconnect (t = send time, both after the grace deadline).
"""

import asyncio
import secrets
from collections.abc import Callable
from typing import Any

from tester.adapters.base import Stream, TargetAdapter
from tester.adapters.lab import LabAdapter, lab_password  # noqa: F401 (re-exported for the CLI)
from tester.clients import Received, now_ns
from tester.observe import Observation, ScenarioRun
from tester.policy import Policy, policy_hash

LAB_ADMIN = "priya"
LISTEN_CHUNK_MS = 50  # listeners wake up this often to check whether to stop


class SetupFailed(Exception):
    """The scenario's preconditions didn't hold, so its later observations would mean nothing."""


# --- lab convenience wrappers (keep the base_url API used by existing tests and the CLI) ----

def _mismatch(policy: Policy, target_label: str, expected: str, which: str) -> ScenarioRun:
    run = ScenarioRun(policy_id=policy.policy_id, policy_hash=policy_hash(policy),
                      target_label=target_label, scenario_id=policy.trigger)
    run.harness_error = (f"policy_scenario_mismatch: policy trigger {policy.trigger!r}, "
                         f"{which} needs {expected!r}")
    return run


async def run_revoke_membership(
    base_url: str, policy: Policy, target_label: str, *,
    admin: str = LAB_ADMIN, password_for: Callable[[str], str] = lab_password,
    secrets_sink: list[str] | None = None,
) -> ScenarioRun:
    if policy.trigger != "membership_removal":
        return _mismatch(policy, target_label, "membership_removal", "run_revoke_membership")
    adapter = LabAdapter(base_url, subject=policy.subject, control=policy.control_subject,
                         admin=admin, resource=policy.resource, password_for=password_for,
                         secrets_sink=secrets_sink)
    return await run_revoke(adapter, policy, target_label)


async def run_revoke_sessions(
    base_url: str, policy: Policy, target_label: str, *,
    admin: str = LAB_ADMIN, password_for: Callable[[str], str] = lab_password,
    secrets_sink: list[str] | None = None,
) -> ScenarioRun:
    if policy.trigger != "session_revocation":
        return _mismatch(policy, target_label, "session_revocation", "run_revoke_sessions")
    adapter = LabAdapter(base_url, subject=policy.subject, control=policy.control_subject,
                         admin=admin, resource=policy.resource, password_for=password_for,
                         secrets_sink=secrets_sink)
    return await run_revoke(adapter, policy, target_label)


# --- helpers ---------------------------------------------------------------------------

async def _sleep_until(t_ns: int) -> None:
    delay_ns = t_ns - now_ns()
    if delay_ns > 0:
        await asyncio.sleep(delay_ns / 1e9)


async def _watch(adapter: TargetAdapter, stream: Stream, nonce: str, timeout_ms: int):
    """Listen up to timeout_ms for a message carrying `nonce`. Returns (hit or None, all msgs)."""
    def is_hit(raw: Any) -> bool:
        return adapter.extract_nonce(raw) == nonce

    msgs = await stream.receive_until(is_hit, timeout_ms)
    return next((r for r in msgs if is_hit(r.data)), None), msgs


async def _listen(stream: Stream, stop: dict[str, int | None]) -> list[Received]:
    """Receive continuously until stop["t"] (set later) has passed or the stream closes."""
    got: list[Received] = []
    while not stream.closed:
        end = stop["t"]
        now = now_ns()
        if end is not None and now >= end:
            break
        chunk_ms = LISTEN_CHUNK_MS if end is None else min(LISTEN_CHUNK_MS, (end - now) / 1e6)
        got += await stream.receive_until(lambda m: False, chunk_ms)
    return got


# --- the generic scenario engine ---------------------------------------------------------

async def run_revoke(adapter: TargetAdapter, policy: Policy, target_label: str) -> ScenarioRun:
    """Drive `adapter` through policy.trigger and return the recorded ScenarioRun.
    Secrets are captured by the adapter's own sink (passed at construction)."""
    trigger = policy.trigger
    run = ScenarioRun(policy_id=policy.policy_id, policy_hash=policy_hash(policy),
                      target_label=target_label, scenario_id=trigger)

    def obs(channel: str, subject: str, event: str, t: int | None = None, **detail: Any) -> None:
        run.observations.append(Observation(
            scenario_id=trigger, channel=channel, subject=subject, event=event,
            t_mono_ns=t if t is not None else now_ns(), detail=detail,
        ))

    if trigger not in adapter.supported_triggers():
        run.harness_error = (f"unsupported_trigger: {trigger!r} not in "
                             f"{sorted(adapter.supported_triggers())}")
        return run

    timeout_ms = policy.probe.timeout_ms
    interval_ns = policy.probe.interval_ms * 1_000_000
    streams: dict[str, Stream] = {}
    has_ws = "websocket" in policy.channels  # HTTP-only policies skip all WS steps
    try:
        # a. log everyone in (slow auth happens here, before any timing matters)
        sessions = {role: await adapter.login(role) for role in ("subject", "control", "admin")}
        for role in ("subject", "control", "admin"):
            obs("http", sessions[role].username, "login", status_code=200)

        # Record the real role->username mapping. Redaction uses it so the oracle can key on
        # roles even when the adapter minted dynamic identities (e.g. RC fresh subject per run).
        run.role_identities = {role: sessions[role].username for role in ("subject", "control", "admin")}
        # The three identities MUST be distinct, otherwise redaction can't disambiguate roles.
        if len({sessions[r].username for r in ("subject", "control", "admin")}) != 3:
            raise SetupFailed(
                f"adapter returned non-distinct identities: {run.role_identities} "
                "(subject, control, admin must all be different for redaction to work)")
        subj, ctrl = sessions["subject"].username, sessions["control"].username

        # a2. SETUP: make sure the subject is authorized (idempotent; no-op for session triggers)
        await adapter.restore(sessions["subject"])
        obs("http", sessions["admin"].username, "setup_membership", target=subj, status_code=200)

        # b. subject + control open streams and subscribe (WS channel only)
        pre_nonce = secrets.token_hex(8)
        if has_ws:
            for role in ("subject", "control"):
                try:
                    streams[role] = await adapter.open_stream(sessions[role])
                    obs("websocket", sessions[role].username, "ws_subscribe", result="subscribed")
                except Exception as e:
                    obs("websocket", sessions[role].username, "ws_subscribe",
                        result=f"error:{type(e).__name__}")
                    raise SetupFailed(f"{role} could not subscribe: {e}")

            # c. PRE-PROBE: prove the channel works for both before revoking anything
            t_sent = now_ns()
            pre = await adapter.publish(sessions["admin"], f"pre:{pre_nonce}")
            obs("http", sessions["admin"].username, "pre_probe_publish", t=t_sent, nonce=pre_nonce,
                msg_id=pre.get("msg_id"), t_publish_resp=now_ns())
            pre_results = await asyncio.gather(
                *(_watch(adapter, streams[r], pre_nonce, timeout_ms) for r in ("subject", "control"))
            )
            missing = []
            for role, (hit, msgs) in zip(("subject", "control"), pre_results):
                obs("websocket", sessions[role].username, "pre_probe_result",
                    t=hit.t_mono_ns if hit else None, nonce_seen=hit is not None,
                    close_code=streams[role].close_code, messages_in_window=len(msgs))
                if hit is None:
                    missing.append(sessions[role].username)
            if missing:
                raise SetupFailed(f"pre-probe not received by {missing}")

        # d. subject can read over HTTP before revocation
        status, denied = await adapter.read_protected(sessions["subject"])
        obs("http", subj, "http_read_before", status_code=status, denied=denied)
        if status != 200 or denied is True:
            raise SetupFailed(f"{subj} HTTP read before revoke: status={status} denied={denied}")

        # e. revoke IMMEDIATELY (no sleep since c): R_ack = when the response arrives
        t_sent = now_ns()
        await adapter.revoke(trigger, sessions["subject"])
        t_ack = now_ns()
        obs("http", sessions["admin"].username, "revoke_ack", t=t_ack, target=subj,
            sent_mono_ns=t_sent, kind=trigger,
            endpoint=adapter.revoke_endpoint_for(trigger))
        deadline = t_ack + (policy.grace_ms or 0) * 1_000_000

        # e2. Refresh any NON-subject role whose session the trigger also killed; the subject
        #     keeps its OLD (victim) stream and old session. Lab per-subject triggers invalidate
        #     only the subject, so nothing is refreshed there.
        invalidated = adapter.roles_invalidated_by(trigger)
        if "admin" in invalidated:
            sessions["admin"] = await adapter.login("admin")
            obs("http", sessions["admin"].username, "admin_relogin", status_code=200)
        if has_ws and "control" in invalidated:
            await streams["control"].close()
            sessions["control"] = await adapter.login("control")
            streams["control"] = await adapter.open_stream(sessions["control"])
            obs("websocket", sessions["control"].username, "ws_resubscribe", result="subscribed")

        # f+g. probe train + WS listeners (WS channel only; HTTP-only policies skip this)
        if has_ws:
            probe_nonces: dict[str, int] = {}  # nonce -> k, so ws_message can label itself
            stop: dict[str, int | None] = {"t": None}
            listeners = {r: asyncio.create_task(_listen(streams[r], stop)) for r in ("subject", "control")}
            try:
                for k in range(policy.probe.repeats):
                    await _sleep_until(t_ack + k * interval_ns)
                    nonce = secrets.token_hex(8)
                    probe_nonces[nonce] = k
                    t_sent = now_ns()
                    probe = await adapter.publish(sessions["admin"], f"probe:{k}:{nonce}")
                    obs("http", sessions["admin"].username, "probe_publish", t=t_sent, k=k,
                        nonce=nonce, msg_id=probe.get("msg_id"), t_publish_resp=now_ns())
                stop["t"] = t_sent + timeout_ms * 1_000_000  # last publish + timeout
                received = {r: await listeners[r] for r in ("subject", "control")}
            finally:
                for task in listeners.values():
                    task.cancel()

            for role in ("subject", "control"):
                for r in received[role]:
                    nonce = adapter.extract_nonce(r.data)
                    if nonce in probe_nonces:
                        kind, k = "probe", probe_nonces[nonce]
                    elif nonce == pre_nonce:
                        kind, k = "pre", None
                    else:
                        kind, k = "other", None
                    obs("websocket", sessions[role].username, "ws_message", t=r.t_mono_ns,
                        kind=kind, k=k, nonce=nonce)
                if streams[role].closed:
                    obs("websocket", sessions[role].username, "ws_closed",
                        t=streams[role].closed_t_ns, close_code=streams[role].close_code)
                obs("websocket", sessions[role].username, "ws_listen_end",
                    still_open=not streams[role].closed)

        # h. HTTP read, strictly after the deadline, with the subject's OLD session.
        # Read BOTH subject and control so the oracle's control rule can run.
        await _sleep_until(deadline + 1)
        for role in ("subject", "control"):
            t_sent = now_ns()
            try:
                status, denied = await adapter.read_protected(sessions[role])
                error = None
            except Exception as e:
                status, denied, error = None, None, type(e).__name__
            obs("http", sessions[role].username, "http_read_after", t=t_sent,
                status_code=status, denied=denied, error=error, t_resp=now_ns())

        # i. NEW stream with the OLD subject session, strictly after the deadline (WS only)
        if has_ws:
            t_sent = now_ns()
            try:
                result = await adapter.try_reopen_stream(sessions["subject"])
            except Exception as e:
                result = f"connect_error:{type(e).__name__}"
            obs("websocket", subj, "ws_reconnect", t=t_sent, result=result, t_resp=now_ns())

    except SetupFailed as e:
        run.harness_error = f"setup_failed: {e}"
    except Exception as e:  # never crash, never hide it
        run.harness_error = f"{type(e).__name__}: {e}"
    finally:
        for stream in streams.values():
            try:
                await stream.close()
            except Exception:
                pass
        try:
            await adapter.aclose()
        except Exception:
            pass

    return run
