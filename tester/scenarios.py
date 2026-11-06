"""Scenarios: drive a target through a revocation and RECORD what happens. No verdicts here.

Black-box rule: only the target's public HTTP/WebSocket behaviour is used. Server-side
instrumentation in the response bodies is deliberately ignored. All times are tester-side
now_ns() readings.

Observation events produced (subject = whose action/socket):
  login, setup_membership, ws_subscribe, pre_probe_publish, pre_probe_result, http_read_before,
  revoke_ack (t = when the revoke response arrived = R_ack),
  probe_publish (t = send time; detail k, nonce, t_publish_resp),
  ws_message (t = receive time; detail kind/k/nonce/msg_id) for every message after R_ack,
  ws_closed (t = when the close was noticed; detail close_code),
  ws_listen_end (detail still_open),
  http_read_after, ws_reconnect (t = send time, both after the grace deadline).
"""

import asyncio
import secrets
from collections.abc import Awaitable, Callable
from typing import Any

import httpx

from tester.clients import HttpClient, Received, WsClient, now_ns
from tester.observe import Observation, ScenarioRun
from tester.policy import Policy, policy_hash

# Lab conventions for identities the policy doesn't name. Overridable per call.
LAB_ADMIN = "priya"

SCENARIO_TRIGGER = {
    "revoke_membership": "membership_removal",
    "revoke_sessions": "session_revocation",
}

LISTEN_CHUNK_MS = 50  # listeners wake up this often to check whether to stop


def lab_password(username: str) -> str:
    return f"pass-{username}"


class SetupFailed(Exception):
    """The scenario's preconditions didn't hold, so its later observations would mean nothing."""


# revoke(http, admin_token, project_id, subject) -> ack json
RevokeFn = Callable[[HttpClient, str, str, str], Awaitable[dict]]


async def run_revoke_membership(
    base_url: str, policy: Policy, target_label: str, *,
    admin: str = LAB_ADMIN, password_for: Callable[[str], str] = lab_password,
    secrets_sink: list[str] | None = None,
) -> ScenarioRun:
    async def revoke(http: HttpClient, admin_token: str, project: str, subject: str) -> dict:
        return await http.revoke_membership(admin_token, project, subject)

    return await _run(base_url, policy, target_label, "revoke_membership", revoke,
                      admin, password_for, secrets_sink)


async def run_revoke_sessions(
    base_url: str, policy: Policy, target_label: str, *,
    admin: str = LAB_ADMIN, password_for: Callable[[str], str] = lab_password,
    secrets_sink: list[str] | None = None,
) -> ScenarioRun:
    async def revoke(http: HttpClient, admin_token: str, project: str, subject: str) -> dict:
        return await http.revoke_sessions(admin_token, subject)

    return await _run(base_url, policy, target_label, "revoke_sessions", revoke,
                      admin, password_for, secrets_sink)


# --- helpers ---------------------------------------------------------------------------

def _project_id(resource: str) -> str:
    prefix = "project:"
    if not resource.startswith(prefix) or len(resource) == len(prefix):
        raise ValueError(f"resource must look like 'project:<id>', got {resource!r}")
    return resource[len(prefix):]


def _ws_url(base_url: str, project: str) -> str:
    return base_url.replace("https://", "wss://").replace("http://", "ws://") + \
        f"/projects/{project}/stream"


def parse_body(body: Any) -> dict:
    """'probe:<k>:<nonce>' -> {kind: probe, k, nonce}; 'pre:<nonce>' -> {kind: pre, nonce}."""
    if isinstance(body, str):
        parts = body.split(":")
        if len(parts) == 3 and parts[0] == "probe" and parts[1].isdigit():
            return {"kind": "probe", "k": int(parts[1]), "nonce": parts[2]}
        if len(parts) == 2 and parts[0] == "pre":
            return {"kind": "pre", "k": None, "nonce": parts[1]}
    return {"kind": "other", "k": None, "nonce": None}


async def _sleep_until(t_ns: int) -> None:
    delay_ns = t_ns - now_ns()
    if delay_ns > 0:
        await asyncio.sleep(delay_ns / 1e9)


async def _watch(ws: WsClient, body: str, timeout_ms: int) -> tuple[Received | None, list[Received]]:
    """Listen up to timeout_ms for a message whose body == body. Returns (hit or None, all msgs)."""
    def is_hit(m: Any) -> bool:
        return isinstance(m, dict) and m.get("body") == body

    msgs = await ws.receive_until(is_hit, timeout_ms)
    return next((r for r in msgs if is_hit(r.data)), None), msgs


async def _listen(ws: WsClient, stop: dict[str, int | None]) -> list[Received]:
    """Receive continuously until stop["t"] (set later) has passed or the socket closes."""
    got: list[Received] = []
    while not ws.closed:
        end = stop["t"]
        now = now_ns()
        if end is not None and now >= end:
            break
        chunk_ms = LISTEN_CHUNK_MS if end is None else min(LISTEN_CHUNK_MS, (end - now) / 1e6)
        got += await ws.receive_until(lambda m: False, chunk_ms)
    return got


# --- the scenario ------------------------------------------------------------------------

async def _run(
    base_url: str, policy: Policy, target_label: str, scenario_id: str,
    revoke: RevokeFn, admin: str, password_for: Callable[[str], str],
    secrets_sink: list[str] | None = None,
) -> ScenarioRun:
    """secrets_sink: if given, every password and token used is appended to it, so the
    evidence writer can prove none of them leaked into a saved record."""
    sink = secrets_sink if secrets_sink is not None else []
    run = ScenarioRun(
        policy_id=policy.policy_id, policy_hash=policy_hash(policy),
        target_label=target_label, scenario_id=scenario_id,
    )

    def obs(channel: str, subject: str, event: str, t: int | None = None, **detail: Any) -> None:
        run.observations.append(Observation(
            scenario_id=scenario_id, channel=channel, subject=subject, event=event,
            t_mono_ns=t if t is not None else now_ns(), detail=detail,
        ))

    expected_trigger = SCENARIO_TRIGGER[scenario_id]
    if policy.trigger != expected_trigger:
        run.harness_error = (
            f"policy_scenario_mismatch: policy trigger {policy.trigger!r}, "
            f"scenario {scenario_id!r} needs {expected_trigger!r}"
        )
        return run

    sockets: list[WsClient] = []
    try:
        project = _project_id(policy.resource)
        subj, ctrl = policy.subject, policy.control_subject
        timeout_ms = policy.probe.timeout_ms
        interval_ns = policy.probe.interval_ms * 1_000_000
        ws_url = _ws_url(base_url, project)

        async with HttpClient(base_url) as http:
            # a. log everyone in (slow password hashing happens here, before any timing matters)
            tokens: dict[str, str] = {}
            for user in (subj, ctrl, admin):
                password = password_for(user)
                sink.append(password)
                tokens[user] = await http.login(user, password)
                sink.append(tokens[user])
                obs("http", user, "login", status_code=200)

            # a2. SETUP: make sure the subject is a member (an earlier run may have removed it)
            status = await http.add_member(tokens[admin], project, subj)
            obs("http", admin, "setup_membership", target=subj, status_code=status)
            if status not in (200, 409):  # 409 = already a member
                raise SetupFailed(f"could not ensure {subj} is a member: {status}")

            # b. subject + control open sockets and subscribe
            ws: dict[str, WsClient] = {}
            for user in (subj, ctrl):
                client = WsClient(ws_url)
                sockets.append(client)
                await client.connect(timeout_ms)
                await client.auth(tokens[user])
                result = await client.subscribe(timeout_ms)
                obs("websocket", user, "ws_subscribe", result=result, close_code=client.close_code)
                if result != "subscribed":
                    raise SetupFailed(f"{user} could not subscribe: {result}")
                ws[user] = client

            # c. PRE-PROBE: prove the channel works for both before revoking anything
            nonce = secrets.token_hex(8)
            t_sent = now_ns()
            pre = await http.publish(tokens[admin], project, f"pre:{nonce}")
            obs("http", admin, "pre_probe_publish", t=t_sent, nonce=nonce,
                msg_id=pre.get("msg_id"), t_publish_resp=now_ns())
            pre_results = await asyncio.gather(
                *(_watch(ws[u], f"pre:{nonce}", timeout_ms) for u in (subj, ctrl))
            )
            missing = []
            for user, (hit, msgs) in zip((subj, ctrl), pre_results):
                obs("websocket", user, "pre_probe_result", t=hit.t_mono_ns if hit else None,
                    nonce_seen=hit is not None, close_code=ws[user].close_code,
                    messages_in_window=len(msgs))
                if hit is None:
                    missing.append(user)
            if missing:
                raise SetupFailed(f"pre-probe not received by {missing}")

            # d. subject can read over HTTP before revocation
            status = await http.read_document(tokens[subj], project)
            obs("http", subj, "http_read_before", status_code=status)
            if status != 200:
                raise SetupFailed(f"{subj} HTTP read before revoke returned {status}")

            # e. revoke IMMEDIATELY (no sleep since c): R_ack = when the 200 arrives
            t_sent = now_ns()
            ack = await revoke(http, tokens[admin], project, subj)
            t_ack = now_ns()
            obs("http", admin, "revoke_ack", t=t_ack, target=subj, sent_mono_ns=t_sent,
                kind=ack.get("kind"), op_id=ack.get("op_id"), committed=ack.get("committed"))
            deadline = t_ack + (policy.grace_ms or 0) * 1_000_000

            # f+g. start listening on BOTH sockets, then fire the probe train
            stop: dict[str, int | None] = {"t": None}
            listeners = {u: asyncio.create_task(_listen(ws[u], stop)) for u in (subj, ctrl)}
            try:
                for k in range(policy.probe.repeats):
                    await _sleep_until(t_ack + k * interval_ns)
                    nonce = secrets.token_hex(8)
                    t_sent = now_ns()
                    probe = await http.publish(tokens[admin], project, f"probe:{k}:{nonce}")
                    obs("http", admin, "probe_publish", t=t_sent, k=k, nonce=nonce,
                        msg_id=probe.get("msg_id"), t_publish_resp=now_ns())
                stop["t"] = t_sent + timeout_ms * 1_000_000  # last publish + timeout
                received = {u: await listeners[u] for u in (subj, ctrl)}
            finally:
                for task in listeners.values():
                    task.cancel()

            for user in (subj, ctrl):
                for r in received[user]:
                    data = r.data if isinstance(r.data, dict) else {}
                    obs("websocket", user, "ws_message", t=r.t_mono_ns,
                        msg_id=data.get("msg_id"), type=data.get("type"),
                        **parse_body(data.get("body")))
                if ws[user].closed:
                    obs("websocket", user, "ws_closed", t=ws[user].closed_t_ns,
                        close_code=ws[user].close_code)
                obs("websocket", user, "ws_listen_end", still_open=not ws[user].closed)

            # h. HTTP read, strictly after the deadline
            await _sleep_until(deadline + 1)
            t_sent = now_ns()
            try:
                status, error = await http.read_document(tokens[subj], project), None
            except httpx.HTTPError as e:
                status, error = None, type(e).__name__
            obs("http", subj, "http_read_after", t=t_sent, status_code=status, error=error,
                t_resp=now_ns())

            # i. NEW socket with the old token, strictly after the deadline
            t_sent = now_ns()
            again = WsClient(ws_url)
            sockets.append(again)
            try:
                await again.connect(timeout_ms)
                await again.auth(tokens[subj])
                result = await again.subscribe(timeout_ms)
            except Exception as e:  # connection refused / handshake timeout -> recorded, judged later
                result = f"connect_error:{type(e).__name__}"
            obs("websocket", subj, "ws_reconnect", t=t_sent, result=result,
                close_code=again.close_code, t_resp=now_ns())

    except SetupFailed as e:
        run.harness_error = f"setup_failed: {e}"
    except Exception as e:  # never crash, never hide it
        run.harness_error = f"{type(e).__name__}: {e}"
    finally:
        for client in sockets:
            try:
                await client.close()
            except Exception:
                pass

    return run
