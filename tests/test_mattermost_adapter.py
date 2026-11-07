"""MattermostAdapter: unit tests for its parsing/logic, plus a gated live integration test."""

import asyncio
import json
import os
import re
from pathlib import Path

import pytest

from tester.adapters import MattermostAdapter
from tester.adapters.mattermost import GLOBAL, PER_USER
from tester.policy import Policy
from tester.scenarios import run_revoke

ROOT = Path(__file__).parent.parent
CONFIG = {
    "base_url": "http://localhost:8065",
    "team_name": "lab",
    "channel_name": "project-x",
    "usernames": {"subject": "rahul", "control": "anita", "admin": "admin1"},
}


def make_adapter() -> MattermostAdapter:
    a = MattermostAdapter(CONFIG, password_for=lambda u: "x")
    a._channel_id = "CMAIN"  # pretend the channel was already resolved
    return a


def posted_event(channel_id: str, message: str) -> dict:
    # Mattermost wraps the post as a JSON *string* inside data.post
    return {"event": "posted",
            "data": {"post": json.dumps({"id": "p1", "channel_id": channel_id, "message": message})}}


# --- unit: extract_nonce ----------------------------------------------------------------

def test_extract_nonce_samples():
    a = make_adapter()
    try:
        # 1. a probe message in the right channel -> its nonce
        assert a.extract_nonce(posted_event("CMAIN", "probe:3:abc123")) == "abc123"
        # (pre messages carry a nonce too)
        assert a.extract_nonce(posted_event("CMAIN", "pre:deadbeef")) == "deadbeef"
        # 2. a non-probe message -> None
        assert a.extract_nonce(posted_event("CMAIN", "hello team")) is None
        # 3. a probe in a DIFFERENT channel -> None
        assert a.extract_nonce(posted_event("COTHER", "probe:0:zzz")) is None
        # not a "posted" event at all -> None
        assert a.extract_nonce({"event": "hello", "data": {}}) is None
        assert a.extract_nonce("not a dict") is None
    finally:
        asyncio.run(a.aclose())


# --- unit: roles_invalidated_by ---------------------------------------------------------

def test_roles_invalidated_by():
    a = make_adapter()
    try:
        assert a.roles_invalidated_by(GLOBAL) == {"subject", "control", "admin"}
        assert a.roles_invalidated_by(PER_USER) == {"subject"}
        assert a.roles_invalidated_by("membership_removal") == set()
        assert a.supported_triggers() == {GLOBAL, PER_USER}
    finally:
        asyncio.run(a.aclose())


# --- live integration (opt-in) ----------------------------------------------------------

def _env_password(user: str) -> str:
    return os.environ["REVOBENCH_PW_" + re.sub(r"[^A-Za-z0-9]", "_", user).upper()]


@pytest.mark.mattermost
@pytest.mark.skipif(not os.environ.get("MM_URL"),
                    reason="set MM_URL (and REVOBENCH_PW_* ) to run the live Mattermost check")
async def test_live_run_revoke_control_receives():
    cfg = dict(CONFIG, base_url=os.environ["MM_URL"])
    data = json.loads((ROOT / "policies" / "mm_global_no_grace.json").read_text(encoding="utf-8"))
    data["probe"] = {"timeout_ms": 1500, "repeats": 5, "interval_ms": 500}  # keep it quick
    policy = Policy.model_validate(data)

    adapter = MattermostAdapter(cfg, password_for=_env_password, secrets_sink=[])
    run = await run_revoke(adapter, policy, "mattermost:live")

    assert run.harness_error is None, run.harness_error
    control_probes = {o.detail["k"] for o in run.observations
                      if o.subject == "anita" and o.event == "ws_message"
                      and o.detail.get("kind") == "probe"}
    assert control_probes == set(range(policy.probe.repeats))
