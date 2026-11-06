"""Integration: real uvicorn subprocess per test. Asserts RAW observations only, no verdicts."""

import json
from pathlib import Path

import pytest

from tester.observe import Observation, ScenarioRun
from tester.policy import Policy
from tester.scenarios import run_revoke_membership, run_revoke_sessions

pytestmark = pytest.mark.integration

POLICY_FILE = Path(__file__).parent.parent / "policies" / "project_access_immediate.json"


def make_policy(trigger: str) -> Policy:
    data = json.loads(POLICY_FILE.read_text(encoding="utf-8"))
    data["trigger"] = trigger
    data["probe"].update(timeout_ms=1500, repeats=3, interval_ms=200)  # keeps the suite fast
    return Policy.model_validate(data)


def one(run: ScenarioRun, subject: str, event: str) -> Observation:
    found = [o for o in run.observations if o.subject == subject and o.event == event]
    assert len(found) == 1, f"expected one {event!r} for {subject!r}, got {len(found)}"
    return found[0]


def probes_seen(run: ScenarioRun, subject: str) -> set[int]:
    return {o.detail["k"] for o in run.observations
            if o.subject == subject and o.event == "ws_message" and o.detail.get("kind") == "probe"}


# (lab mode + TTL, scenario, trigger, expected raw observations; None = not asserted)
CASES = [
    pytest.param(("secure", 3000), run_revoke_membership, "membership_removal",
                 {"rahul_saw": False, "http_after": 403, "reconnect": "forbidden"}, id="secure"),
    pytest.param(("vuln_subscribe_only", 3000), run_revoke_membership, "membership_removal",
                 {"rahul_saw": True, "http_after": 403, "reconnect": None}, id="vuln_subscribe_only"),
    pytest.param(("vuln_stale_cache", 3000), run_revoke_membership, "membership_removal",
                 {"rahul_saw": True, "http_after": None, "reconnect": None}, id="vuln_stale_cache"),
    pytest.param(("vuln_ignore_logout", 3000), run_revoke_sessions, "session_revocation",
                 {"rahul_saw": True, "http_after": 401, "reconnect": None}, id="vuln_ignore_logout"),
]


@pytest.mark.parametrize("lab_server, scenario, trigger, expect", CASES, indirect=["lab_server"])
async def test_scenario_observations(lab_server, scenario, trigger, expect):
    policy = make_policy(trigger)
    run = await scenario(lab_server, policy, target_label="lab")

    # Every run: the harness worked and the control user received every probe.
    assert run.harness_error is None
    assert probes_seen(run, "anita") == set(range(policy.probe.repeats))

    assert bool(probes_seen(run, "rahul")) is expect["rahul_saw"]
    if expect["http_after"] is not None:
        assert one(run, "rahul", "http_read_after").detail["status_code"] == expect["http_after"]
    if expect["reconnect"] is not None:
        assert one(run, "rahul", "ws_reconnect").detail["result"] == expect["reconnect"]

    # Timing sanity: every probe was published strictly after the revocation ack.
    t_ack = one(run, "priya", "revoke_ack").t_mono_ns
    assert all(o.t_mono_ns > t_ack for o in run.observations if o.event == "probe_publish")


async def test_trigger_mismatch_is_harness_error():
    # No server needed: the check happens before any network call.
    run = await run_revoke_sessions("http://127.0.0.1:1", make_policy("membership_removal"), "lab")
    assert run.harness_error.startswith("policy_scenario_mismatch")
    assert run.observations == []
