"""Integration: run real scenarios against each lab mode and compare judge() with ground truth.

Reading docs/ground_truth.json is fine HERE (in a test). tester/ itself must never read it.
"""

import json
from pathlib import Path

import pytest

from tester.oracle import judge
from tester.policy import Policy
from tester.scenarios import run_revoke_membership, run_revoke_sessions

pytestmark = pytest.mark.integration

ROOT = Path(__file__).parent.parent
GROUND_TRUTH = json.loads((ROOT / "docs" / "ground_truth.json").read_text(encoding="utf-8"))
POLICY_FILE = ROOT / "policies" / "project_access_immediate.json"

SCENARIO = {"membership_removal": run_revoke_membership, "session_revocation": run_revoke_sessions}


def make_policy(trigger: str, grace_ms: int | None) -> Policy:
    data = json.loads(POLICY_FILE.read_text(encoding="utf-8"))
    data["trigger"] = trigger
    data["probe"].update(interval_ms=300, repeats=5, timeout_ms=800)
    if grace_ms is not None:
        data["mode"] = "bounded_grace"
        data["grace_ms"] = grace_ms
        # Rule 7: the train must outlast the grace -> 20 probes span 5700 ms.
        # Rule 6: timeout_ms must exceed grace_ms -> 800 is not allowed here, use 5100.
        data["probe"].update(repeats=20, timeout_ms=5100)
    return Policy.model_validate(data)


def expected_from_ground_truth(mode: str, trigger: str, grace_ms: int | None) -> str:
    key = "no_grace" if grace_ms is None else f"bounded_grace_{grace_ms}"
    return GROUND_TRUTH["expected"][mode][trigger][key].upper()  # "pass" -> "PASS"


CASES = [
    pytest.param(("secure", 3000), "membership_removal", None, "PASS", id="secure-membership"),
    pytest.param(("vuln_subscribe_only", 3000), "membership_removal", None, "VIOLATION",
                 id="F1-membership"),
    pytest.param(("vuln_stale_cache", 3000), "membership_removal", None, "VIOLATION",
                 id="F2-no_grace"),
    pytest.param(("vuln_stale_cache", 3000), "membership_removal", 5000, "PASS",
                 id="F2-grace5000"),
    pytest.param(("vuln_ignore_logout", 3000), "session_revocation", None, "VIOLATION",
                 id="F3-sessions"),
    pytest.param(("vuln_ignore_logout", 3000), "membership_removal", None, "PASS",
                 id="F3-membership"),
]


@pytest.mark.parametrize("lab_server, trigger, grace_ms, expected", CASES, indirect=["lab_server"])
async def test_judge_matches_ground_truth(request, lab_server, trigger, grace_ms, expected):
    mode = request.node.callspec.params["lab_server"][0]
    policy = make_policy(trigger, grace_ms)

    run = await SCENARIO[trigger](lab_server, policy, target_label=f"lab:{mode}")
    j = judge(run, policy)

    assert run.harness_error is None
    assert j.overall == expected, (j.findings, j.diagnostics)
    assert j.overall == expected_from_ground_truth(mode, trigger, grace_ms)

    if mode == "vuln_stale_cache" and grace_ms == 5000:
        # The cache expires ~3000 ms after subscribe: delivery stops INSIDE the grace window.
        assert j.enforcement_interval_ms is not None
        low, high = j.enforcement_interval_ms
        assert 0 < low < high <= grace_ms
