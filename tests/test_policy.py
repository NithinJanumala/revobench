import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from tester.policy import Policy, load_policy, policy_hash

POLICIES = Path(__file__).parent.parent / "policies"
IMMEDIATE = POLICIES / "project_access_immediate.json"
GRACE = POLICIES / "project_access_grace.json"


def base() -> dict:
    """A fresh, valid policy dict that each test can break in one specific way."""
    return json.loads(IMMEDIATE.read_text(encoding="utf-8"))


# --- example files ---------------------------------------------------------

def test_example_files_load():
    immediate = load_policy(IMMEDIATE)
    grace = load_policy(GRACE)
    assert immediate.mode == "no_grace"
    assert grace.mode == "bounded_grace"
    assert grace.grace_ms == 2000


# --- one test per validation rule -------------------------------------------

def test_rule1_bounded_grace_requires_positive_grace():
    data = base()
    data["mode"] = "bounded_grace"
    data["grace_ms"] = None
    with pytest.raises(ValidationError, match="requires grace_ms > 0"):
        Policy.model_validate(data)


def test_rule2_no_grace_forbids_grace_ms():
    data = base()
    data["grace_ms"] = 500  # mode is still "no_grace"
    with pytest.raises(ValidationError, match="'no_grace' requires grace_ms to be null"):
        Policy.model_validate(data)


def test_rule3_lifecycle_close_requires_close_ws():
    data = base()
    data["mode"] = "lifecycle_close"  # expected_after has no "close_ws"
    with pytest.raises(ValidationError, match="requires 'close_ws' in expected_after"):
        Policy.model_validate(data)


def test_rule4_expectation_requires_matching_channel():
    data = base()
    data["channels"] = ["http"]  # but expected_after includes websocket checks
    with pytest.raises(ValidationError, match="requires 'websocket' in channels"):
        Policy.model_validate(data)


def test_rule5_subject_must_differ_from_control():
    data = base()
    data["control_subject"] = data["subject"]
    with pytest.raises(ValidationError, match="must be different"):
        Policy.model_validate(data)


def test_rule6_probe_timeout_must_exceed_grace():
    data = json.loads(GRACE.read_text(encoding="utf-8"))
    data["probe"]["timeout_ms"] = 2000  # equal to grace_ms, not greater
    with pytest.raises(ValidationError, match="must be greater than grace_ms"):
        Policy.model_validate(data)


# --- extra fields ------------------------------------------------------------

def test_unknown_field_rejected():
    data = base()
    data["surprise"] = True
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        Policy.model_validate(data)


# --- hashing -------------------------------------------------------------------

def test_policy_hash_stable_and_sensitive():
    assert policy_hash(load_policy(GRACE)) == policy_hash(load_policy(GRACE))

    data = json.loads(GRACE.read_text(encoding="utf-8"))
    data["grace_ms"] = 2100  # still valid: probe train spans 2200 ms
    changed = Policy.model_validate(data)
    assert policy_hash(changed) != policy_hash(load_policy(GRACE))


def test_rule7_probe_train_must_reach_past_deadline():
    data = json.loads(GRACE.read_text(encoding="utf-8"))  # grace_ms 2000
    data["probe"]["repeats"] = 5
    data["probe"]["interval_ms"] = 500  # last probe at 2000 ms: not AFTER the deadline
    with pytest.raises(ValidationError, match="at least one probe is published after the deadline"):
        Policy.model_validate(data)

    no_grace = base()
    no_grace["probe"]["repeats"] = 1  # a single probe at t_ack proves nothing about "after"
    with pytest.raises(ValidationError, match="at least one probe is published after the deadline"):
        Policy.model_validate(no_grace)
