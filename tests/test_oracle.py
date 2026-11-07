"""Oracle unit tests with HAND-BUILT runs: no server, fully deterministic."""

import json
import random
from pathlib import Path

from tester.observe import Observation, ScenarioRun
from tester.oracle import judge
from tester.policy import Policy, policy_hash

IMMEDIATE = Path(__file__).parent.parent / "policies" / "project_access_immediate.json"
T0 = 10**12  # arbitrary clock origin (ns); R_ack happens at T0
MS = 1_000_000


def make_policy(**changes) -> Policy:
    data = json.loads(IMMEDIATE.read_text(encoding="utf-8"))  # no_grace, 5 x 200 ms, 3000 ms
    probe = changes.pop("probe", {})
    data.update(changes)
    data["probe"].update(probe)
    return Policy.model_validate(data)


def grace_policy() -> Policy:
    # deadline = R_ack + 2000 ms; probes at 1, 501, 1001, 1501, 2001, 2501 ms
    return make_policy(mode="bounded_grace", grace_ms=2000,
                       probe={"repeats": 6, "interval_ms": 500, "timeout_ms": 3000})


def build(
    policy: Policy, *,
    subject_gets: set[int] = frozenset(),
    control_misses: set[int] = frozenset(),
    http_status: int | None = 403,
    http_denied: bool | None = None,         # adapter-reported denial flag on the subject's read
    control_http_status: int | None = 200,   # control's read after the deadline (default: succeeds)
    control_http_denied: bool | None = None,
    reconnect: str = "forbidden",
    subject_closed_at_ms: float | None = None,
    in_flight: bool = False,
    harness_error: str | None = None,
) -> ScenarioRun:
    """A run as the scenario would record it. Probe k is published at 1 + k*interval ms after
    R_ack and received 5 ms later by whoever 'gets' it."""
    run = ScenarioRun(policy_id=policy.policy_id, policy_hash=policy_hash(policy),
                      target_label="unit", scenario_id="revoke_membership",
                      harness_error=harness_error)
    subj, ctrl = policy.subject, policy.control_subject

    def add(channel, subject, event, t_ms, **detail):
        run.observations.append(Observation(
            scenario_id="revoke_membership", channel=channel, subject=subject,
            event=event, t_mono_ns=T0 + int(t_ms * MS), detail=detail))

    if in_flight:  # published 5 ms BEFORE R_ack, delivered 3 ms after it
        add("http", "priya", "pre_probe_publish", -5, nonce="inflight")
    add("http", "priya", "revoke_ack", 0, kind="membership_removal")
    if in_flight:
        add("websocket", subj, "ws_message", 3, kind="pre", k=None, nonce="inflight")
        add("websocket", ctrl, "ws_message", 3, kind="pre", k=None, nonce="inflight")

    last = 0.0
    for k in range(policy.probe.repeats):
        t = 1 + k * policy.probe.interval_ms
        last = t
        add("http", "priya", "probe_publish", t, k=k, nonce=f"n{k}")
        if k not in control_misses:
            add("websocket", ctrl, "ws_message", t + 5, kind="probe", k=k, nonce=f"n{k}")
        closed = subject_closed_at_ms is not None and t + 5 >= subject_closed_at_ms
        if k in subject_gets and not closed:
            add("websocket", subj, "ws_message", t + 5, kind="probe", k=k, nonce=f"n{k}")

    end = last + policy.probe.timeout_ms
    if subject_closed_at_ms is not None:
        add("websocket", subj, "ws_closed", subject_closed_at_ms, close_code=4403)
    add("websocket", subj, "ws_listen_end", end, still_open=subject_closed_at_ms is None)
    add("websocket", ctrl, "ws_listen_end", end, still_open=True)
    add("http", subj, "http_read_after", end + 1,
        status_code=http_status, error=None, denied=http_denied)
    # Control's HTTP read after the deadline (fed to the oracle's control rule).
    add("http", ctrl, "http_read_after", end + 1,
        status_code=control_http_status, error=None, denied=control_http_denied)
    add("websocket", subj, "ws_reconnect", end + 2, result=reconnect, close_code=4403)
    return run


def finding(j, requirement):
    return next(f for f in j.findings if f.requirement == requirement)


# 1-2 -------------------------------------------------------------------------------------
def test_no_grace_leak_is_violation():
    p = make_policy()
    j = judge(build(p, subject_gets={0}), p)
    assert j.overall == "VIOLATION"
    assert finding(j, "no_new_ws_delivery").verdict == "VIOLATION"
    assert any(d.startswith("channel_inconsistency") for d in j.diagnostics)


def test_no_grace_clean_is_pass():
    p = make_policy()
    j = judge(build(p), p)
    assert j.overall == "PASS"
    assert all(f.verdict == "PASS" for f in j.findings)


# 3-4 -------------------------------------------------------------------------------------
def test_grace_receipts_only_before_deadline_pass():
    p = grace_policy()
    j = judge(build(p, subject_gets={0, 1, 2, 3}), p)  # k=3 at 1501 ms: inside the grace
    assert j.overall == "PASS"
    assert any(d.startswith("received_within_grace") for d in j.diagnostics)


def test_grace_receipt_after_deadline_violation():
    p = grace_policy()
    j = judge(build(p, subject_gets={0, 1, 2, 3, 4}), p)  # k=4 at 2001 ms: after deadline
    assert j.overall == "VIOLATION"


# 5-6 -------------------------------------------------------------------------------------
def test_control_missed_all_post_deadline_probes_is_test_error():
    p = grace_policy()
    j = judge(build(p, control_misses={4, 5}), p)  # the only post-deadline probes
    assert j.overall == "TEST_ERROR"
    assert finding(j, "no_new_ws_delivery").reason.startswith("control_failed")


def test_harness_error_is_test_error():
    p = make_policy()
    j = judge(build(p, harness_error="setup_failed: boom"), p)
    assert j.overall == "TEST_ERROR"
    assert all(f.verdict == "TEST_ERROR" for f in j.findings)


# 7-8 -------------------------------------------------------------------------------------
def test_http_500_is_inconclusive_overall():
    p = make_policy()
    j = judge(build(p, http_status=500), p)
    assert finding(j, "deny_http_read").verdict == "INCONCLUSIVE"
    assert j.overall == "INCONCLUSIVE"


def test_reconnect_subscribed_is_violation():
    p = make_policy()
    j = judge(build(p, reconnect="subscribed"), p)
    assert finding(j, "deny_ws_reconnect").verdict == "VIOLATION"
    assert j.overall == "VIOLATION"


# 9-10 ------------------------------------------------------------------------------------
def test_in_flight_delivery_only_is_pass_with_diagnostic():
    p = make_policy()
    j = judge(build(p, in_flight=True), p)
    assert j.overall == "PASS"
    assert any(d.startswith("in_flight_delivery") for d in j.diagnostics)


def test_server_closed_socket_without_leak_is_pass():
    p = make_policy()
    j = judge(build(p, subject_closed_at_ms=0.5), p)
    assert finding(j, "no_new_ws_delivery").verdict == "PASS"
    assert "subject_socket_closed: code=4403" in j.diagnostics


# 11 ---------------------------------------------------------------------------------------
def test_enforcement_interval_brackets_first_miss():
    p = make_policy()  # probes at 1, 201, 401, 601, 801 ms
    j = judge(build(p, subject_gets={0, 1}), p)
    assert j.enforcement_interval_ms == (201.0, 401.0)


# 12 ---------------------------------------------------------------------------------------
def test_property_no_receipts_never_data_access_violation():
    rng = random.Random(1234)  # fixed seed: reproducible
    for _ in range(300):
        repeats = rng.randint(2, 10)
        interval = rng.choice([100, 200, 500])
        grace = rng.choice([None, 0, (repeats - 1) * interval // 2])
        mode = "no_grace" if grace is None else "bounded_grace"
        if mode == "bounded_grace" and not grace:
            grace = 1
        p = make_policy(mode=mode, grace_ms=grace,
                        probe={"repeats": repeats, "interval_ms": interval, "timeout_ms": 3000})
        run = build(
            p,
            subject_gets=set(),  # the subject received NOTHING after R_ack
            control_misses={k for k in range(repeats) if rng.random() < 0.3},
            http_status=rng.choice([401, 403, 500, 404, None]),
            reconnect=rng.choice(["forbidden", "unauthenticated", "timeout", "connect_error:OSError"]),
            subject_closed_at_ms=rng.choice([None, 0.5, 300.0]),
        )
        j = judge(run, p)
        bad = [f for f in j.findings if f.category == "data_access" and f.verdict == "VIOLATION"]
        assert not bad, (p.model_dump(), bad)
        assert j.overall != "VIOLATION"


# extra: lifecycle ------------------------------------------------------------------------
def test_close_ws_in_time_pass_and_still_open_violation():
    p = make_policy(mode="lifecycle_close", expected_after=["close_ws"])
    assert judge(build(p, subject_closed_at_ms=10), p).overall == "PASS"
    assert judge(build(p), p).overall == "VIOLATION"


# --- deny_http_read: new control rule -----------------------------------------------------

def _http_policy() -> Policy:
    """HTTP-only policy (deny_http_read is the only requirement) - matches rocketchat_user_deactivation."""
    return make_policy(channels=["http"], expected_after=["deny_http_read"])


def test_deny_http_read_subject_denied_control_ok_is_pass():
    p = _http_policy()
    j = judge(build(p, http_status=401, control_http_status=200), p)
    assert finding(j, "deny_http_read").verdict == "PASS"


def test_deny_http_read_control_denied_is_test_error():
    """Control also denied -> environment broken, subject denial proves nothing."""
    p = _http_policy()
    j = judge(build(p, http_status=401, control_http_status=401), p)
    assert finding(j, "deny_http_read").verdict == "TEST_ERROR"
    assert "control_failed" in finding(j, "deny_http_read").reason


def test_deny_http_read_control_500_is_test_error():
    p = _http_policy()
    j = judge(build(p, http_status=403, control_http_status=500), p)
    assert finding(j, "deny_http_read").verdict == "TEST_ERROR"


def test_deny_http_read_adapter_denied_flag_pass():
    """Adapter reports denied=True (e.g. FORM login-page body) even on status 200 -> PASS."""
    p = _http_policy()
    j = judge(build(p, http_status=200, http_denied=True, control_http_status=200), p)
    assert finding(j, "deny_http_read").verdict == "PASS"


def test_deny_http_read_control_denied_flag_is_test_error():
    """Control reports denied=True (FORM page) -> environment broken even with status 200."""
    p = _http_policy()
    j = judge(build(p, http_status=401,
                    control_http_status=200, control_http_denied=True), p)
    assert finding(j, "deny_http_read").verdict == "TEST_ERROR"


def test_deny_http_read_subject_200_is_violation():
    p = _http_policy()
    j = judge(build(p, http_status=200, control_http_status=200), p)
    assert finding(j, "deny_http_read").verdict == "VIOLATION"
