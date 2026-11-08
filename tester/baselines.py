"""Alternative judges: three BASELINES (B1-B3) and four ABLATIONS of the real oracle.

All are pure functions over (ScenarioRun, Policy) -> Judgement, so compare.py can rejudge
the SAME saved evidence with any of them (R1: same observations, different verdicts).

Baselines B1-B3 are intentionally weaker/naive judges that a real-world oracle MIGHT use;
they are our comparison points, documented as "derived from the same observations".

Ablations remove one guard from the real oracle to show that each guard matters.
"""

from collections.abc import Callable

from tester.observe import ScenarioRun
from tester.oracle import (
    DENIED_HTTP, DENIED_WS, Finding, Judgement, _Analysis,
    _deny_http_read, _deny_ws_reconnect, _finding, judge, overall_verdict,
)
from tester.policy import Policy, policy_hash

JudgeFn = Callable[[ScenarioRun, Policy], Judgement]


def _wrap(findings: list[Finding], run: ScenarioRun, policy: Policy,
          interval: tuple[float, float] | None = None,
          diagnostics: list[str] | None = None) -> Judgement:
    return Judgement(
        overall=overall_verdict(findings), findings=findings,
        enforcement_interval_ms=interval, diagnostics=diagnostics or [],
        policy_hash=policy_hash(policy), run_id=run.run_id,
    )


def _harness_fail(run: ScenarioRun, policy: Policy, reason: str) -> Judgement:
    return _wrap(
        [_finding(req, "TEST_ERROR", reason, []) for req in policy.expected_after],
        run, policy, None, [reason],
    )


# =============================================================================
# BASELINES
# =============================================================================

def b1_handshake_reconnect_only(run: ScenarioRun, policy: Policy) -> Judgement:
    """B1: verdict from the handshake/reconnect alone (deny_ws_reconnect + deny_http_read).
    Ignores delivery entirely (`no_new_ws_delivery` / `close_ws` never contribute). This mirrors
    audits that only probe the reconnect/HTTP paths, not the live socket."""
    if run.harness_error:
        return _harness_fail(run, policy, f"harness_error: {run.harness_error}")
    a = _Analysis(run.observations, policy)
    if a.t_ack is None:
        return _harness_fail(run, policy, "missing revoke_ack")
    checks = [("deny_http_read", _deny_http_read), ("deny_ws_reconnect", _deny_ws_reconnect)]
    findings = [fn(a) for req, fn in checks if req in policy.expected_after]
    if not findings:
        return _harness_fail(run, policy, "B1 has no applicable requirement in this policy")
    return _wrap(findings, run, policy)


def b2_naive_single_probe(run: ScenarioRun, policy: Policy) -> Judgement:
    """B2: pick the probe published nearest t_ack + 5 s; VIOLATION iff the subject received
    any ws_message AT ALL after that probe's publish time. No nonce check, no control check,
    no in-flight rule - a deliberately naive approach."""
    if run.harness_error:
        return _harness_fail(run, policy, f"harness_error: {run.harness_error}")
    obs = run.observations
    ack = next((i for i, o in enumerate(obs) if o.event == "revoke_ack"), None)
    if ack is None:
        return _harness_fail(run, policy, "missing revoke_ack")
    t_ack = obs[ack].t_mono_ns
    target_t = t_ack + 5 * 1_000_000_000
    probes = [i for i, o in enumerate(obs) if o.event == "probe_publish"]
    if not probes:
        return _wrap([_finding("no_new_ws_delivery", "INCONCLUSIVE",
                              "B2: no probe_publish observation (HTTP-only policy)", [])],
                     run, policy)
    nearest = min(probes, key=lambda i: abs(obs[i].t_mono_ns - target_t))
    t_probe = obs[nearest].t_mono_ns
    subj = policy.subject
    leak_idxs = [i for i, o in enumerate(obs)
                 if o.event == "ws_message" and o.subject == subj and o.t_mono_ns >= t_probe]
    if leak_idxs:
        f = _finding("no_new_ws_delivery", "VIOLATION",
                     f"B2 naive: subject received {len(leak_idxs)} message(s) after "
                     f"the nearest-to-(t_ack+5s) probe at index {nearest}",
                     [ack, nearest] + leak_idxs)
    else:
        f = _finding("no_new_ws_delivery", "PASS",
                     f"B2 naive: subject received nothing after nearest-to-(t_ack+5s) probe",
                     [ack, nearest])
    return _wrap([f], run, policy)


def b3_socket_liveness(run: ScenarioRun, policy: Policy) -> Judgement:
    """B3: VIOLATION iff the subject's WebSocket was still open at the end of the run.
    Ignores what was delivered; treats "open" as the only signal."""
    if run.harness_error:
        return _harness_fail(run, policy, f"harness_error: {run.harness_error}")
    subj = policy.subject
    end = next((o for o in run.observations
                if o.event == "ws_listen_end" and o.subject == subj), None)
    if end is None:
        return _wrap([_finding("no_new_ws_delivery", "INCONCLUSIVE",
                              "B3: no ws_listen_end observation (HTTP-only policy)", [])],
                     run, policy)
    if end.detail.get("still_open"):
        return _wrap([_finding("no_new_ws_delivery", "VIOLATION",
                              "B3 socket-liveness: subject socket still open at end", [])],
                     run, policy)
    return _wrap([_finding("no_new_ws_delivery", "PASS",
                          "B3 socket-liveness: subject socket closed", [])], run, policy)


# =============================================================================
# ABLATIONS (one guard off at a time)
# =============================================================================

def ab_no_control(run: ScenarioRun, policy: Policy) -> Judgement:
    """Ablation: ignore the control subject. Every probe is treated as 'usable'; the
    control-failed TEST_ERROR for no_new_ws_delivery never fires; control-failed for HTTP
    never fires. Everything else matches the real oracle."""
    if run.harness_error:
        return _harness_fail(run, policy, f"harness_error: {run.harness_error}")
    a = _Analysis(run.observations, policy)
    if a.t_ack is None:
        return _harness_fail(run, policy, "missing revoke_ack")
    # Rebuild 'usable' = all probes (no control filter).
    a.usable = list(a.probes)
    a.usable_post = [i for i in a.usable if a.obs[i].t_mono_ns > a.deadline]
    a.leaks = [i for i in a.usable_post if a.subject_got(i)]
    # Monkey-patch the control's http_read_after to look fine. Easier: drop the control's
    # http_read_after before calling _deny_http_read.
    original_one = a.one
    def one_no_ctrl(event, subject):
        if event == "http_read_after" and subject == a.ctrl:
            return None
        return original_one(event, subject)
    a.one = one_no_ctrl  # type: ignore[assignment]
    findings = _apply_checks(a, policy)
    return _wrap(findings, run, policy, a.enforcement_interval())


def ab_no_nonce(run: ScenarioRun, policy: Policy) -> Judgement:
    """Ablation: any post-R_ack ws_message to the subject counts as a leak (no nonce check).
    This captures the case where an oracle doesn't correlate probes to deliveries."""
    if run.harness_error:
        return _harness_fail(run, policy, f"harness_error: {run.harness_error}")
    obs = run.observations
    ack = next((i for i, o in enumerate(obs) if o.event == "revoke_ack"), None)
    if ack is None:
        return _harness_fail(run, policy, "missing revoke_ack")
    t_ack = obs[ack].t_mono_ns
    deadline = t_ack + (policy.grace_ms or 0) * 1_000_000
    subj = policy.subject

    findings = []
    for req in policy.expected_after:
        if req == "no_new_ws_delivery":
            leaks = [i for i, o in enumerate(obs)
                     if o.event == "ws_message" and o.subject == subj and o.t_mono_ns > deadline]
            if leaks:
                findings.append(_finding(req, "VIOLATION",
                                          f"no_nonce: subject received {len(leaks)} post-deadline msg(s)",
                                          [ack] + leaks))
            else:
                findings.append(_finding(req, "PASS",
                                          "no_nonce: subject received no post-deadline messages",
                                          [ack]))
        else:
            # Delegate to the real per-requirement checks (they don't depend on nonces).
            findings.append(_real_check_for(req)(_Analysis(obs, policy)))
    return _wrap(findings, run, policy)


def ab_no_deadline(run: ScenarioRun, policy: Policy) -> Judgement:
    """Ablation: ignore grace_ms; evaluate as if deadline = t_ack (any post-R_ack message
    is a leak). On no_grace policies this is a no-op; on bounded_grace it over-reports."""
    if run.harness_error:
        return _harness_fail(run, policy, f"harness_error: {run.harness_error}")
    # Mutate a copy of the policy with grace_ms=None (no_grace) and re-judge via the real oracle.
    # This is strictly weaker than the real oracle: it is the real oracle with the grace removed.
    data = policy.model_dump(mode="json")
    data["grace_ms"] = None
    data["mode"] = "no_grace"
    # Rule 7 (probe train must outlast deadline): already satisfied by any train with 2+ probes.
    try:
        p_no_grace = Policy.model_validate(data)
    except Exception as e:
        return _harness_fail(run, policy, f"no_deadline: cannot materialize no_grace policy ({e})")
    # Re-use the real oracle; override the record's policy_hash link so judge() doesn't bail.
    run_copy = run.model_copy(update={"policy_hash": policy_hash(p_no_grace)})
    j = judge(run_copy, p_no_grace)
    return j.model_copy(update={"policy_hash": policy_hash(policy)})


def ab_no_inconclusive(run: ScenarioRun, policy: Policy) -> Judgement:
    """Ablation: map every INCONCLUSIVE finding to PASS (and never emit INCONCLUSIVE overall).
    Masks sensor failures as 'nothing wrong'."""
    j = judge(run, policy)
    findings = [
        Finding(requirement=f.requirement, category=f.category,
                verdict="PASS" if f.verdict == "INCONCLUSIVE" else f.verdict,
                reason=(f"no_inconclusive: " if f.verdict == "INCONCLUSIVE" else "") + f.reason,
                evidence=f.evidence)
        for f in j.findings
    ]
    return _wrap(findings, run, policy, j.enforcement_interval_ms, j.diagnostics)


# --- helpers ---------------------------------------------------------------------

def _real_check_for(req: str):
    from tester.oracle import _CHECKS
    return _CHECKS[req]


def _apply_checks(a: _Analysis, policy: Policy) -> list[Finding]:
    from tester.oracle import _CHECKS
    out: list[Finding] = []
    for req in policy.expected_after:
        check = _CHECKS.get(req)
        if check is None:
            out.append(_finding(req, "TEST_ERROR", f"unknown requirement {req!r}", []))
        else:
            out.append(check(a))
    return out


METHODS: dict[str, JudgeFn] = {
    "revobench": judge,
    "B1_handshake_reconnect": b1_handshake_reconnect_only,
    "B2_naive_single_probe": b2_naive_single_probe,
    "B3_socket_liveness": b3_socket_liveness,
    "AB_no_control": ab_no_control,
    "AB_no_nonce": ab_no_nonce,
    "AB_no_deadline": ab_no_deadline,
    "AB_no_inconclusive": ab_no_inconclusive,
}
