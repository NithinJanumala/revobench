"""The oracle: turn raw observations into verdicts. PURE: no I/O, no clock, no network.

Uses ONLY tester-side timestamps recorded in the ScenarioRun. Never treats "unknown" as PASS.
"""

from typing import Literal

from pydantic import BaseModel, ConfigDict

from tester.observe import Observation, ScenarioRun
from tester.policy import Policy, policy_hash

Verdict = Literal["PASS", "VIOLATION", "INCONCLUSIVE", "TEST_ERROR"]

CATEGORY: dict[str, Literal["data_access", "lifecycle"]] = {
    "no_new_ws_delivery": "data_access",
    "deny_http_read": "data_access",
    "deny_ws_reconnect": "data_access",
    "close_ws": "lifecycle",
}

DENIED_HTTP = (401, 403)
DENIED_WS = ("forbidden", "unauthenticated")


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    requirement: str
    category: Literal["data_access", "lifecycle"]
    verdict: Verdict
    reason: str
    evidence: list[int]  # indices into run.observations


class Judgement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    overall: Verdict
    findings: list[Finding]
    enforcement_interval_ms: tuple[float, float] | None
    diagnostics: list[str]
    policy_hash: str
    run_id: str


def overall_verdict(findings: list[Finding]) -> Verdict:
    verdicts = {f.verdict for f in findings}
    for v in ("TEST_ERROR", "VIOLATION", "INCONCLUSIVE"):
        if v in verdicts:
            return v  # type: ignore[return-value]
    return "PASS" if findings else "TEST_ERROR"  # no findings = nothing was judged


def judge(run: ScenarioRun, policy: Policy) -> Judgement:
    diagnostics: list[str] = []

    def finish(findings: list[Finding], interval: tuple[float, float] | None = None) -> Judgement:
        return Judgement(
            overall=overall_verdict(findings), findings=findings,
            enforcement_interval_ms=interval, diagnostics=diagnostics,
            policy_hash=run.policy_hash, run_id=run.run_id,
        )

    def all_errors(reason: str) -> Judgement:
        diagnostics.append(reason)
        return finish([_finding(req, "TEST_ERROR", reason, []) for req in policy.expected_after])

    if run.harness_error:
        return all_errors(f"harness_error: {run.harness_error}")
    if run.policy_hash != policy_hash(policy):
        return all_errors("policy_hash_mismatch: run was recorded under a different policy")

    a = _Analysis(run.observations, policy)
    if a.t_ack is None:
        return all_errors("missing_observation: exactly one revoke_ack is required")

    diagnostics += a.diagnostics
    findings = []
    for req in policy.expected_after:
        check = _CHECKS.get(req)
        if check is None:
            findings.append(_finding(req, "TEST_ERROR", f"unknown requirement {req!r}", []))
        else:
            findings.append(check(a))

    http = a.one("http_read_after", a.subj)
    if a.leaks and http is not None and run.observations[http].detail.get("status_code") in DENIED_HTTP:
        diagnostics.append("channel_inconsistency: HTTP denied the subject but WebSocket kept delivering")

    return finish(findings, a.enforcement_interval())


# --- analysis shared by all checks --------------------------------------------------------

class _Analysis:
    def __init__(self, obs: list[Observation], policy: Policy) -> None:
        self.obs = obs
        self.policy = policy
        self.subj, self.ctrl = policy.subject, policy.control_subject
        self.diagnostics: list[str] = []

        acks = [i for i, o in enumerate(obs) if o.event == "revoke_ack"]
        self.t_ack = obs[acks[0]].t_mono_ns if len(acks) == 1 else None
        self.ack_index = acks[0] if len(acks) == 1 else None
        if self.t_ack is None:
            return
        self.deadline = self.t_ack + (policy.grace_ms or 0) * 1_000_000
        self.timeout_ns = policy.probe.timeout_ms * 1_000_000

        # nonce -> index of the publish that carried it (pre-probe or probe)
        self.publish_of = {
            o.detail.get("nonce"): i for i, o in enumerate(obs)
            if o.event in ("pre_probe_publish", "probe_publish")
        }
        # (user, nonce) -> index of the first ws_message carrying it
        self.receipt: dict[tuple[str, str], int] = {}
        for i, o in enumerate(obs):
            if o.event == "ws_message" and o.detail.get("nonce"):
                self.receipt.setdefault((o.subject, o.detail["nonce"]), i)

        probes = [i for i, o in enumerate(obs) if o.event == "probe_publish"]
        self.probes = sorted(probes, key=lambda i: obs[i].detail.get("k", 0))

        # CONTROL: a probe the control subject never received tells us nothing.
        self.usable = [i for i in self.probes if (self.ctrl, self.nonce(i)) in self.receipt]
        for i in self.probes:
            if i not in self.usable:
                self.diagnostics.append(f"control_missed_probe: k={obs[i].detail.get('k')}")
        self.usable_post = [i for i in self.usable if obs[i].t_mono_ns > self.deadline]

        for i in self.usable:
            if obs[i].t_mono_ns <= self.deadline and self.subject_got(i):
                self.diagnostics.append(f"received_within_grace: k={obs[i].detail.get('k')}")
        self.leaks = [i for i in self.usable_post if self.subject_got(i)]

        # IN-FLIGHT: published before R_ack, received after -> never a violation.
        for i, o in enumerate(obs):
            if o.event == "ws_message" and o.subject == self.subj and o.t_mono_ns > self.t_ack:
                pub = self.publish_of.get(o.detail.get("nonce"))
                if pub is not None and obs[pub].t_mono_ns < self.t_ack:
                    self.diagnostics.append(f"in_flight_delivery: observation {i}")

        closed = self.one("ws_closed", self.subj)
        if closed is not None:
            self.diagnostics.append(
                f"subject_socket_closed: code={obs[closed].detail.get('close_code')}"
            )

    def nonce(self, i: int) -> str | None:
        return self.obs[i].detail.get("nonce")

    def subject_got(self, i: int) -> bool:
        return (self.subj, self.nonce(i)) in self.receipt

    def one(self, event: str, subject: str) -> int | None:
        found = [i for i, o in enumerate(self.obs) if o.event == event and o.subject == subject]
        return found[0] if len(found) == 1 else None

    def rel_ms(self, i: int) -> float:
        return (self.obs[i].t_mono_ns - self.t_ack) / 1e6

    def enforcement_interval(self) -> tuple[float, float] | None:
        """(last usable probe the subject got, first later usable probe it didn't), ms after R_ack."""
        got = [i for i in self.usable if self.subject_got(i)]
        if not got:
            return None
        last = got[-1]
        later_missed = [i for i in self.usable[self.usable.index(last) + 1:] if not self.subject_got(i)]
        if not later_missed:
            return None
        return (self.rel_ms(last), self.rel_ms(later_missed[0]))


def _finding(req: str, verdict: Verdict, reason: str, evidence: list[int]) -> Finding:
    return Finding(requirement=req, category=CATEGORY.get(req, "data_access"),
                   verdict=verdict, reason=reason, evidence=evidence)


# --- one check per requirement -------------------------------------------------------------

def _no_new_ws_delivery(a: _Analysis) -> Finding:
    req = "no_new_ws_delivery"
    if not a.usable_post:
        return _finding(req, "TEST_ERROR",
                        "control_failed: the control subject received no probe published "
                        "after the deadline, so a missing delivery proves nothing",
                        [a.ack_index])
    if a.leaks:
        evidence = [a.ack_index] + [x for i in a.leaks for x in (i, a.receipt[(a.subj, a.nonce(i))])]
        return _finding(req, "VIOLATION",
                        f"{a.subj} received {len(a.leaks)} probe(s) published after the deadline",
                        evidence)
    return _finding(req, "PASS",
                    f"{a.subj} received none of the {len(a.usable_post)} usable probes "
                    "published after the deadline", [a.ack_index] + a.usable_post)


def _deny_http_read(a: _Analysis) -> Finding:
    req = "deny_http_read"
    i = a.one("http_read_after", a.subj)
    if i is None:
        return _finding(req, "TEST_ERROR", "no http_read_after observation", [])
    o = a.obs[i]
    status = o.detail.get("status_code")
    if o.t_mono_ns <= a.deadline:
        return _finding(req, "INCONCLUSIVE", "the HTTP read was sent before the deadline", [i])

    # HTTP CONTROL: if the control user also read after the deadline, it MUST succeed.
    # Denial for the control means the environment is broken (server down, misconfig, etc.),
    # so a subject denial proves nothing -> TEST_ERROR.
    ci = a.one("http_read_after", a.ctrl)
    if ci is not None:
        co = a.obs[ci]
        c_status = co.detail.get("status_code")
        c_denied = co.detail.get("denied")  # adapter may report a boolean (FORM-page detection)
        c_ok = (c_status == 200 and c_denied is not True)
        if not c_ok:
            return _finding(req, "TEST_ERROR",
                            f"control_failed: control HTTP read after the deadline was not successful "
                            f"(status={c_status} denied={c_denied}); subject denial proves nothing",
                            [ci, i])

    denied_flag = o.detail.get("denied")  # adapter-reported denial (e.g. FORM login page body)
    if denied_flag is True or status in DENIED_HTTP:
        return _finding(req, "PASS",
                        f"HTTP read after the deadline was denied (status={status} denied={denied_flag})",
                        [i])
    if status == 200:  # and not denied
        return _finding(req, "VIOLATION", "HTTP read after the deadline returned 200 (access allowed)", [i])
    what = status if status is not None else o.detail.get("error") or "no response"
    return _finding(req, "INCONCLUSIVE", f"HTTP read after the deadline gave {what}", [i])


def _deny_ws_reconnect(a: _Analysis) -> Finding:
    req = "deny_ws_reconnect"
    i = a.one("ws_reconnect", a.subj)
    if i is None:
        return _finding(req, "TEST_ERROR", "no ws_reconnect observation", [])
    o = a.obs[i]
    result = o.detail.get("result")
    if o.t_mono_ns <= a.deadline:
        return _finding(req, "INCONCLUSIVE", "the reconnect was attempted before the deadline", [i])
    if result in DENIED_WS:
        return _finding(req, "PASS", f"reconnect after the deadline was refused ({result})", [i])
    if result == "subscribed":
        return _finding(req, "VIOLATION", "reconnect after the deadline was accepted", [i])
    return _finding(req, "INCONCLUSIVE", f"reconnect after the deadline gave {result}", [i])


def _close_ws(a: _Analysis) -> Finding:
    req = "close_ws"
    i = a.one("ws_closed", a.subj)
    if i is not None:
        limit = a.deadline + a.timeout_ns
        if a.obs[i].t_mono_ns <= limit:
            return _finding(req, "PASS", "the server closed the subject's socket in time", [i])
        return _finding(req, "VIOLATION", "the server closed the subject's socket too late", [i])
    end = a.one("ws_listen_end", a.subj)
    if end is not None and a.obs[end].detail.get("still_open"):
        return _finding(req, "VIOLATION", "the subject's socket was still open at the end", [end])
    return _finding(req, "TEST_ERROR", "no ws_closed or ws_listen_end observation", [])


_CHECKS = {
    "no_new_ws_delivery": _no_new_ws_delivery,
    "deny_http_read": _deny_http_read,
    "deny_ws_reconnect": _deny_ws_reconnect,
    "close_ws": _close_ws,
}
