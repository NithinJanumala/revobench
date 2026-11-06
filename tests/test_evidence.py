"""Evidence storage, redaction, offline re-judging and summaries (hand-built runs, no server)."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from test_oracle import IMMEDIATE, build, make_policy  # hand-built ScenarioRun helpers
from tester.evidence import RedactionError, append_jsonl, load_jsonl, make_record
from tester.oracle import Judgement
from tester.policy import load_policy, policy_hash
from tester.rejudge import changed, rejudge
from tester.summary import summarize

ROOT = Path(__file__).parent.parent
FAKE_TOKEN = "tok_FAKE_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e"


def record(run_kwargs=None, policy=None, label="lab:test", **kwargs):
    policy = policy or make_policy()
    run = build(policy, **(run_kwargs or {}))
    return make_record(run, policy, admin="priya", target_url="http://127.0.0.1:1",
                       target_label=label, **kwargs)


# 1 ----------------------------------------------------------------------------------------
def test_round_trip_unchanged(tmp_path):
    rec = record({"subject_gets": {0, 1}})
    path = tmp_path / "ev.jsonl"
    append_jsonl(path, rec)
    assert load_jsonl(path) == [rec]


def test_policy_source_hash_matches_original_file():
    rec = record()  # built from make_policy(), the unmodified on-disk policy
    # policy_source_hash is the hash of the ORIGINAL policy, so it matches the file...
    assert rec.policy_source_hash == policy_hash(load_policy(IMMEDIATE))
    # ...while the stored policy_hash is the REDACTED policy (subject/control renamed), so differs.
    assert rec.policy_hash != rec.policy_source_hash
    assert rec.policy.subject == "subject"


# 2 ----------------------------------------------------------------------------------------
def test_redaction_fails_loudly_on_token(tmp_path):
    policy = make_policy()
    run = build(policy)
    run.observations[-1].detail["error"] = f"boom {FAKE_TOKEN}"  # a token sneaked into a field
    with pytest.raises(RedactionError):
        make_record(run, policy, admin="priya", target_url="u", target_label="l",
                    secrets=[FAKE_TOKEN])

    # Even if the record was built without knowing the secret, the writer refuses it.
    rec = make_record(run, policy, admin="priya", target_url="u", target_label="l")
    path = tmp_path / "ev.jsonl"
    with pytest.raises(RedactionError):
        append_jsonl(path, rec, secrets=[FAKE_TOKEN])
    assert not path.exists()  # nothing was written


def test_identities_replaced_by_roles(tmp_path):
    path = tmp_path / "ev.jsonl"
    append_jsonl(path, record({"subject_gets": {0}}))
    text = path.read_text(encoding="utf-8")
    for name in ("rahul", "anita", "priya"):
        assert name not in text
    rec = load_jsonl(path)[0]
    assert {o.subject for o in rec.run.observations} <= {"subject", "control", "admin"}
    assert rec.policy.subject == "subject" and rec.policy.control_subject == "control"


def test_non_allowlisted_detail_is_dropped():
    policy = make_policy()
    run = build(policy)
    run.observations[-1].detail["body"] = "Project X confidential plan v1"
    rec = make_record(run, policy, admin="priya", target_url="u", target_label="l")
    assert "confidential" not in rec.model_dump_json()


# 3 ----------------------------------------------------------------------------------------
def test_append_never_overwrites(tmp_path):
    path = tmp_path / "ev.jsonl"
    append_jsonl(path, record())
    first = path.read_text(encoding="utf-8")
    append_jsonl(path, record({"subject_gets": {0}}))
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    assert len(lines) == 2
    assert lines[0] == first


# 4-5 --------------------------------------------------------------------------------------
def three_records():
    return [
        record(),                                     # PASS, subject socket open
        record({"subject_gets": {0, 1}}),             # VIOLATION
        record({"subject_closed_at_ms": 0.5}),        # PASS, subject socket closed
    ]


def test_rejudge_same_oracle_no_changes(tmp_path):
    path = tmp_path / "ev.jsonl"
    for rec in three_records():
        append_jsonl(path, rec)
    results = rejudge(load_jsonl(path))
    assert len(results) == 3
    assert changed(results) == []


def naive_judge(run, policy) -> Judgement:
    """Deliberately wrong: 'socket still open at the end' == VIOLATION."""
    open_at_end = any(o.event == "ws_listen_end" and o.subject == "subject"
                      and o.detail.get("still_open") for o in run.observations)
    return Judgement(overall="VIOLATION" if open_at_end else "PASS", findings=[],
                     enforcement_interval_ms=None, diagnostics=[],
                     policy_hash=run.policy_hash, run_id=run.run_id)


def test_rejudge_with_ablated_judge_counts_changes():
    recs = three_records()
    results = rejudge(recs, judge_fn=naive_judge)
    assert [(old, new) for _, old, new in results] == [
        ("PASS", "VIOLATION"),       # changed: open socket but no leak
        ("VIOLATION", "VIOLATION"),
        ("PASS", "PASS"),
    ]
    assert [row[0] for row in changed(results)] == [recs[0].record_id]


# 6 ----------------------------------------------------------------------------------------
def test_summary_counts_and_intervals():
    # no_grace probes at 1, 201, 401, 601, 801 ms after R_ack
    recs = [
        record({"subject_gets": {0}}),         # VIOLATION, interval (1, 201)
        record({"subject_gets": {0, 1}}),      # VIOLATION, interval (201, 401)
        record({"subject_gets": {0, 1, 2}}),   # VIOLATION, interval (401, 601)
        record(),                              # PASS, no interval
        record(label="lab:other"),             # separate group
    ]
    rows = summarize(recs)
    assert [r.target_label for r in rows] == ["lab:other", "lab:test"]
    row = rows[1]
    assert row.counts == {"PASS": 1, "VIOLATION": 3, "INCONCLUSIVE": 0, "TEST_ERROR": 0}
    assert row.n_intervals == 3
    assert row.median_interval_ms == (201.0, 401.0)
    assert (row.min_low_ms, row.max_high_ms) == (1.0, 601.0)
    assert rows[0].counts["PASS"] == 1


# integration: the real CLI against a real lab server ---------------------------------------
def write_fast_policy(path: Path) -> Path:
    data = json.loads((ROOT / "policies" / "project_access_immediate.json").read_text("utf-8"))
    data["probe"].update(repeats=3, interval_ms=200, timeout_ms=800)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "tester.cli", *args], cwd=ROOT,
                          capture_output=True, text=True, timeout=120)


@pytest.mark.integration
@pytest.mark.parametrize("lab_server, expected", [
    (("secure", 3000), "PASS"),
    (("vuln_subscribe_only", 3000), "VIOLATION"),
], indirect=["lab_server"], ids=["secure", "vuln_subscribe_only"])
def test_cli_run_and_rejudge(lab_server, expected, tmp_path):
    out = tmp_path / "ev.jsonl"
    policy = write_fast_policy(tmp_path / "policy.json")

    r = cli("run", "--policy", str(policy), "--target-url", lab_server,
            "--target-label", "lab:test", "--scenario", "revoke_membership",
            "--repeats", "2", "--out", str(out))
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"summary: " in r.stdout and f"{expected}=2" in r.stdout

    records = load_jsonl(out)
    assert [rec.judgement.overall for rec in records] == [expected, expected]
    assert all(rec.run.harness_error is None for rec in records)

    r = cli("rejudge", "--in", str(out))
    assert r.returncode == 0
    assert "2 records re-judged, 0 verdicts changed" in r.stdout

    r = cli("summary", "--in", str(out))
    assert r.returncode == 0 and "lab:test" in r.stdout
