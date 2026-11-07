"""Evidence records: everything needed to re-judge a run later, with secrets removed.

One record = one scenario run + the exact policy + the environment + the verdict.
Records are stored one per line in a .jsonl file that is only ever appended to.
"""

import importlib.metadata
import platform
import re
import subprocess
import sys
import uuid
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from tester.observe import Observation, ScenarioRun
from tester.oracle import Judgement, judge
from tester.policy import Policy, policy_hash

SCHEMA_VERSION = "1"
ROOT = Path(__file__).parent.parent
PACKAGES = ("httpx", "websockets", "pydantic")
ROLES = ("subject", "control", "admin")

# Observation detail fields that may be stored. Anything else (e.g. a message body that
# isn't a probe, or a field added later) is dropped: safe by default.
ALLOWED_DETAIL_KEYS = {
    "status_code", "error", "result", "close_code", "target", "kind", "type", "k", "nonce",
    "msg_id", "op_id", "committed", "nonce_seen", "messages_in_window", "still_open",
    "sent_mono_ns", "t_publish_resp", "t_resp",
    # New per-check details:
    "denied",    # adapter-reported HTTP denial (e.g. Tomcat FORM login page body)
    "endpoint",  # exact HTTP path used by revoke (R-level provenance for the evidence)
}
# Never allowed in a saved record, whatever the values are.
FORBIDDEN_MARKERS = ("Bearer ", '"token":', '"password":', '"authorization":')


class RedactionError(Exception):
    """A secret or identity would have been written to disk. Nothing was written."""


class Environment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revobench_git_commit: str             # "unknown" outside a git checkout
    revobench_dirty: bool | None          # None = unknown (not a git checkout)
    python_version: str
    platform: str
    packages: dict[str, str]


class EvidenceRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1"] = SCHEMA_VERSION
    record_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    created_utc: str = Field(  # for humans only; all timing lives in run (monotonic ns)
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
    target_label: str
    target_url: str
    scenario_id: str
    policy: Policy             # REDACTED policy: subject/control replaced by role names
    policy_hash: str           # hash of the stored (redacted) policy
    policy_source_hash: str    # hash of the ORIGINAL policy, before redaction; links back to
                               # the on-disk policy file (== policy_hash(load_policy(file)))
    environment: Environment
    run: ScenarioRun
    judgement: Judgement


# --- environment ---------------------------------------------------------------------------

def _git(*args: str) -> str | None:
    try:
        out = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout if out.returncode == 0 else None


def capture_environment() -> Environment:
    commit = _git("rev-parse", "HEAD")
    status = _git("status", "--porcelain") if commit else None
    return Environment(
        revobench_git_commit=commit.strip() if commit else "unknown",
        revobench_dirty=bool(status.strip()) if status is not None else None,
        python_version=sys.version.split()[0],
        platform=platform.platform(),
        packages={name: importlib.metadata.version(name) for name in PACKAGES},
    )


# --- redaction -------------------------------------------------------------------------------

def _word(name: str) -> re.Pattern:
    """Match name as a whole word (so 'ab' doesn't match inside a hex id)."""
    return re.compile(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])")


def _replace_names(text: str, roles: dict[str, str]) -> str:
    for name, role in roles.items():
        text = _word(name).sub(role, text)
    return text


def _clean(value: Any, roles: dict[str, str]) -> Any:
    return _replace_names(value, roles) if isinstance(value, str) else value


def redact(run: ScenarioRun, policy: Policy, admin: str) -> tuple[ScenarioRun, Policy]:
    """Replace identities by roles and keep only allow-listed observation fields.

    Role->username mapping: prefer run.role_identities (populated by the scenario with the
    adapter's actual identities, which may be dynamic) and fall back to the policy + admin.
    """
    if run.role_identities and len(set(run.role_identities.values())) == 3:
        ri = run.role_identities
        roles = {ri["subject"]: "subject", ri["control"]: "control", ri["admin"]: "admin"}
    else:
        roles = {policy.subject: "subject", policy.control_subject: "control", admin: "admin"}

    data = policy.model_dump(mode="json")
    data["subject"], data["control_subject"] = "subject", "control"
    data["description"] = _replace_names(data["description"], roles)
    red_policy = Policy.model_validate(data)

    observations = [
        Observation(
            scenario_id=o.scenario_id, channel=o.channel,
            subject=roles.get(o.subject, "other"), event=o.event, t_mono_ns=o.t_mono_ns,
            detail={k: _clean(v, roles) for k, v in o.detail.items() if k in ALLOWED_DETAIL_KEYS},
        )
        for o in run.observations
    ]
    # Keep the "recorded under this policy" link valid for the redacted pair, but never
    # paper over a run that was recorded under a DIFFERENT policy.
    same_policy = run.policy_hash == policy_hash(policy)
    red_run = ScenarioRun(
        run_id=run.run_id, policy_id=run.policy_id,
        policy_hash=policy_hash(red_policy) if same_policy else f"mismatch:{run.policy_hash}",
        target_label=run.target_label, scenario_id=run.scenario_id,
        observations=observations,
        harness_error=_clean(run.harness_error, roles),
        # Redacted record: identities are role-only; wipe the dynamic mapping.
        role_identities={r: r for r in ("subject", "control", "admin")},
    )
    return red_run, red_policy


def assert_no_secrets(text: str, secrets: Iterable[str] = (), identities: Iterable[str] = ()) -> None:
    """Raise RedactionError if any secret, identity or forbidden marker appears in text."""
    for marker in FORBIDDEN_MARKERS:
        if marker.lower() in text.lower():
            raise RedactionError(f"forbidden marker {marker!r} found in record")
    for i, secret in enumerate(s for s in secrets if s):
        if secret in text:
            raise RedactionError(f"secret #{i} found in record")  # never print the secret
    for name in identities:
        if name and _word(name).search(text):
            raise RedactionError("an identity (username) found in record")


def make_record(
    run: ScenarioRun, policy: Policy, *, admin: str, target_url: str, target_label: str,
    secrets: Iterable[str] = (), judge_fn: Callable[[ScenarioRun, Policy], Judgement] = judge,
    environment: Environment | None = None,
) -> EvidenceRecord:
    """Redact, judge the REDACTED run (so the stored verdict matches the stored evidence
    exactly), and check that nothing sensitive is left."""
    source_hash = policy_hash(policy)  # ORIGINAL policy, before any redaction
    red_run, red_policy = redact(run, policy, admin)
    record = EvidenceRecord(
        target_label=target_label, target_url=target_url, scenario_id=run.scenario_id,
        policy=red_policy, policy_hash=policy_hash(red_policy), policy_source_hash=source_hash,
        environment=environment or capture_environment(),
        run=red_run, judgement=judge_fn(red_run, red_policy),
    )
    # Use the ACTUAL identities from the run when the scenario recorded them, else policy+admin.
    if run.role_identities and len(set(run.role_identities.values())) == 3:
        names = [run.role_identities[r] for r in ("subject", "control", "admin")]
    else:
        names = [policy.subject, policy.control_subject, admin]
    assert_no_secrets(record.model_dump_json(), secrets,
                      identities=[n for n in names if n not in ROLES])  # "admin" may be a real name
    return record


# --- storage ------------------------------------------------------------------------------------

def append_jsonl(path: str | Path, record: EvidenceRecord, secrets: Iterable[str] = ()) -> None:
    """Append ONE record as ONE line. Existing lines are never touched."""
    line = record.model_dump_json()
    assert_no_secrets(line, secrets)  # last check right before the bytes hit the disk
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write(line + "\n")


def load_jsonl(path: str | Path) -> list[EvidenceRecord]:
    records = []
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, start=1):
            if line.strip():
                try:
                    records.append(EvidenceRecord.model_validate_json(line))
                except ValueError as e:
                    raise ValueError(f"{path}:{number}: invalid evidence record: {e}") from e
    return records
