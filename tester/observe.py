"""Raw observations: what the tester saw, when (client monotonic clock). No verdicts here."""

import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Observation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    channel: Literal["http", "websocket"]
    subject: str           # whose action/socket this is, e.g. "rahul", "anita", "priya"
    event: str             # e.g. "login", "probe_result", "revoke_ack"
    t_mono_ns: int         # client-side time.perf_counter_ns()
    detail: dict[str, Any] = Field(default_factory=dict)


class ScenarioRun(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    policy_id: str
    policy_hash: str
    target_label: str
    scenario_id: str
    observations: list[Observation] = Field(default_factory=list)
    harness_error: str | None = None  # set when the TEST ITSELF broke, not the target
    # Actual role->username mapping used this run (what the ADAPTER produced). Needed when an
    # adapter mints identities dynamically (e.g. Rocket.Chat creates a fresh subject per run).
    # Redaction uses this if present, else falls back to policy.subject/control_subject + admin.
    role_identities: dict[str, str] = Field(default_factory=dict)
