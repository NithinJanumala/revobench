"""Policy model: describes one revocation test and what "correct" behaviour looks like."""

import hashlib
import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Trigger = Literal[
    "membership_removal",
    "session_revocation",
    "global_session_revocation",
    "logout",
    "user_deactivation",
    "token_revocation",
]
Channel = Literal["http", "websocket"]
Mode = Literal["no_grace", "bounded_grace", "lifecycle_close"]
Expectation = Literal[
    "deny_http_read",
    "no_new_ws_delivery",
    "deny_ws_reconnect",
    "close_ws",
]

# Which channel each expectation needs in order to be testable at all.
REQUIRED_CHANNEL: dict[str, str] = {
    "deny_http_read": "http",
    "no_new_ws_delivery": "websocket",
    "deny_ws_reconnect": "websocket",
    "close_ws": "websocket",
}


class Probe(BaseModel):
    """How the tester checks for leaks after revocation."""

    model_config = ConfigDict(extra="forbid")

    timeout_ms: int = Field(gt=0)
    repeats: int = Field(ge=1, le=100)
    interval_ms: int = Field(gt=0)


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_id: str = Field(min_length=1)
    version: str
    description: str
    subject: str
    control_subject: str
    resource: str
    trigger: Trigger
    channels: list[Channel] = Field(min_length=1)
    mode: Mode
    grace_ms: int | None = None
    expected_after: list[Expectation] = Field(min_length=1)
    in_flight_rule: Literal["inconclusive"] = "inconclusive"
    probe: Probe

    @field_validator("channels")
    @classmethod
    def channels_unique(cls, v: list[str]) -> list[str]:
        if len(v) != len(set(v)):
            raise ValueError(f"channels must not contain duplicates, got {v}")
        return v

    @model_validator(mode="after")
    def check_rules(self) -> "Policy":
        # Rule 1: bounded_grace needs a positive grace window.
        if self.mode == "bounded_grace" and (self.grace_ms is None or self.grace_ms <= 0):
            raise ValueError("mode 'bounded_grace' requires grace_ms > 0")

        # Rule 2: no_grace forbids grace_ms; lifecycle_close allows None or >= 0.
        if self.mode == "no_grace" and self.grace_ms is not None:
            raise ValueError("mode 'no_grace' requires grace_ms to be null")
        if self.mode == "lifecycle_close" and self.grace_ms is not None and self.grace_ms < 0:
            raise ValueError("mode 'lifecycle_close' requires grace_ms >= 0 or null")

        # Rule 3: lifecycle_close is about closing the socket, so it must expect that.
        if self.mode == "lifecycle_close" and "close_ws" not in self.expected_after:
            raise ValueError("mode 'lifecycle_close' requires 'close_ws' in expected_after")

        # Rule 4: every expectation must be testable on a declared channel.
        for exp in self.expected_after:
            needed = REQUIRED_CHANNEL[exp]
            if needed not in self.channels:
                raise ValueError(f"expected_after '{exp}' requires '{needed}' in channels")

        # Rule 5: the control identity must be a different user.
        if self.subject == self.control_subject:
            raise ValueError("subject and control_subject must be different")

        # Rule 6: probes must wait longer than the grace window.
        if self.grace_ms is not None and self.probe.timeout_ms <= self.grace_ms:
            raise ValueError(
                f"probe.timeout_ms ({self.probe.timeout_ms}) must be greater than "
                f"grace_ms ({self.grace_ms})"
            )

        # Rule 7: the probe train must reach past the deadline, or a leak after it is invisible.
        if self.mode in ("no_grace", "bounded_grace") and "websocket" in self.channels:
            span = (self.probe.repeats - 1) * self.probe.interval_ms
            grace = self.grace_ms or 0
            if span <= grace:
                raise ValueError(
                    f"(probe.repeats - 1) * probe.interval_ms ({span}) must be greater than "
                    f"grace_ms ({grace}) so at least one probe is published after the deadline"
                )

        return self


def load_policy(path: str | Path) -> Policy:
    """Read a policy JSON file and validate it. Raises pydantic.ValidationError if invalid."""
    text = Path(path).read_text(encoding="utf-8")
    return Policy.model_validate_json(text)


def policy_hash(policy: Policy) -> str:
    """SHA-256 of the policy as canonical JSON (sorted keys, no spaces)."""
    canonical = json.dumps(
        policy.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
