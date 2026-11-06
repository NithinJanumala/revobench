"""Aggregate evidence records into a results table."""

from collections import Counter, defaultdict
from collections.abc import Iterable
from statistics import median

from pydantic import BaseModel, ConfigDict

from tester.evidence import EvidenceRecord

VERDICTS = ("PASS", "VIOLATION", "INCONCLUSIVE", "TEST_ERROR")


class SummaryRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_label: str
    scenario_id: str
    policy_id: str
    counts: dict[str, int]                         # verdict -> number of runs
    n_intervals: int                               # runs with a bracketed enforcement interval
    median_interval_ms: tuple[float, float] | None  # (median of lows, median of highs)
    min_low_ms: float | None
    max_high_ms: float | None


def summarize(records: Iterable[EvidenceRecord]) -> list[SummaryRow]:
    groups: dict[tuple[str, str, str], list[EvidenceRecord]] = defaultdict(list)
    for r in records:
        groups[(r.target_label, r.scenario_id, r.policy.policy_id)].append(r)

    rows = []
    for (label, scenario, policy_id), group in sorted(groups.items()):
        counts = Counter(r.judgement.overall for r in group)
        intervals = [r.judgement.enforcement_interval_ms for r in group
                     if r.judgement.enforcement_interval_ms is not None]
        lows, highs = [i[0] for i in intervals], [i[1] for i in intervals]
        rows.append(SummaryRow(
            target_label=label, scenario_id=scenario, policy_id=policy_id,
            counts={v: counts.get(v, 0) for v in VERDICTS},
            n_intervals=len(intervals),
            median_interval_ms=(median(lows), median(highs)) if intervals else None,
            min_low_ms=min(lows) if intervals else None,
            max_high_ms=max(highs) if intervals else None,
        ))
    return rows


def format_interval(interval: tuple[float, float] | None) -> str:
    """'(low,high]ms': enforcement happened after `low` and no later than `high`."""
    return "-" if interval is None else f"({interval[0]:.0f},{interval[1]:.0f}]ms"


def format_table(rows: list[SummaryRow]) -> str:
    header = ["target_label", "scenario", "policy_id", *VERDICTS, "median_interval", "min..max"]
    lines = [header]
    for r in rows:
        span = "-" if r.min_low_ms is None else f"{r.min_low_ms:.0f}..{r.max_high_ms:.0f}ms"
        lines.append([r.target_label, r.scenario_id, r.policy_id,
                      *(str(r.counts[v]) for v in VERDICTS),
                      format_interval(r.median_interval_ms), span])
    widths = [max(len(row[c]) for row in lines) for c in range(len(header))]
    return "\n".join("  ".join(cell.ljust(w) for cell, w in zip(row, widths)) for row in lines)
