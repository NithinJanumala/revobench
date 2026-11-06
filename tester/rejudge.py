"""Re-judge saved evidence offline: no target, no network, just stored run + policy."""

from collections.abc import Callable, Iterable

from tester.evidence import EvidenceRecord
from tester.observe import ScenarioRun
from tester.oracle import Judgement, judge
from tester.policy import Policy

JudgeFn = Callable[[ScenarioRun, Policy], Judgement]


def rejudge(
    records: Iterable[EvidenceRecord], judge_fn: JudgeFn = judge
) -> list[tuple[str, str, str]]:
    """Returns (record_id, original_verdict, new_verdict) for every record."""
    return [
        (r.record_id, r.judgement.overall, judge_fn(r.run, r.policy).overall)
        for r in records
    ]


def changed(results: list[tuple[str, str, str]]) -> list[tuple[str, str, str]]:
    return [row for row in results if row[1] != row[2]]
