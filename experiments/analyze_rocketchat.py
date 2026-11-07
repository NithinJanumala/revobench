#!/usr/bin/env python3
"""Analyze a Rocket.Chat run: join evidence with the runner's meta, drop restart-invalid runs,
and tabulate verdicts against the human-attested ground truth (docs/ground_truth_real.json).

HTTP-only target: no WebSocket probes, so no leak depth or close-time tables.

    python experiments/analyze_rocketchat.py --in experiments/data/rocketchat_main.jsonl
"""

import argparse
import json
from collections import defaultdict
from pathlib import Path

from tester.evidence import load_jsonl

ROOT = Path(__file__).parent.parent
GROUND_TRUTH = ROOT / "docs" / "ground_truth_real.json"
RESULTS_DIR = ROOT / "experiments" / "results"
VERDICTS = ("PASS", "VIOLATION", "INCONCLUSIVE", "TEST_ERROR")
TARGET = "rocketchat"


def load_meta(path: Path) -> dict[str, dict]:
    meta: dict[str, dict] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                meta[row["record_id"]] = row
    return meta


def expected_map() -> dict[tuple[str, str], str]:
    data = json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))
    return {(e["version"], e["trigger"]): e["expected"]
            for e in data["entries"] if e["target"] == TARGET}


def endpoint_used(run) -> str | None:
    """The revoke endpoint recorded by the adapter (users.deactivateIdle per advisory)."""
    for o in run.observations:
        if o.event == "revoke_ack":
            return o.detail.get("endpoint")
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--in", dest="input",
                    default=str(ROOT / "experiments" / "data" / "rocketchat_main.jsonl"))
    args = ap.parse_args()
    evidence_path = Path(args.input)
    meta = load_meta(evidence_path.parent / (evidence_path.stem + ".meta.jsonl"))
    expected = expected_map()

    records = load_jsonl(evidence_path)
    kept, dropped, no_meta = [], 0, 0
    for rec in records:
        m = meta.get(rec.record_id)
        if m is None:
            no_meta += 1
            continue
        if not m.get("valid", False):
            dropped += 1
            continue
        kept.append((m["version"], m["trigger"], rec))
    print(f"loaded {len(records)} evidence records; dropped {dropped} restart-invalid run(s)"
          + (f"; {no_meta} without meta (ignored)" if no_meta else ""))

    groups: dict[tuple[str, str], list] = defaultdict(list)
    for version, trigger, rec in kept:
        groups[(version, trigger)].append(rec)

    header = ["version", "trigger", "n", *VERDICTS, "expected", "agreement"]
    rows = [header]
    for (version, trigger), recs in sorted(groups.items()):
        counts = {v: sum(1 for r in recs if r.judgement.overall == v) for v in VERDICTS}
        exp = expected.get((version, trigger), "?")
        if exp in ("violation", "pass"):
            matched = sum(1 for r in recs if r.judgement.overall.lower() == exp)
            agreement = f"{matched}/{len(recs)}"
        else:
            agreement = "n/a"
        rows.append([version, trigger, str(len(recs)), *(str(counts[v]) for v in VERDICTS),
                     exp, agreement])
    widths = [max(len(r[c]) for r in rows) for c in range(len(header))]
    def fmt(r): return "| " + " | ".join(c.ljust(w) for c, w in zip(r, widths)) + " |"
    sep = "| " + " | ".join("-" * w for w in widths) + " |"
    table_lines = [fmt(rows[0]), sep, *(fmt(r) for r in rows[1:])]

    endpoints = sorted({endpoint_used(r.run) for _, _, r in [(v, t, rec) for (v, t), recs in groups.items() for rec in recs] if endpoint_used(r.run)})
    extra = ["", f"### Revoke endpoint recorded in evidence (advisory path)", ""]
    extra += [f"- {e}" for e in endpoints] if endpoints else ["- (none)"]

    md = [f"# Rocket.Chat results", "",
          f"Dropped {dropped} restart-invalid run(s); {len(kept)} valid runs analyzed.", "",
          *table_lines, *extra, ""]
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out_md = RESULTS_DIR / "rocketchat_table.md"
    out_md.write_text("\n".join(md) + "\n", encoding="utf-8")

    print("\n".join(table_lines))
    print("\n".join(extra))
    print(f"\nsaved {out_md}")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
