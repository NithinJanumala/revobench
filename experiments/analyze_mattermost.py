#!/usr/bin/env python3
"""Analyze a Mattermost pilot: join evidence with the runner's meta, drop restart-invalid runs,
and summarize verdicts against the human-attested ground truth.

Lives in experiments/ so it may import tester. Reads docs/ground_truth_real.json (data only).

    python experiments/analyze_mattermost.py --in experiments/data/mm_pilot.jsonl
"""

import argparse
import json
from collections import defaultdict
from pathlib import Path
from statistics import median

from tester.evidence import load_jsonl

ROOT = Path(__file__).parent.parent
GROUND_TRUTH = ROOT / "docs" / "ground_truth_real.json"
RESULTS_DIR = ROOT / "experiments" / "results"
VERDICTS = ("PASS", "VIOLATION", "INCONCLUSIVE", "TEST_ERROR")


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
    return {(e["version"], e["trigger"]): e["expected"] for e in data["entries"]}


def leak_counts(run) -> tuple[int, int]:
    """(leaked, sent) for the subject in one (redacted) run."""
    sent = sum(1 for o in run.observations if o.event == "probe_publish")
    leaked = len({o.detail.get("nonce") for o in run.observations
                  if o.subject == "subject" and o.event == "ws_message"
                  and o.detail.get("kind") == "probe"})
    return leaked, sent


def close_ms_after_ack(run) -> float | None:
    acks = [o for o in run.observations if o.event == "revoke_ack"]
    closes = [o for o in run.observations if o.subject == "subject" and o.event == "ws_closed"]
    if not acks or not closes:
        return None
    return (closes[0].t_mono_ns - acks[0].t_mono_ns) / 1e6


def stat_line(values: list[float], unit: str) -> str:
    if not values:
        return "n/a"
    return f"min {min(values):.0f}{unit} / median {median(values):.0f}{unit} / max {max(values):.0f}{unit}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--in", dest="input", default=str(ROOT / "experiments" / "data" / "mm_pilot.jsonl"))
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

    # extra stats
    extra = ["", "### Leak depth (VIOLATION runs): probes leaked of probes sent", ""]
    any_viol = False
    for (version, trigger), recs in sorted(groups.items()):
        viol = [r for r in recs if r.judgement.overall == "VIOLATION"]
        if viol:
            any_viol = True
            leaks = [leak_counts(r.run) for r in viol]
            leaked_vals = [float(l) for l, _ in leaks]
            sent = leaks[0][1] if leaks else 0
            extra.append(f"- {version} / {trigger}: {len(viol)} run(s), "
                         f"leaked {stat_line(leaked_vals, '')} of {sent} sent")
    if not any_viol:
        extra.append("- (none)")

    extra += ["", "### Socket close time after revoke (PASS runs on 10.11.18)", ""]
    pass_closes = [close_ms_after_ack(r.run)
                   for (version, trigger), recs in groups.items() if version == "10.11.18"
                   for r in recs if r.judgement.overall == "PASS"]
    observed = [c for c in pass_closes if c is not None]
    if observed:
        extra.append(f"- close after t_ack: {stat_line(observed, 'ms')} "
                     f"({len(observed)}/{len(pass_closes)} runs observed a close)")
    else:
        extra.append("- no socket close observed on PASS runs (socket stayed open but silent)")

    md = ["# Mattermost pilot results", "",
          f"Dropped {dropped} restart-invalid run(s); {len(kept)} valid runs analyzed.", "",
          *table_lines, *extra, ""]
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out_md = RESULTS_DIR / "mattermost_table.md"
    out_md.write_text("\n".join(md) + "\n", encoding="utf-8")

    print("\n".join(table_lines))
    print("\n".join(extra))
    print(f"\nsaved {out_md}")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
