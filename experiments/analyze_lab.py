#!/usr/bin/env python3
"""Analyze a lab calibration run: join evidence with the runner's meta, drop restart-invalid
runs, and tabulate (mode, policy, trigger) verdicts against docs/ground_truth.json.

Also reports the enforcement interval distribution for F2 (vuln_stale_cache) on no_grace
policies, where the cache TTL (default 3000 ms) bounds the leak.

    python experiments/analyze_lab.py --in experiments/data/lab_main.jsonl
"""

import argparse
import json
from collections import defaultdict
from pathlib import Path
from statistics import median

from tester.evidence import load_jsonl

ROOT = Path(__file__).parent.parent
GROUND_TRUTH = ROOT / "docs" / "ground_truth.json"
RESULTS_DIR = ROOT / "experiments" / "results"
VERDICTS = ("PASS", "VIOLATION", "INCONCLUSIVE", "TEST_ERROR")

# Lab ground truth is keyed by mode -> trigger -> {no_grace|bounded_grace_5000}.
# Our 3 policies map to these keys:
POLICY_GT_KEY = {
    "project_access_immediate": "no_grace",
    "measure_enforcement":       "no_grace",
    "project_access_grace_5000": "bounded_grace_5000",
}


def load_meta(path: Path) -> dict[str, dict]:
    meta: dict[str, dict] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                meta[row["record_id"]] = row
    return meta


def expected_lookup() -> dict:
    return json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))["expected"]


def enforcement_interval_ms(j) -> tuple[float, float] | None:
    return j.enforcement_interval_ms


def stat_line(values: list[float], unit: str) -> str:
    if not values:
        return "n/a"
    return f"min {min(values):.0f}{unit} / median {median(values):.0f}{unit} / max {max(values):.0f}{unit}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--in", dest="input",
                    default=str(ROOT / "experiments" / "data" / "lab_main.jsonl"))
    args = ap.parse_args()
    evidence_path = Path(args.input)
    meta = load_meta(evidence_path.parent / (evidence_path.stem + ".meta.jsonl"))
    expected = expected_lookup()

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
        kept.append((m["mode"], m["policy"], m["trigger"], rec))
    print(f"loaded {len(records)} evidence records; dropped {dropped} restart-invalid run(s)"
          + (f"; {no_meta} without meta (ignored)" if no_meta else ""))

    groups: dict[tuple[str, str, str], list] = defaultdict(list)
    for mode, policy, trigger, rec in kept:
        groups[(mode, policy, trigger)].append(rec)

    header = ["mode", "policy", "trigger", "n", *VERDICTS, "expected", "agreement"]
    rows = [header]
    for (mode, policy, trigger), recs in sorted(groups.items()):
        counts = {v: sum(1 for r in recs if r.judgement.overall == v) for v in VERDICTS}
        gt_key = POLICY_GT_KEY.get(policy, "?")
        exp = expected.get(mode, {}).get(trigger, {}).get(gt_key, "?")
        if exp in ("violation", "pass"):
            matched = sum(1 for r in recs if r.judgement.overall.lower() == exp)
            agreement = f"{matched}/{len(recs)}"
        else:
            agreement = "n/a"
        rows.append([mode, policy, trigger, str(len(recs)),
                     *(str(counts[v]) for v in VERDICTS), exp, agreement])
    widths = [max(len(r[c]) for r in rows) for c in range(len(header))]
    def fmt(r): return "| " + " | ".join(c.ljust(w) for c, w in zip(r, widths)) + " |"
    sep = "| " + " | ".join("-" * w for w in widths) + " |"
    table_lines = [fmt(rows[0]), sep, *(fmt(r) for r in rows[1:])]

    # Enforcement-interval distribution for F2 on no_grace policies
    extra = ["", "### F2 (vuln_stale_cache) enforcement interval on no_grace policies",
             "Interval = (last probe the subject got, first later usable probe it missed), ms after R_ack.", ""]
    any_f2 = False
    for (mode, policy, trigger), recs in sorted(groups.items()):
        if mode != "vuln_stale_cache" or POLICY_GT_KEY.get(policy) != "no_grace":
            continue
        intervals = [enforcement_interval_ms(r.judgement) for r in recs]
        lows = [i[0] for i in intervals if i is not None]
        highs = [i[1] for i in intervals if i is not None]
        if lows:
            any_f2 = True
            extra.append(f"- {policy} / {trigger} ({len(lows)}/{len(recs)} bracketed): "
                         f"low {stat_line(lows, 'ms')}; high {stat_line(highs, 'ms')}")
    if not any_f2:
        extra.append("- (no F2 no_grace intervals bracketed)")

    # Leak depth under F1 (where every probe leaks on the WS policies)
    extra += ["", "### Leak depth on no_grace VIOLATION runs (probes leaked / probes sent)", ""]
    any_viol = False
    for (mode, policy, trigger), recs in sorted(groups.items()):
        if POLICY_GT_KEY.get(policy) != "no_grace":
            continue
        viol = [r for r in recs if r.judgement.overall == "VIOLATION"]
        if viol:
            any_viol = True
            leaks = []
            sent_counts = []
            for r in viol:
                sent = sum(1 for o in r.run.observations if o.event == "probe_publish")
                leaked = len({o.detail.get("nonce") for o in r.run.observations
                              if o.subject == "subject" and o.event == "ws_message"
                              and o.detail.get("kind") == "probe"})
                leaks.append(leaked); sent_counts.append(sent)
            extra.append(f"- {mode} / {policy} / {trigger}: {len(viol)} run(s), "
                         f"leaked {stat_line([float(x) for x in leaks], '')} of "
                         f"{stat_line([float(x) for x in sent_counts], '')} sent")
    if not any_viol:
        extra.append("- (no violations)")

    md = ["# Lab calibration results", "",
          f"Dropped {dropped} restart-invalid run(s); {len(kept)} valid runs analyzed.", "",
          *table_lines, *extra, ""]
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out_md = RESULTS_DIR / "lab_table.md"
    out_md.write_text("\n".join(md) + "\n", encoding="utf-8")

    print("\n".join(table_lines))
    print("\n".join(extra))
    print(f"\nsaved {out_md}")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
