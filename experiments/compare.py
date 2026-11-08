#!/usr/bin/env python3
"""Compare the revobench oracle against baselines B1-B3 and four ablations, re-judging
the SAME saved evidence (so the comparison is strictly about the judge, not the sensor).

Scope:
  real pairs: mattermost, tomcat, rocketchat  (ground truth: docs/ground_truth_real.json)
  lab:        4 modes x 3 policies x 2 triggers (ground truth: docs/ground_truth.json)

Exploratory cells are excluded from accuracy. Output:
  experiments/results/comparison_table.md (confusion counts per method, per case).

B1-B3 are explicitly labeled "derived from the same observations as revobench".

    python experiments/compare.py
"""

import argparse
import json
from collections import defaultdict
from pathlib import Path

from tester.baselines import METHODS
from tester.evidence import EvidenceRecord, load_jsonl

ROOT = Path(__file__).parent.parent
DATA = ROOT / "experiments" / "data"
RESULTS = ROOT / "experiments" / "results"
VERDICTS = ("PASS", "VIOLATION", "INCONCLUSIVE", "TEST_ERROR")

# (evidence file, meta file, label)
REAL_SOURCES = [
    ("mm_main.jsonl",         "mm_main.meta.jsonl",         "mattermost"),
    ("tomcat_main.jsonl",     "tomcat_main.meta.jsonl",     "tomcat"),
    ("rocketchat_main.jsonl", "rocketchat_main.meta.jsonl", "rocketchat"),
]
LAB_SOURCES = [("lab_main.jsonl", "lab_main.meta.jsonl", "lab")]

# Lab policy -> ground-truth key in docs/ground_truth.json
LAB_POLICY_GT_KEY = {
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


def real_ground_truth() -> dict[tuple[str, str, str], str]:
    gt = json.loads((ROOT / "docs" / "ground_truth_real.json").read_text(encoding="utf-8"))
    return {(e["target"], e["version"], e["trigger"]): e["expected"] for e in gt["entries"]}


def lab_ground_truth() -> dict:
    return json.loads((ROOT / "docs" / "ground_truth.json").read_text(encoding="utf-8"))["expected"]


def collect_cases() -> list[tuple[str, str, str, EvidenceRecord]]:
    """Yield (case_group, case_key, expected, record) for every valid run with a non-exploratory
    ground truth. case_group is 'real:<target>' or 'lab'; case_key uniquely names the cell."""
    out = []
    real_gt = real_ground_truth()
    for ev_name, meta_name, _ in REAL_SOURCES:
        evp, mp = DATA / ev_name, DATA / meta_name
        if not evp.exists():
            continue
        meta = load_meta(mp)
        for rec in load_jsonl(evp):
            m = meta.get(rec.record_id)
            if not m or not m.get("valid"):
                continue
            target = rec.target_label.split(":", 1)[0]  # "mattermost" / "tomcat" / "rocketchat"
            version = m["version"]
            trigger = m["trigger"]
            exp = real_gt.get((target, version, trigger))
            if exp not in ("pass", "violation"):  # exploratory / unknown
                continue
            case_key = f"{target}:{version}/{trigger}"
            out.append((f"real:{target}", case_key, exp, rec))

    lab_gt = lab_ground_truth()
    for ev_name, meta_name, _ in LAB_SOURCES:
        evp, mp = DATA / ev_name, DATA / meta_name
        if not evp.exists():
            continue
        meta = load_meta(mp)
        for rec in load_jsonl(evp):
            m = meta.get(rec.record_id)
            if not m or not m.get("valid"):
                continue
            mode, policy, trigger = m["mode"], m["policy"], m["trigger"]
            gt_key = LAB_POLICY_GT_KEY.get(policy)
            exp = lab_gt.get(mode, {}).get(trigger, {}).get(gt_key) if gt_key else None
            if exp not in ("pass", "violation"):
                continue
            case_key = f"{mode}/{policy}/{trigger}"
            out.append(("lab", case_key, exp, rec))
    return out


def confusion(cases: list[tuple[str, str, str, EvidenceRecord]], method_fn) -> dict:
    """Return TP/FP/TN/FN plus per-verdict counts split by ground-truth outcome."""
    counts = {
        "pass":      {v: 0 for v in VERDICTS},
        "violation": {v: 0 for v in VERDICTS},
    }
    for _, _, expected, rec in cases:
        j = method_fn(rec.run, rec.policy)
        counts[expected][j.overall] += 1
    return {
        "TP": counts["violation"]["VIOLATION"],
        "FP": counts["pass"]["VIOLATION"],
        "TN": counts["pass"]["PASS"],
        "FN": counts["violation"]["PASS"],
        "INC_on_viol": counts["violation"]["INCONCLUSIVE"],
        "INC_on_pass": counts["pass"]["INCONCLUSIVE"],
        "ERR_on_viol": counts["violation"]["TEST_ERROR"],
        "ERR_on_pass": counts["pass"]["TEST_ERROR"],
        "n_viol": sum(counts["violation"].values()),
        "n_pass": sum(counts["pass"].values()),
    }


def per_case(cases, method_fn) -> dict[str, dict]:
    """For each case_key, count verdicts the method produced (within the case's ground truth)."""
    out: dict[str, dict] = defaultdict(lambda: {v: 0 for v in VERDICTS} | {"expected": None, "n": 0})
    for _, case_key, expected, rec in cases:
        j = method_fn(rec.run, rec.policy)
        out[case_key][j.overall] += 1
        out[case_key]["expected"] = expected
        out[case_key]["n"] += 1
    return out


def fmt_table(rows: list[list[str]]) -> list[str]:
    widths = [max(len(r[c]) for r in rows) for c in range(len(rows[0]))]
    def fmt(r): return "| " + " | ".join(c.ljust(w) for c, w in zip(r, widths)) + " |"
    sep = "| " + " | ".join("-" * w for w in widths) + " |"
    return [fmt(rows[0]), sep, *(fmt(r) for r in rows[1:])]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(RESULTS / "comparison_table.md"))
    args = ap.parse_args()

    cases = collect_cases()
    if not cases:
        print("No evidence found. Run the experiments first."); return 1
    print(f"loaded {len(cases)} valid, non-exploratory runs")

    # One section per group (real:<target>, lab), plus an overall "all cases" summary.
    groups: dict[str, list] = defaultdict(list)
    for g, ck, e, r in cases:
        groups[g].append((g, ck, e, r))
    groups["ALL"] = cases

    md = ["# Baselines + ablations comparison", "",
          f"Re-judged {len(cases)} valid, non-exploratory runs from the same saved evidence.",
          "B1-B3 are **derived from the same observations as revobench** (no extra sensing).",
          "Exploratory cells (advisory silent) are excluded from accuracy.", ""]

    # Confusion summary per group
    for group_name in sorted(groups):
        gcases = groups[group_name]
        if not gcases: continue
        md.append(f"## {group_name} (n_viol={sum(1 for _,_,e,_ in gcases if e=='violation')}, "
                  f"n_pass={sum(1 for _,_,e,_ in gcases if e=='pass')})")
        md.append("")
        header = ["method", "TP", "FN", "INC(v)", "ERR(v)", "TN", "FP", "INC(p)", "ERR(p)",
                  "correct", "wrong", "no-decision"]
        rows = [header]
        for method_name, fn in METHODS.items():
            c = confusion(gcases, fn)
            correct = c["TP"] + c["TN"]
            wrong = c["FP"] + c["FN"]
            no_decision = (c["INC_on_viol"] + c["INC_on_pass"] + c["ERR_on_viol"] + c["ERR_on_pass"])
            rows.append([method_name,
                         str(c["TP"]), str(c["FN"]), str(c["INC_on_viol"]), str(c["ERR_on_viol"]),
                         str(c["TN"]), str(c["FP"]), str(c["INC_on_pass"]), str(c["ERR_on_pass"]),
                         str(correct), str(wrong), str(no_decision)])
        md += fmt_table(rows) + [""]

    # Per-case detail for the real targets (small; readable)
    md += ["## Per-case verdict distribution (real targets)", ""]
    real_cases = [c for c in cases if c[0].startswith("real:")]
    case_keys = sorted({ck for _, ck, _, _ in real_cases})
    header = ["case", "expected", "method", *VERDICTS, "n"]
    rows = [header]
    for case_key in case_keys:
        ck_cases = [c for c in real_cases if c[1] == case_key]
        for method_name, fn in METHODS.items():
            pc = per_case(ck_cases, fn).get(case_key)
            if pc is None: continue
            rows.append([case_key, pc["expected"], method_name,
                         *(str(pc[v]) for v in VERDICTS), str(pc["n"])])
    md += fmt_table(rows) + [""]

    RESULTS.mkdir(parents=True, exist_ok=True)
    out = Path(args.out)
    out.write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"saved {out}")

    # Split outputs: real targets only (Mattermost+Tomcat+Rocket.Chat, exploratory excluded)
    # and lab only. Same per-method confusion table shape as the combined one above.
    real_cases_split = [c for c in cases if c[0].startswith("real:")]
    lab_cases_split  = [c for c in cases if c[0] == "lab"]
    for split_name, split_cases, filename in [
        ("real targets (Mattermost + Tomcat + Rocket.Chat; exploratory excluded)",
         real_cases_split, "comparison_real.md"),
        ("lab only (secure + 3 mutants)", lab_cases_split, "comparison_lab.md"),
    ]:
        split_md = [
            f"# Baselines + ablations comparison — {split_name}", "",
            f"Re-judged {len(split_cases)} valid runs, re-derived from the same saved "
            f"evidence as `comparison_table.md` (no extra sensing).",
            "B1-B3 are **derived from the same observations as revobench**.",
            "Exploratory cells (advisory silent) are excluded from accuracy.", "",
            f"## confusion (n_viol={sum(1 for _,_,e,_ in split_cases if e=='violation')}, "
            f"n_pass={sum(1 for _,_,e,_ in split_cases if e=='pass')})",
            "",
        ]
        header = ["method", "TP", "FN", "INC(v)", "ERR(v)", "TN", "FP", "INC(p)", "ERR(p)",
                  "correct", "wrong", "no-decision"]
        srows = [header]
        for method_name, fn in METHODS.items():
            c = confusion(split_cases, fn)
            correct = c["TP"] + c["TN"]
            wrong = c["FP"] + c["FN"]
            no_decision = (c["INC_on_viol"] + c["INC_on_pass"] + c["ERR_on_viol"] + c["ERR_on_pass"])
            srows.append([method_name,
                          str(c["TP"]), str(c["FN"]), str(c["INC_on_viol"]), str(c["ERR_on_viol"]),
                          str(c["TN"]), str(c["FP"]), str(c["INC_on_pass"]), str(c["ERR_on_pass"]),
                          str(correct), str(wrong), str(no_decision)])
        split_md += fmt_table(srows) + [""]
        split_out = RESULTS / filename
        split_out.write_text("\n".join(split_md) + "\n", encoding="utf-8")
        print(f"saved {split_out}")

    # Also print the ALL section inline
    for line in md:
        if line.startswith("## ALL") or (rows and line.startswith("|")):
            pass
    # Print the ALL confusion summary to stdout
    print("\n## ALL cases (confusion):")
    for method_name, fn in METHODS.items():
        c = confusion(cases, fn)
        print(f"  {method_name:26s} TP={c['TP']:3d} FN={c['FN']:3d} TN={c['TN']:3d} FP={c['FP']:3d} "
              f"INC(v)={c['INC_on_viol']:3d} INC(p)={c['INC_on_pass']:3d} "
              f"ERR(v)={c['ERR_on_viol']:3d} ERR(p)={c['ERR_on_pass']:3d}")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
