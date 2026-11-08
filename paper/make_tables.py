#!/usr/bin/env python3
"""Generate LaTeX table fragments used by the paper, from experiments/results/
and docs/*.json. Each fragment is \\input'd by main.tex.

Nothing else writes to paper/tables/; the whole directory is regenerated.

    python paper/make_tables.py
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
RESULTS = ROOT / "experiments" / "results"
GROUND_TRUTH_REAL = ROOT / "docs" / "ground_truth_real.json"
TABLES = Path(__file__).parent / "tables"

sys.path.insert(0, str(ROOT))
from tester.evidence import load_jsonl  # noqa: E402


def esc(s: str) -> str:
    return (s.replace("\\", r"\textbackslash{}")
             .replace("_", r"\_")
             .replace("&", r"\&")
             .replace("%", r"\%")
             .replace("#", r"\#")
             .replace("{", r"\{")
             .replace("}", r"\}"))


def write(name: str, content: str) -> None:
    TABLES.mkdir(parents=True, exist_ok=True)
    (TABLES / name).write_text(content, encoding="utf-8")
    print(f"wrote {name}")


# --- 1. taxonomy_table.tex --------------------------------------------------

TAXONOMY_ROWS = [
    ("F1", "Handshake-only authorisation",
     "Delivery is authorised only at handshake; no re-check.",
     r"\texttt{vuln\_subscribe\_only}", "(unmapped; dropped target)"),
    ("F2", "Stale cached session state",
     "Cached authorisation decision outlives revocation by a TTL.",
     r"\texttt{vuln\_stale\_cache}", "Mattermost CVE-2026-9162"),
    ("F3", "Live connection not re-checked for session revoke",
     "Membership re-checked but session revocation ignored.",
     r"\texttt{vuln\_ignore\_logout}", "OpenClaw CVE-2026-34503 (not reproduced)"),
    ("F4", "Identity-binding drift at lifecycle",
     r"Lifecycle event (e.g.\ \texttt{changeSessionId}) breaks the socket's binding.",
     "---", "Apache Tomcat CVE-2026-73180"),
    ("F5", "Cross-worker state drift",
     "Admin's revocation hits a different worker than the subject's socket.",
     "---", "(no verified target available)"),
    ("F6", "Incomplete cross-channel invalidation",
     "HTTP is revoked; a parallel push channel is not.",
     "---", "(reserved; not evaluated)"),
    ("F7", "HTTP-token survival of deactivation",
     "Issued token not revoked by user deactivation.",
     "---", "Rocket.Chat CVE-2026-45757"),
]


def gen_taxonomy_table() -> None:
    lines = [r"\begin{tabular}{llp{5.2cm}ll}", r"\toprule",
             r"Class & Name & One-line semantics & Lab mutant & Real instance \\",
             r"\midrule"]
    for cls, name, sem, lab, real in TAXONOMY_ROWS:
        lines.append(f"{cls} & {esc(name)} & {sem} & {lab} & {esc(real)} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    write("taxonomy_table.tex", "\n".join(lines) + "\n")


# --- 2. rq1_outcomes.tex ----------------------------------------------------

RQ1_ROWS = [
    ("Mattermost", "CVE-2026-9162", "F2",
     "reproduced", r"$10/10$ VIOLATION on 10.11.17; $10/10$ PASS on 10.11.18"),
    ("Apache Tomcat", "CVE-2026-73180", "F4",
     "reproduced", r"$9/10$ VIOLATION on 9.0.120; $9/10$ PASS on 9.0.121 (2 TEST\_ERROR, warmup)"),
    ("Rocket.Chat", "CVE-2026-45757", "F7",
     "reproduced", r"$10/10$ VIOLATION on 7.13.7; $10/10$ PASS on 7.13.8"),
    ("OpenClaw", "CVE-2026-34503", "F3",
     "not reproduced", "device-pairing protocol not tractable in the box"),
    ("Flagpost", "GHSA-p679-w29c-326x", "F1/F5",
     "dropped", "advisory not verifiable, no released versions found"),
]


def gen_rq1_outcomes() -> None:
    lines = [r"\begin{tabular}{llllp{3.6cm}}", r"\toprule",
             r"Target & CVE / GHSA & Class & Outcome & Notes \\",
             r"\midrule"]
    for target, cve, cls, outcome, notes in RQ1_ROWS:
        lines.append(f"{target} & {esc(cve)} & {cls} & {outcome} & {notes} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    write("rq1_outcomes.tex", "\n".join(lines) + "\n")


# --- 3. cost_table.tex ------------------------------------------------------

def gen_cost_table() -> None:
    src = (RESULTS / "cost_table.md").read_text(encoding="utf-8")
    rows = [ln for ln in src.splitlines() if ln.startswith("| ") and "---" not in ln]
    if not rows:
        write("cost_table.tex", "% empty cost_table.tex (no data)\n"); return
    header = [c.strip() for c in rows[0].strip("|").split("|")]
    data = [[c.strip() for c in r.strip("|").split("|")] for r in rows[1:]]
    lines = [r"\begin{tabular}{" + "l" * len(header) + "}", r"\toprule",
             " & ".join(esc(h) for h in header) + r" \\", r"\midrule"]
    for row in data:
        lines.append(" & ".join(esc(c) for c in row) + r" \\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    write("cost_table.tex", "\n".join(lines) + "\n")


# --- 4. real_summary.tex ----------------------------------------------------

def _tally_real(records, meta):
    out = {}
    for rec in records:
        m = meta.get(rec.record_id)
        if not m or not m.get("valid"): continue
        target = rec.target_label.split(":", 1)[0]
        key = (target, m["version"], m["trigger"])
        d = out.setdefault(key, {"n": 0, "PASS": 0, "VIOLATION": 0, "INCONCLUSIVE": 0, "TEST_ERROR": 0})
        d["n"] += 1
        d[rec.judgement.overall] += 1
    return out


def gen_real_summary() -> None:
    expected = {(e["target"], e["version"], e["trigger"]): e["expected"]
                for e in json.loads(GROUND_TRUTH_REAL.read_text(encoding="utf-8"))["entries"]}
    tally = {}
    for name in ("mm_main", "tomcat_main", "rocketchat_main"):
        ev = ROOT / "experiments" / "data" / f"{name}.jsonl"
        mp = ROOT / "experiments" / "data" / f"{name}.meta.jsonl"
        if not ev.exists(): continue
        meta = {json.loads(l)["record_id"]: json.loads(l)
                for l in mp.read_text(encoding="utf-8").splitlines() if l.strip()}
        tally.update(_tally_real(load_jsonl(ev), meta))
    lines = [r"\begin{tabular}{llllrrrrrll}", r"\toprule",
             r"Target & Version & Trigger & $n$ & PASS & VIOL. & INC. & ERR. & Expected & Agr. \\",
             r"\midrule"]
    for (target, version, trigger), c in sorted(tally.items()):
        exp = expected.get((target, version, trigger), "?")
        if exp in ("pass", "violation"):
            agree = sum(1 for k, v in c.items()
                        if k == exp.upper() for _ in range(v))
            agr = f"{c[exp.upper()]}/{c['n']}"
        else:
            agr = "n/a"
        lines.append(" & ".join([
            esc(target), esc(version), esc(trigger), str(c["n"]),
            str(c["PASS"]), str(c["VIOLATION"]),
            str(c["INCONCLUSIVE"]), str(c["TEST_ERROR"]),
            esc(exp), agr,
        ]) + r" \\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    write("real_summary.tex", "\n".join(lines) + "\n")


# --- 5. lab_summary.tex -----------------------------------------------------

def gen_lab_summary() -> None:
    ev = ROOT / "experiments" / "data" / "lab_main.jsonl"
    mp = ROOT / "experiments" / "data" / "lab_main.meta.jsonl"
    if not ev.exists():
        write("lab_summary.tex", "% empty lab_summary.tex\n"); return
    meta = {json.loads(l)["record_id"]: json.loads(l)
            for l in mp.read_text(encoding="utf-8").splitlines() if l.strip()}
    expected = json.loads((ROOT / "docs" / "ground_truth.json").read_text(encoding="utf-8"))["expected"]
    POLICY_KEY = {
        "project_access_immediate": "no_grace",
        "measure_enforcement":       "no_grace",
        "project_access_grace_5000": "bounded_grace_5000",
    }
    tally = {}
    for rec in load_jsonl(ev):
        m = meta.get(rec.record_id)
        if not m or not m.get("valid"): continue
        key = (m["mode"], m["policy"], m["trigger"])
        d = tally.setdefault(key, {"n": 0, "PASS": 0, "VIOLATION": 0, "INCONCLUSIVE": 0, "TEST_ERROR": 0})
        d["n"] += 1
        d[rec.judgement.overall] += 1
    lines = [r"\begin{tabular}{lllrrrrrll}", r"\toprule",
             r"Mode & Policy & Trigger & $n$ & PASS & VIOL. & INC. & ERR. & Expected & Agr. \\",
             r"\midrule"]
    for (mode, policy, trigger), c in sorted(tally.items()):
        gt_key = POLICY_KEY.get(policy)
        exp = expected.get(mode, {}).get(trigger, {}).get(gt_key, "?") if gt_key else "?"
        agr = f"{c[exp.upper()]}/{c['n']}" if exp in ("pass", "violation") else "n/a"
        lines.append(" & ".join([
            esc(mode), esc(policy), esc(trigger), str(c["n"]),
            str(c["PASS"]), str(c["VIOLATION"]),
            str(c["INCONCLUSIVE"]), str(c["TEST_ERROR"]),
            esc(exp), agr,
        ]) + r" \\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    write("lab_summary.tex", "\n".join(lines) + "\n")


# --- 6. comparison.tex ------------------------------------------------------

def gen_comparison() -> None:
    src = (RESULTS / "comparison_table.md").read_text(encoding="utf-8")
    # Grab the ALL section's table
    blocks = re.split(r"^## ", src, flags=re.MULTILINE)
    all_block = next((b for b in blocks if b.startswith("ALL ")), None)
    if not all_block:
        write("comparison.tex", "% no ALL block\n"); return
    rows = [ln for ln in all_block.splitlines() if ln.startswith("| ") and "---" not in ln]
    header = [c.strip() for c in rows[0].strip("|").split("|")]
    data = [[c.strip() for c in r.strip("|").split("|")] for r in rows[1:]]
    lines = [r"\begin{tabular}{l" + "r" * (len(header) - 1) + "}", r"\toprule",
             " & ".join(esc(h) for h in header) + r" \\", r"\midrule"]
    for row in data:
        lines.append(" & ".join(esc(c) for c in row) + r" \\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    write("comparison.tex", "\n".join(lines) + "\n")


def main() -> int:
    gen_taxonomy_table()
    gen_rq1_outcomes()
    gen_cost_table()
    gen_real_summary()
    gen_lab_summary()
    gen_comparison()
    print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
