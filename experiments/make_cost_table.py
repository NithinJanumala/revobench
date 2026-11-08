#!/usr/bin/env python3
"""Generate experiments/results/cost_table.md from the saved evidence+meta files.

Per target: median runtime per run (ms), interactions per run (count of tester-side HTTP/WS
events that go over the wire), adapter LOC (non-blank non-comment lines), and setup-issues
count read from docs/notes.md.
"""

import json
import re
from collections import defaultdict
from pathlib import Path

from tester.evidence import load_jsonl

ROOT = Path(__file__).parent.parent
DATA = ROOT / "experiments" / "data"
RESULTS = ROOT / "experiments" / "results"
NOTES = ROOT / "docs" / "notes.md"

SOURCES = [
    ("mattermost", DATA / "mm_main.jsonl",         DATA / "mm_main.meta.jsonl",
     ROOT / "tester" / "adapters" / "mattermost.py"),
    ("tomcat",     DATA / "tomcat_main.jsonl",     DATA / "tomcat_main.meta.jsonl",
     ROOT / "tester" / "adapters" / "tomcat.py"),
    ("rocketchat", DATA / "rocketchat_main.jsonl", DATA / "rocketchat_main.meta.jsonl",
     ROOT / "tester" / "adapters" / "rocketchat.py"),
    ("lab",        DATA / "lab_main.jsonl",        DATA / "lab_main.meta.jsonl",
     ROOT / "tester" / "adapters" / "lab.py"),
]

# Observation events that correspond to a tester-side request/response or a received frame
# (so they count as "interactions"). We exclude pure bookkeeping events (listen_end, closed).
INTERACTION_EVENTS = {
    "login", "setup_membership", "ws_subscribe", "pre_probe_publish", "pre_probe_result",
    "http_read_before", "revoke_ack", "admin_relogin", "ws_resubscribe",
    "probe_publish", "ws_message", "http_read_after", "ws_reconnect",
}


def load_meta(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    return {json.loads(l)["record_id"]: json.loads(l)
            for l in path.read_text(encoding="utf-8").splitlines() if l.strip()}


def adapter_loc(path: Path) -> int:
    """Non-blank, non-comment-only Python lines."""
    if not path.exists():
        return 0
    n = 0
    in_doc = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        s = raw.strip()
        if not s:
            continue
        # crude triple-quoted-string skip
        if (s.startswith('"""') or s.startswith("'''")) and (s.count('"""') + s.count("'''")) == 1:
            in_doc = not in_doc
            continue
        if in_doc:
            continue
        if s.startswith("#"):
            continue
        n += 1
    return n


def runtime_ms(run) -> float | None:
    """From first to last observation t_mono_ns, in ms."""
    if not run.observations:
        return None
    t0 = min(o.t_mono_ns for o in run.observations)
    t1 = max(o.t_mono_ns for o in run.observations)
    return (t1 - t0) / 1e6


def interactions(run) -> int:
    return sum(1 for o in run.observations if o.event in INTERACTION_EVENTS)


SETUP_ISSUE_HEADERS = {
    "mattermost": ("mattermost", "Mattermost"),
    "tomcat":     ("tomcat", "Tomcat"),
    "rocketchat": ("rocket.chat", "Rocket.Chat"),
    "lab":        (None,),  # lab has no "setup issue" entries by design (in-process)
}


def count_setup_issues() -> dict[str, int]:
    if not NOTES.exists():
        return {k: 0 for k in SETUP_ISSUE_HEADERS}
    text = NOTES.read_text(encoding="utf-8")
    counts: dict[str, int] = {k: 0 for k in SETUP_ISSUE_HEADERS}
    for target, keywords in SETUP_ISSUE_HEADERS.items():
        for kw in keywords:
            if kw is None: continue
            # Count table rows that mention the target in the second (target) column.
            # Rows look like: | <date> | <target blurb> | <issue> | <fix> | <time> |
            for line in text.splitlines():
                if line.startswith("|") and line.count("|") >= 5 and re.search(kw, line, re.I):
                    counts[target] += 1
    return counts


def median(xs: list[float]) -> float | None:
    if not xs: return None
    xs = sorted(xs)
    m = len(xs) // 2
    return xs[m] if len(xs) % 2 else (xs[m-1] + xs[m]) / 2


def main() -> int:
    issue_counts = count_setup_issues()
    rows = [["target", "n_runs", "median_runtime_ms", "median_interactions",
             "adapter_LOC", "setup_issues"]]
    for name, ev, meta, adapter_path in SOURCES:
        if not ev.exists():
            rows.append([name, "0", "n/a", "n/a", str(adapter_loc(adapter_path)),
                         str(issue_counts.get(name, 0))])
            continue
        m = load_meta(meta)
        valid = [r for r in load_jsonl(ev) if m.get(r.record_id, {}).get("valid", False)]
        rts = [v for v in (runtime_ms(r.run) for r in valid) if v is not None]
        ins = [interactions(r.run) for r in valid]
        rows.append([
            name, str(len(valid)),
            f"{median(rts):.0f}" if rts else "n/a",
            f"{median([float(i) for i in ins]):.0f}" if ins else "n/a",
            str(adapter_loc(adapter_path)),
            str(issue_counts.get(name, 0)),
        ])

    widths = [max(len(r[c]) for r in rows) for c in range(len(rows[0]))]
    def fmt(r): return "| " + " | ".join(c.ljust(w) for c, w in zip(r, widths)) + " |"
    sep = "| " + " | ".join("-" * w for w in widths) + " |"
    md = [
        "# Cost table", "",
        "- **median_runtime_ms** = span from first to last observation in a single run",
        "  (does not include adapter aclose, lab server start, or docker wait).",
        "- **median_interactions** = count of observed HTTP/WS events per run (login,",
        "  subscribe, publish, probe, read, reconnect, received message, ...).",
        "- **adapter_LOC** = non-blank, non-comment-only lines in tester/adapters/<target>.py",
        "  (the whole adapter, not just the delta vs. the base class).",
        "- **setup_issues** = count of rows mentioning the target in the reproduction effort",
        "  log of docs/notes.md (first-time environment / protocol obstacles).", "",
        fmt(rows[0]), sep, *(fmt(r) for r in rows[1:]), "",
    ]
    RESULTS.mkdir(parents=True, exist_ok=True)
    out = RESULTS / "cost_table.md"
    out.write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))
    print(f"\nsaved {out}")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
