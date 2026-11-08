#!/usr/bin/env python3
"""Produce the paper's plots from saved result files ONLY. Each plot writes a PNG and a CSV
next to it so every point in the plot is traceable to a row in the CSV (R1).

Plots:
  (a) plot_leaked_over_time: cumulative leaked probes vs. time-after-t_ack, per
      target/version (real pairs + the four lab modes under project_access_immediate).
  (b) plot_intervals: enforcement-interval and socket-close distributions (boxplot).
  (c) plot_methods: per-method correct/wrong/no-decision counts per case group.
"""

import csv
import json
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")  # headless
import matplotlib.pyplot as plt

from tester.baselines import METHODS
from tester.evidence import EvidenceRecord, load_jsonl

ROOT = Path(__file__).parent.parent
DATA = ROOT / "experiments" / "data"
RESULTS = ROOT / "experiments" / "results"
PLOTS = RESULTS / "plots"


def load_meta(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    return {json.loads(l)["record_id"]: json.loads(l)
            for l in path.read_text(encoding="utf-8").splitlines() if l.strip()}


def valid_records(ev: Path, meta: Path) -> list[tuple[EvidenceRecord, dict]]:
    if not ev.exists():
        return []
    m = load_meta(meta)
    return [(r, m[r.record_id]) for r in load_jsonl(ev)
            if r.record_id in m and m[r.record_id].get("valid")]


def write_csv(path: Path, header: list[str], rows: list[list]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


# ---------------------------------------------------------------------------
# (a) cumulative leaked probes over time after t_ack
# ---------------------------------------------------------------------------

def plot_leaked_over_time() -> None:
    """For each (target, version), aggregate across runs: at each probe k, the fraction of
    runs where probe k was delivered to the subject AFTER t_ack. Plotted as cumulative
    leaked-probe count vs. relative time."""
    series: dict[str, list[list[tuple[float, int]]]] = defaultdict(list)
    sources = [
        ("mattermost", "mm_main"),
        ("tomcat", "tomcat_main"),
        ("lab:secure/immediate", "lab_main"),  # will be filtered
        ("lab:F1/immediate", "lab_main"),
        ("lab:F2/immediate", "lab_main"),
        ("lab:F3/immediate", "lab_main"),
    ]
    LAB_FILTER = {
        "lab:secure/immediate":     ("secure",              "project_access_immediate"),
        "lab:F1/immediate":         ("vuln_subscribe_only", "project_access_immediate"),
        "lab:F2/immediate":         ("vuln_stale_cache",    "project_access_immediate"),
        "lab:F3/immediate":         ("vuln_ignore_logout",  "project_access_immediate"),
    }
    # Per-run series: a list of (t_ms, cum_leak) points.
    def runs_for(ev_name: str, label_filter):
        recs = valid_records(DATA / f"{ev_name}.jsonl", DATA / f"{ev_name}.meta.jsonl")
        for r, m in recs:
            if callable(label_filter) and not label_filter(r, m):
                continue
            # Build per-run cumulative leak curve using probe_publish timestamps and
            # subject ws_message timestamps; group under the label's series key.
            obs = r.run.observations
            ack = next((o for o in obs if o.event == "revoke_ack"), None)
            if ack is None: continue
            t_ack = ack.t_mono_ns
            pubs = [o for o in obs if o.event == "probe_publish"]
            receipts = {o.detail.get("nonce"): o.t_mono_ns
                        for o in obs
                        if o.event == "ws_message" and o.subject == "subject"
                        and o.detail.get("kind") == "probe"}
            points = []
            cum = 0
            for p in sorted(pubs, key=lambda o: o.detail.get("k", 0)):
                k_t = (p.t_mono_ns - t_ack) / 1e3  # ms
                if p.detail.get("nonce") in receipts:
                    cum += 1
                points.append((k_t / 1000.0, cum))  # x in seconds
            if points:
                yield (points, r.target_label, m)

    # Real targets: one series per version.
    rows_csv = []
    plt.figure(figsize=(10, 5))
    for name, (ev_name, version_key) in [("mattermost", ("mm_main", "version")),
                                          ("tomcat",     ("tomcat_main", "version"))]:
        recs = valid_records(DATA / f"{ev_name}.jsonl", DATA / f"{ev_name}.meta.jsonl")
        by_ver: dict[str, list[list[tuple[float, int]]]] = defaultdict(list)
        for r, m in recs:
            obs = r.run.observations
            ack = next((o for o in obs if o.event == "revoke_ack"), None)
            if ack is None: continue
            t_ack = ack.t_mono_ns
            pubs = sorted((o for o in obs if o.event == "probe_publish"),
                          key=lambda o: o.detail.get("k", 0))
            receipts = {o.detail.get("nonce"): o.t_mono_ns for o in obs
                        if o.event == "ws_message" and o.subject == "subject"
                        and o.detail.get("kind") == "probe"}
            pts, cum = [], 0
            for p in pubs:
                x = (p.t_mono_ns - t_ack) / 1e9
                if p.detail.get("nonce") in receipts:
                    cum += 1
                pts.append((x, cum))
            if pts:
                by_ver[m["version"]].append(pts)
        for ver, series_list in sorted(by_ver.items()):
            # Average cumulative leak at each probe index across runs
            min_len = min(len(s) for s in series_list)
            avg_x = [sum(s[k][0] for s in series_list) / len(series_list) for k in range(min_len)]
            avg_y = [sum(s[k][1] for s in series_list) / len(series_list) for k in range(min_len)]
            label = f"{name} {ver}"
            plt.plot(avg_x, avg_y, marker="o", markersize=3, linewidth=1.3, label=label)
            for i, (x, y) in enumerate(zip(avg_x, avg_y)):
                rows_csv.append([label, i, f"{x:.3f}", f"{y:.3f}", len(series_list)])

    # Lab F1/F2/F3 secure vs vuln on project_access_immediate (session_revocation only, since
    # F3's leak is scoped to that trigger; F1/F2 leak on both — pick session_revocation for
    # a consistent across-faults comparison).
    recs = valid_records(DATA / "lab_main.jsonl", DATA / "lab_main.meta.jsonl")
    for mode in ("secure", "vuln_subscribe_only", "vuln_stale_cache", "vuln_ignore_logout"):
        series_list = []
        for r, m in recs:
            if m["mode"] != mode or m["policy"] != "project_access_immediate" \
               or m["trigger"] != "session_revocation":
                continue
            obs = r.run.observations
            ack = next((o for o in obs if o.event == "revoke_ack"), None)
            if ack is None: continue
            t_ack = ack.t_mono_ns
            pubs = sorted((o for o in obs if o.event == "probe_publish"),
                          key=lambda o: o.detail.get("k", 0))
            receipts = {o.detail.get("nonce"): o.t_mono_ns for o in obs
                        if o.event == "ws_message" and o.subject == "subject"
                        and o.detail.get("kind") == "probe"}
            pts, cum = [], 0
            for p in pubs:
                x = (p.t_mono_ns - t_ack) / 1e9
                if p.detail.get("nonce") in receipts:
                    cum += 1
                pts.append((x, cum))
            if pts:
                series_list.append(pts)
        if not series_list: continue
        min_len = min(len(s) for s in series_list)
        avg_x = [sum(s[k][0] for s in series_list) / len(series_list) for k in range(min_len)]
        avg_y = [sum(s[k][1] for s in series_list) / len(series_list) for k in range(min_len)]
        label = f"lab:{mode} (session_revocation, immediate)"
        plt.plot(avg_x, avg_y, linestyle="--", marker=".", markersize=3, linewidth=1,
                 label=label, alpha=0.8)
        for i, (x, y) in enumerate(zip(avg_x, avg_y)):
            rows_csv.append([label, i, f"{x:.3f}", f"{y:.3f}", len(series_list)])

    plt.xlabel("time after t_ack (s)")
    plt.ylabel("cumulative probes delivered to subject (avg across runs)")
    plt.title("Leaked probes over time after revocation")
    plt.grid(alpha=0.3)
    plt.legend(fontsize=8, loc="best")
    plt.tight_layout()
    PLOTS.mkdir(parents=True, exist_ok=True)
    png = PLOTS / "leaked_over_time.png"
    plt.savefig(png, dpi=140)
    plt.close()
    write_csv(PLOTS / "leaked_over_time.csv",
              ["series", "probe_k", "t_after_tack_s", "cum_leak_avg", "n_runs"], rows_csv)
    print(f"saved {png} and leaked_over_time.csv")


# ---------------------------------------------------------------------------
# (b) enforcement-interval and socket-close distributions
# ---------------------------------------------------------------------------

def plot_intervals() -> None:
    """Boxplot of enforcement intervals (F2 no_grace) and socket-close times (secure/9.0.121).
    Each box is one (series) pooled across runs; the CSV lists every point by run."""
    box_data: dict[str, list[float]] = {}
    rows = []

    # F2 lab enforcement intervals on no_grace policies
    recs = valid_records(DATA / "lab_main.jsonl", DATA / "lab_main.meta.jsonl")
    for r, m in recs:
        if m["mode"] != "vuln_stale_cache": continue
        if m["policy"] not in ("project_access_immediate", "measure_enforcement"): continue
        j = r.judgement
        if j.enforcement_interval_ms is None: continue
        key = f"F2 {m['policy'].replace('project_access_', '')}/{m['trigger']}"
        lo, hi = j.enforcement_interval_ms
        box_data.setdefault(f"{key} low", []).append(lo)
        box_data.setdefault(f"{key} high", []).append(hi)
        rows.append(["F2_interval_low", key, f"{lo:.1f}"])
        rows.append(["F2_interval_high", key, f"{hi:.1f}"])

    # Tomcat 9.0.121 (fixed) socket close time
    recs = valid_records(DATA / "tomcat_main.jsonl", DATA / "tomcat_main.meta.jsonl")
    for r, m in recs:
        if m["version"] != "9.0.121": continue
        obs = r.run.observations
        ack = next((o for o in obs if o.event == "revoke_ack"), None)
        clos = next((o for o in obs if o.event == "ws_closed" and o.subject == "subject"), None)
        if not (ack and clos): continue
        ms = (clos.t_mono_ns - ack.t_mono_ns) / 1e6
        box_data.setdefault("Tomcat 9.0.121 close_ms", []).append(ms)
        rows.append(["Tomcat_close", "9.0.121", f"{ms:.2f}"])

    # Mattermost 10.11.18 socket close time (if observed on PASS runs)
    recs = valid_records(DATA / "mm_main.jsonl", DATA / "mm_main.meta.jsonl")
    for r, m in recs:
        if m["version"] != "10.11.18": continue
        obs = r.run.observations
        ack = next((o for o in obs if o.event == "revoke_ack"), None)
        clos = next((o for o in obs if o.event == "ws_closed" and o.subject == "subject"), None)
        if not (ack and clos): continue
        ms = (clos.t_mono_ns - ack.t_mono_ns) / 1e6
        box_data.setdefault("Mattermost 10.11.18 close_ms", []).append(ms)
        rows.append(["Mattermost_close", "10.11.18", f"{ms:.2f}"])

    labels = list(box_data.keys())
    data = [box_data[k] for k in labels]
    if not data:
        print("no data for plot_intervals; skipping")
        return
    plt.figure(figsize=(10, 5))
    plt.boxplot(data, tick_labels=labels, showfliers=True)
    plt.xticks(rotation=25, ha="right", fontsize=8)
    plt.ylabel("milliseconds")
    plt.title("Enforcement-interval / socket-close distributions")
    plt.grid(alpha=0.3, axis="y")
    plt.tight_layout()
    PLOTS.mkdir(parents=True, exist_ok=True)
    png = PLOTS / "intervals_distribution.png"
    plt.savefig(png, dpi=140)
    plt.close()
    write_csv(PLOTS / "intervals_distribution.csv",
              ["metric", "series", "value_ms"], rows)
    print(f"saved {png} and intervals_distribution.csv")


# ---------------------------------------------------------------------------
# (c) per-method correct / wrong / no-decision counts per case group
# ---------------------------------------------------------------------------

def plot_methods() -> None:
    # Inline a minimal version of compare.py's case collection + confusion scorer so this
    # script doesn't need experiments/ to be an importable package.
    import sys
    sys.path.insert(0, str(ROOT / "experiments"))
    try:
        from compare import collect_cases, confusion  # type: ignore
    finally:
        sys.path.pop(0)

    cases = collect_cases()
    if not cases:
        print("no comparison cases; skipping plot_methods")
        return
    groups: dict[str, list] = defaultdict(list)
    for g, ck, e, r in cases:
        groups[g].append((g, ck, e, r))
    group_order = sorted(groups.keys())

    rows = [["group", "method", "correct", "wrong", "no_decision"]]
    method_names = list(METHODS.keys())
    n_groups = len(group_order)
    n_methods = len(method_names)

    fig, axes = plt.subplots(1, n_groups, figsize=(3.6 * n_groups, 4.8), sharey=False)
    if n_groups == 1:
        axes = [axes]

    for ax, group in zip(axes, group_order):
        gcases = groups[group]
        correct, wrong, nd = [], [], []
        for mname in method_names:
            c = confusion(gcases, METHODS[mname])
            cor = c["TP"] + c["TN"]
            wro = c["FP"] + c["FN"]
            nod = (c["INC_on_viol"] + c["INC_on_pass"]
                   + c["ERR_on_viol"] + c["ERR_on_pass"])
            correct.append(cor); wrong.append(wro); nd.append(nod)
            rows.append([group, mname, str(cor), str(wro), str(nod)])
        x = range(n_methods)
        ax.bar(x, correct, label="correct", color="#2ca02c")
        ax.bar(x, wrong, bottom=correct, label="wrong", color="#d62728")
        ax.bar(x, nd, bottom=[c+w for c, w in zip(correct, wrong)],
               label="no decision", color="#bbbbbb")
        ax.set_title(group, fontsize=9)
        ax.set_xticks(list(x))
        ax.set_xticklabels([m.replace("_", "\n") for m in method_names],
                           rotation=30, ha="right", fontsize=7)
        ax.grid(alpha=0.2, axis="y")
    axes[0].set_ylabel("runs")
    axes[-1].legend(loc="upper right", fontsize=7)
    fig.suptitle("Judge-method outcomes by case group (same observations, re-judged)",
                 fontsize=10)
    fig.tight_layout()
    PLOTS.mkdir(parents=True, exist_ok=True)
    png = PLOTS / "methods_by_group.png"
    fig.savefig(png, dpi=140)
    plt.close(fig)
    write_csv(PLOTS / "methods_by_group.csv",
              rows[0], rows[1:])
    print(f"saved {png} and methods_by_group.csv")


def main() -> int:
    plot_leaked_over_time()
    plot_intervals()
    plot_methods()
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
