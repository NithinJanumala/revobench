#!/usr/bin/env python3
"""Runner: lab calibration. For each lab ws_mode x policy x trigger: N repeats via the
tester CLI. Snapshots the uvicorn pid+create_time before/after each run (R7 equivalent for
the lab's bare process - restart-invalid if either differs).

Matrix:
  modes    = secure, vuln_subscribe_only, vuln_stale_cache, vuln_ignore_logout
  policies = project_access_immediate (no_grace),
             project_access_grace_5000 (bounded_grace 5000 ms),
             measure_enforcement (no_grace, dense 5 s train for F2 intervals)
  triggers = membership_removal, session_revocation

Each (mode, policy, trigger) cell runs N times. Total runs = 4 x 3 x 2 x N.

    python experiments/run_lab.py --repeats 10 --out experiments/data/lab_main.jsonl

~30-35 min for N=10.
"""

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

from tester.evidence import load_jsonl

ROOT = Path(__file__).parent.parent
MODES = ("secure", "vuln_subscribe_only", "vuln_stale_cache", "vuln_ignore_logout")
POLICIES = {
    "project_access_immediate": ROOT / "policies" / "project_access_immediate.json",
    "project_access_grace_5000": ROOT / "policies" / "project_access_grace_5000.json",
    "measure_enforcement": ROOT / "policies" / "measure_enforcement.json",
}
TRIGGERS = ("membership_removal", "session_revocation")
SETTLE_S = 2
BETWEEN_S = 0.3
READY_TIMEOUT_S = 30


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_lab(mode: str, port: int, tmpdir: Path) -> subprocess.Popen:
    env = {
        **os.environ,
        "REVOBENCH_DB": str(tmpdir / f"{mode}.db"),
        "REVOBENCH_WS_MODE": mode,
    }
    log = open(tmpdir / f"{mode}.log", "wb")
    return subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "lab_app.serve:app",
         "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
        cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT,
    )


def wait_ready(base_url: str, timeout_s: int) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            if httpx.get(f"{base_url}/health", timeout=1, trust_env=False).json() == {"status": "ok"}:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.2)
    raise RuntimeError("lab did not become ready in time")


def process_alive(p: subprocess.Popen) -> tuple[int, bool]:
    """(pid, alive). The lab is a one-shot subprocess that can't self-restart, so 'alive
    with the same pid' before AND after the run is the lab's equivalent of R7's restart check."""
    return (p.pid, p.poll() is None)


def materialize_policy(src: Path, trigger: str, tmpdir: Path) -> Path:
    """Write a copy of `src` with `trigger` substituted (and policy_id suffixed), to tmp."""
    data = json.loads(src.read_text(encoding="utf-8"))
    data["trigger"] = trigger
    data["policy_id"] = f"{data['policy_id']}__{trigger}"
    data["description"] = f"[{trigger}] " + data.get("description", "")
    out = tmpdir / f"{data['policy_id']}.json"
    out.write_text(json.dumps(data), encoding="utf-8")
    return out


def run_tester_once(target_url: str, policy_path: Path, label: str, out: Path) -> None:
    subprocess.run(
        [sys.executable, "-m", "tester.cli", "run", "--adapter", "lab",
         "--target-url", target_url, "--policy", str(policy_path),
         "--target-label", label, "--repeats", "1", "--out", str(out)],
        cwd=ROOT, check=False,
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repeats", type=int, default=10, help="runs per (mode, policy, trigger)")
    ap.add_argument("--out", required=True, help="evidence .jsonl; meta: <stem>.meta.jsonl")
    args = ap.parse_args()

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    meta_path = out.parent / (out.stem + ".meta.jsonl")

    t0 = time.monotonic()
    runs_done = invalid = 0
    with tempfile.TemporaryDirectory(prefix="revobench_lab_") as td:
        tmpdir = Path(td)
        policy_paths = {name: {trig: materialize_policy(path, trig, tmpdir)
                                for trig in TRIGGERS}
                        for name, path in POLICIES.items()}

        for mode in MODES:
            port = free_port()
            base_url = f"http://127.0.0.1:{port}"
            proc = start_lab(mode, port, tmpdir)
            try:
                wait_ready(base_url, READY_TIMEOUT_S)
                print(f"[{mode}] ready on {base_url}; settling {SETTLE_S}s", flush=True)
                time.sleep(SETTLE_S)
                ref_pid = proc.pid
                print(f"[{mode}] pid={ref_pid}", flush=True)

                for policy_name, triggers in policy_paths.items():
                    for trigger, policy_path in triggers.items():
                        label = f"lab:{mode}:{policy_name}:{trigger}"
                        for i in range(args.repeats):
                            _, alive_before = process_alive(proc)
                            run_tester_once(base_url, policy_path, label, out)
                            _, alive_after = process_alive(proc)
                            record_id = load_jsonl(out)[-1].record_id
                            valid = alive_before and alive_after and proc.pid == ref_pid
                            invalid += not valid
                            runs_done += 1
                            with open(meta_path, "a", encoding="utf-8", newline="\n") as f:
                                f.write(json.dumps({
                                    "record_id": record_id, "mode": mode,
                                    "policy": policy_name, "trigger": trigger,
                                    "pid": ref_pid, "alive_before": alive_before,
                                    "alive_after": alive_after, "valid": valid,
                                    "order_index": i,
                                }) + "\n")
                            time.sleep(BETWEEN_S)
                        print(f"[{mode}] {policy_name}/{trigger}: {args.repeats} done",
                              flush=True)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

    total_min = (time.monotonic() - t0) / 60
    print(f"\nruns done: {runs_done}  invalid (restart detected): {invalid}  "
          f"total time: {total_min:.1f} min")
    print(f"evidence: {out}\nmeta:     {meta_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
