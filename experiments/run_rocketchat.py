#!/usr/bin/env python3
"""Runner: Rocket.Chat CVE-2026-45757 (F7, HTTP-only). Toggles 7.13.8 (fixed) and 7.13.7
(vuln), runs the tester N times per version, snapshots StartedAt before/after each run (R7).
Reuses the pattern of experiments/run_mattermost.py.

    REVOBENCH_PW_RC_ADMIN=... REVOBENCH_PW_RC_SUBJECT=... \\
    python experiments/run_rocketchat.py --repeats 10 --out experiments/data/rocketchat_main.jsonl
"""

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx

from tester.evidence import load_jsonl

ROOT = Path(__file__).parent.parent
COMPOSE_DIR = ROOT / "experiments" / "manual" / "rocketchat"
CONFIG = ROOT / "targets" / "rocketchat_local.json"
POLICY = ROOT / "policies" / "rocketchat_user_deactivation.json"
PING = "http://localhost:3000/api/info"
VERSIONS = ["7.13.8", "7.13.7"]           # fixed first, then vulnerable
PROJECT = {"7.13.8": "rc7138", "7.13.7": "rc7137"}
SETTLE_S = 60
BETWEEN_S = 3
READY_TIMEOUT_S = 300


def compose(ver: str, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "RC_VERSION": ver}
    return subprocess.run(["docker", "compose", "-p", PROJECT[ver], *args],
                          cwd=COMPOSE_DIR, env=env, capture_output=True, text=True)


def container_id(ver: str) -> str:
    cid = compose(ver, "ps", "-q", "rocketchat").stdout.strip()
    if not cid:
        sys.exit(f"no running rocketchat container for {ver}")
    return cid


def inspect(cid: str, fmt: str) -> str:
    return subprocess.run(["docker", "inspect", "-f", fmt, cid],
                          capture_output=True, text=True).stdout.strip()


def wait_ready(timeout_s: int) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            if httpx.get(PING, timeout=2, trust_env=False).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(3)
    sys.exit("rocket.chat did not become ready in time")


def run_tester_once(version: str, out: Path) -> None:
    subprocess.run(
        [sys.executable, "-m", "tester.cli", "run", "--adapter", "rocketchat",
         "--target-config", str(CONFIG), "--policy", str(POLICY),
         "--target-label", f"rocketchat:{version}", "--repeats", "1", "--out", str(out)],
        cwd=ROOT, check=False,
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repeats", type=int, default=10, help="runs per version")
    ap.add_argument("--out", required=True, help="evidence .jsonl (appended); meta: <stem>.meta.jsonl")
    args = ap.parse_args()

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    meta_path = out.parent / (out.stem + ".meta.jsonl")

    t0 = time.monotonic()
    runs_done = invalid = 0
    for version in VERSIONS:
        for other in VERSIONS:
            if other != version:
                compose(other, "stop")
        up = compose(version, "up", "-d")
        if up.returncode != 0:
            sys.exit(f"compose up failed for {version}:\n{up.stderr}")
        wait_ready(READY_TIMEOUT_S)
        print(f"[{version}] ready; settling {SETTLE_S}s", flush=True)
        time.sleep(SETTLE_S)

        cid = container_id(version)
        image_digest = inspect(cid, "{{.Image}}")
        print(f"[{version}] image={image_digest}", flush=True)

        for i in range(args.repeats):
            started_before = inspect(cid, "{{.State.StartedAt}}")
            run_tester_once(version, out)
            started_after = inspect(cid, "{{.State.StartedAt}}")
            record_id = load_jsonl(out)[-1].record_id
            valid = started_before == started_after and started_before != ""
            invalid += not valid
            runs_done += 1
            with open(meta_path, "a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps({
                    "record_id": record_id, "version": version, "trigger": "user_deactivation",
                    "image_digest": image_digest, "started_before": started_before,
                    "started_after": started_after, "valid": valid, "order_index": i,
                }) + "\n")
            print(f"[{version}] #{i} user_deactivation valid={valid}", flush=True)
            time.sleep(BETWEEN_S)

    total_min = (time.monotonic() - t0) / 60
    print(f"\nruns done: {runs_done}  invalid (restart detected): {invalid}  "
          f"total time: {total_min:.1f} min")
    print(f"evidence: {out}\nmeta:     {meta_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
