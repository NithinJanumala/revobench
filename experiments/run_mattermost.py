#!/usr/bin/env python3
"""Runner: drive the Mattermost tester across versions + triggers, with restart detection.

Lives in experiments/ so it MAY use the docker CLI and import tester. The reverse is forbidden:
tester/ never imports experiments/ (the black-box boundary). The tester stays unaware it is
talking to Docker, so this runner owns the environment-level check — it snapshots the container's
StartedAt before and after each run and marks the run invalid if the container restarted.

Passwords are never handled here: the tester CLI subprocess reads REVOBENCH_PW_* from the
environment this runner inherits.

PREREQUISITE: both compose projects must already be SEEDED (users/team/channel), i.e. run
experiments/manual/mattermost/setup.ps1 once per project. The runner starts/stops the projects
but does not create users; against an unseeded server every run comes back TEST_ERROR.

    python experiments/run_mattermost.py --repeats 10 --out experiments/data/mm_pilot.jsonl
"""

import argparse
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path

import httpx

from tester.evidence import load_jsonl

ROOT = Path(__file__).parent.parent
COMPOSE_DIR = ROOT / "experiments" / "manual" / "mattermost"
CONFIG = ROOT / "targets" / "mattermost_local.json"
POLICIES = {
    "global_session_revocation": ROOT / "policies" / "mm_global_no_grace.json",
    "session_revocation": ROOT / "policies" / "mm_user_no_grace.json",
}
PING = "http://localhost:8065/api/v4/system/ping"
VERSIONS = ["10.11.18", "10.11.17"]       # fixed first, then vulnerable
PROJECT = {"10.11.18": "mm18", "10.11.17": "mm17"}
SETTLE_S = 60
BETWEEN_S = 5
READY_TIMEOUT_S = 300


def compose(version: str, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "MM_VERSION": version}
    return subprocess.run(["docker", "compose", "-p", PROJECT[version], *args],
                          cwd=COMPOSE_DIR, env=env, capture_output=True, text=True)


def container_id(version: str) -> str:
    cid = compose(version, "ps", "-q", "mattermost").stdout.strip()
    if not cid:
        sys.exit(f"no running mattermost container for {version}")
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
        time.sleep(2)
    sys.exit("mattermost did not become ready in time")


def run_tester_once(version: str, policy: Path, out: Path) -> None:
    subprocess.run(
        [sys.executable, "-m", "tester.cli", "run", "--adapter", "mattermost",
         "--target-config", str(CONFIG), "--policy", str(policy),
         "--target-label", f"mattermost:{version}", "--repeats", "1", "--out", str(out)],
        cwd=ROOT, check=False,
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repeats", type=int, default=10, help="runs per trigger per version")
    ap.add_argument("--out", required=True, help="evidence file (.jsonl); meta goes to <stem>.meta.jsonl")
    ap.add_argument("--seed", type=int, default=1, help="shuffle seed (recorded for reproducibility)")
    args = ap.parse_args()

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    meta_path = out.parent / (out.stem + ".meta.jsonl")

    total_start = time.monotonic()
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

        runs = (["global_session_revocation"] * args.repeats
                + ["session_revocation"] * args.repeats)
        random.Random(args.seed).shuffle(runs)
        print(f"[{version}] image={image_digest} order={runs}", flush=True)

        for order_index, trigger in enumerate(runs):
            started_before = inspect(cid, "{{.State.StartedAt}}")
            run_tester_once(version, POLICIES[trigger], out)
            started_after = inspect(cid, "{{.State.StartedAt}}")
            record_id = load_jsonl(out)[-1].record_id
            valid = started_before == started_after and started_before != ""
            invalid += not valid
            runs_done += 1
            with open(meta_path, "a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps({
                    "record_id": record_id, "version": version, "trigger": trigger,
                    "image_digest": image_digest, "started_before": started_before,
                    "started_after": started_after, "valid": valid, "order_index": order_index,
                }) + "\n")
            print(f"[{version}] #{order_index} {trigger} valid={valid}", flush=True)
            time.sleep(BETWEEN_S)

    total_min = (time.monotonic() - total_start) / 60
    print(f"\nruns done: {runs_done}  invalid (restart detected): {invalid}  "
          f"total time: {total_min:.1f} min")
    print(f"evidence: {out}\nmeta:     {meta_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
