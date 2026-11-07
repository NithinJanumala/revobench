#!/usr/bin/env python3
"""Runner: Tomcat CVE-2026-73180 (F4). Toggles 9.0.121 (fixed) and 9.0.120 (vuln), runs the
tester N times per version, and snapshots StartedAt before/after each run to flag any
container restart (R7). Reuses the pattern of experiments/run_mattermost.py.

    REVOBENCH_PW_RAHUL=... REVOBENCH_PW_ANITA=... \\
    python experiments/run_tomcat.py --repeats 10 --out experiments/data/tomcat_main.jsonl

The webapp uses container-managed FORM auth and is built per version; the compose project is
tc120 / tc121 (unique volumes). Tester adapter: --adapter tomcat with targets/tomcat_local.json.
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
COMPOSE_DIR = ROOT / "experiments" / "manual" / "tomcat"
CONFIG = ROOT / "targets" / "tomcat_local.json"
POLICY = ROOT / "policies" / "tomcat_logout.json"
PING = "http://localhost:8080/app/login.html"
VERSIONS = ["9.0.121-jdk17", "9.0.120-jdk17"]  # fixed first, then vulnerable
PROJECT = {"9.0.121-jdk17": "tc121", "9.0.120-jdk17": "tc120"}
SHORT = {"9.0.121-jdk17": "9.0.121", "9.0.120-jdk17": "9.0.120"}
SETTLE_S = 30
BETWEEN_S = 3
READY_TIMEOUT_S = 240


def compose(tag: str, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "TOMCAT_TAG": tag}
    return subprocess.run(["docker", "compose", "-p", PROJECT[tag], *args],
                          cwd=COMPOSE_DIR, env=env, capture_output=True, text=True)


def container_id(tag: str) -> str:
    cid = compose(tag, "ps", "-q", "tomcat").stdout.strip()
    if not cid:
        sys.exit(f"no running tomcat container for {tag}")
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
    sys.exit("tomcat did not become ready in time")


def run_tester_once(version: str, out: Path) -> None:
    subprocess.run(
        [sys.executable, "-m", "tester.cli", "run", "--adapter", "tomcat",
         "--target-config", str(CONFIG), "--policy", str(POLICY),
         "--target-label", f"tomcat:{SHORT[version]}", "--repeats", "1", "--out", str(out)],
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
        up = compose(version, "up", "-d", "--build")
        if up.returncode != 0:
            sys.exit(f"compose up --build failed for {version}:\n{up.stderr}")
        wait_ready(READY_TIMEOUT_S)
        print(f"[{SHORT[version]}] ready; settling {SETTLE_S}s", flush=True)
        time.sleep(SETTLE_S)

        cid = container_id(version)
        image_digest = inspect(cid, "{{.Image}}")
        print(f"[{SHORT[version]}] image={image_digest}", flush=True)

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
                    "record_id": record_id, "version": SHORT[version], "trigger": "logout",
                    "image_digest": image_digest, "started_before": started_before,
                    "started_after": started_after, "valid": valid, "order_index": i,
                }) + "\n")
            print(f"[{SHORT[version]}] #{i} logout valid={valid}", flush=True)
            time.sleep(BETWEEN_S)

    total_min = (time.monotonic() - t0) / 60
    print(f"\nruns done: {runs_done}  invalid (restart detected): {invalid}  "
          f"total time: {total_min:.1f} min")
    print(f"evidence: {out}\nmeta:     {meta_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
