"""Shared fixtures. Fixtures MAY know about lab_app (they set up the target); tester/ may not."""

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).parent.parent


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))  # port 0 = "OS, pick any free port"
        return s.getsockname()[1]


@pytest.fixture
def lab_server(request, tmp_path):
    """Start the lab app in a uvicorn SUBPROCESS and yield its base URL.

    Choose mode/TTL with indirect parametrization:
        @pytest.mark.parametrize("lab_server", [("vuln_stale_cache", 3000)], indirect=True)
    Default: ("secure", 3000).
    """
    mode, ttl = getattr(request, "param", ("secure", 3000))
    port = free_port()
    env = {
        **os.environ,
        "REVOBENCH_DB": str(tmp_path / "lab.db"),
        "REVOBENCH_WS_MODE": mode,
        "REVOBENCH_CACHE_TTL_MS": str(ttl),
    }
    log_path = tmp_path / "server.log"
    log = open(log_path, "wb")
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "lab_app.serve:app",
         "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
        cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT,
    )
    base_url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 10
        while True:
            if proc.poll() is not None:
                raise RuntimeError(f"lab server exited early:\n{log_path.read_text()}")
            try:
                r = httpx.get(f"{base_url}/health", timeout=0.5, trust_env=False)
                if r.json() == {"status": "ok"}:
                    break
            except httpx.HTTPError:
                pass
            if time.monotonic() > deadline:
                raise RuntimeError("lab server not healthy within 10 s")
            time.sleep(0.1)

        yield base_url
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()
