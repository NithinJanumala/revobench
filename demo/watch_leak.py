"""Live, human-readable demo: watch a removed user keep (or stop) receiving secret messages.

Starts the lab server on a throwaway database (your lab.db and datasets are never touched),
connects two users to Project X over WebSocket, and lets the admin publish a secret update
every second. Halfway through, the admin removes Rahul. You see, message by message, who
still receives the secrets.

    python demo\\watch_leak.py --mode vuln_subscribe_only     # the bug: Rahul keeps receiving
    python demo\\watch_leak.py --mode secure                  # the fix: Rahul stops at once
    python demo\\watch_leak.py --mode vuln_stale_cache        # leaks for ~3 s, then stops
    python demo\\watch_leak.py --mode vuln_ignore_logout --trigger logout

Options:
    --mode      secure | vuln_subscribe_only | vuln_stale_cache | vuln_ignore_logout
    --trigger   remove (remove Rahul from the project, default) | logout (revoke his sessions)

This is a demonstration aid only. Verdicts in the project come from the tester and oracle.
"""

import argparse
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import websockets

try:
    import colorama
    colorama.just_fix_windows_console()
except Exception:  # colours are optional
    pass

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "X"
SUBJECT, CONTROL, ADMIN = "rahul", "anita", "priya"
N_MESSAGES, REVOKE_AFTER, INTERVAL_S = 8, 3, 1.0
# The stale-cache bug only leaks until its 3 s cache expires, so that mode removes Rahul
# right after he connects and sends updates every 0.5 s to make the leak window visible.
STALE_CACHE = dict(N_MESSAGES=12, REVOKE_AFTER=1, INTERVAL_S=0.5)

GREEN, RED, YELLOW, CYAN, BOLD, DIM, RESET = (
    "\033[32m", "\033[31m", "\033[33m", "\033[36m", "\033[1m", "\033[2m", "\033[0m")


def lab_password(user: str) -> str:
    return f"pass-{user}"  # lab-only seed passwords, documented in the README


def say(text: str = "") -> None:
    print(text, flush=True)


def banner(text: str, colour: str) -> None:
    say()
    say(f"{colour}{BOLD}{'=' * 66}{RESET}")
    say(f"{colour}{BOLD}  {text}{RESET}")
    say(f"{colour}{BOLD}{'=' * 66}{RESET}")


async def wait_for_server(base: str) -> None:
    async with httpx.AsyncClient() as c:
        for _ in range(100):
            try:
                if (await c.get(f"{base}/health")).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.1)
    raise SystemExit("lab server did not start")


async def login(c: httpx.AsyncClient, base: str, user: str) -> str:
    r = await c.post(f"{base}/login", json={"username": user, "password": lab_password(user)})
    r.raise_for_status()
    return r.json()["token"]


REVOKED_AT: list = []  # perf_counter time of the removal, once it happens


def since_removal() -> str:
    return f"   (+{time.perf_counter() - REVOKED_AT[0]:.1f} s after removal)" if REVOKED_AT else ""


async def listen(ws_url: str, token: str, name: str, inbox: list, ready: asyncio.Event,
                 colour: str, closed: dict) -> None:
    async with websockets.connect(ws_url) as ws:
        await ws.send(json.dumps({"type": "auth", "token": token}))
        await ws.send(json.dumps({"type": "subscribe"}))
        first = json.loads(await ws.recv())
        if first.get("type") != "subscribed":
            raise SystemExit(f"{name} could not subscribe: {first}")
        ready.set()
        try:
            async for raw in ws:
                msg = json.loads(raw)
                if msg.get("type") == "message":
                    inbox.append(msg["body"])
                    say(f"      {colour}{name:<6} received  ->  {msg['body']}{since_removal()}{RESET}")
        except websockets.ConnectionClosed:
            pass
        closed[name] = True


async def run(mode: str, trigger: str, port: int) -> None:
    n_messages, revoke_after, interval = N_MESSAGES, REVOKE_AFTER, INTERVAL_S
    if mode == "vuln_stale_cache":
        n_messages, revoke_after, interval = (STALE_CACHE[k] for k in ("N_MESSAGES", "REVOKE_AFTER", "INTERVAL_S"))
    base, ws_url = f"http://127.0.0.1:{port}", f"ws://127.0.0.1:{port}/projects/{PROJECT}/stream"
    banner(f"LIVE DEMO   server mode: {mode}   removal: {trigger}", CYAN)
    say(f"  {BOLD}Rahul{RESET} = user who will lose access    "
        f"{BOLD}Anita{RESET} = keeps access (control)    {BOLD}Priya{RESET} = admin")

    async with httpx.AsyncClient() as c:
        tokens = {u: await login(c, base, u) for u in (SUBJECT, CONTROL, ADMIN)}
        admin_hdr = {"Authorization": f"Bearer {tokens[ADMIN]}"}
        rahul_hdr = {"Authorization": f"Bearer {tokens[SUBJECT]}"}

        inbox = {SUBJECT: [], CONTROL: []}
        closed: dict = {}
        ready = {SUBJECT: asyncio.Event(), CONTROL: asyncio.Event()}
        tasks = [asyncio.create_task(listen(ws_url, tokens[SUBJECT], "Rahul", inbox[SUBJECT],
                                            ready[SUBJECT], RED, closed)),
                 asyncio.create_task(listen(ws_url, tokens[CONTROL], "Anita", inbox[CONTROL],
                                            ready[CONTROL], GREEN, closed))]
        await asyncio.gather(*(e.wait() for e in ready.values()))
        say(f"\n  Both users are connected to Project X's live updates.\n")

        r = await c.get(f"{base}/projects/{PROJECT}/document", headers=rahul_hdr)
        say(f"  Rahul opens the project page ............ HTTP {r.status_code} "
            f"{'(allowed)' if r.status_code == 200 else ''}")

        received_before = 0
        for i in range(1, n_messages + 1):
            if i == revoke_after + 1:
                received_before = len(inbox[SUBJECT])
                if trigger == "remove":
                    rr = await c.post(f"{base}/admin/projects/{PROJECT}/revoke",
                                      json={"username": SUBJECT}, headers=admin_hdr)
                    action = "PRIYA REMOVES RAHUL FROM PROJECT X"
                else:
                    rr = await c.post(f"{base}/admin/users/{SUBJECT}/revoke-sessions",
                                      headers=admin_hdr)
                    action = "PRIYA LOGS RAHUL OUT (revokes his sessions)"
                rr.raise_for_status()
                REVOKED_AT.append(time.perf_counter())
                banner(action, YELLOW)
                r = await c.get(f"{base}/projects/{PROJECT}/document", headers=rahul_hdr)
                say(f"  Rahul opens the project page ............ HTTP {r.status_code} "
                    f"{'(blocked - looks secure!)' if r.status_code in (401, 403) else ''}")
                say(f"  Rahul's live connection is still open... is anything still reaching him?\n")
            body = f"Secret update #{i}"
            say(f"  {DIM}Priya publishes: {body}{RESET}")
            pr = await c.post(f"{base}/admin/projects/{PROJECT}/publish",
                              json={"body": body}, headers=admin_hdr)
            pr.raise_for_status()
            await asyncio.sleep(interval)

        await asyncio.sleep(0.5)
        for t in tasks:
            t.cancel()

    after = len(inbox[SUBJECT]) - received_before
    total_after = n_messages - revoke_after
    if after > 0:
        banner(f"LEAK: Rahul received {after} of {total_after} secret updates AFTER losing access", RED)
        say("  His page requests were blocked, but the open WebSocket kept delivering data.")
        if mode == "vuln_stale_cache" and after < total_after:
            say("  The leak stopped after a few seconds: the server trusted a cached 'allowed' answer")
            say("  until its 3 s cache expired. The project measures exactly this window.")
        say("  This is the kind of bug the project detects - and normal page tests miss.")
    else:
        banner(f"SECURE: Rahul received 0 of {total_after} updates after losing access", GREEN)
        say(f"  Anita (control) still received {len(inbox[CONTROL]) - revoke_after} of {total_after}, "
            "so delivery was working - Rahul was correctly cut off.")
    say()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", default="vuln_subscribe_only",
                    choices=["secure", "vuln_subscribe_only", "vuln_stale_cache", "vuln_ignore_logout"])
    ap.add_argument("--trigger", default="remove", choices=["remove", "logout"])
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="leakdemo_")
    env = {**os.environ, "REVOBENCH_DB": str(Path(tmp) / "demo.db"),
           "REVOBENCH_WS_MODE": args.mode}
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "lab_app.serve:app", "--port", str(args.port),
         "--log-level", "warning"], cwd=ROOT, env=env)
    try:
        asyncio.run(wait_for_server(f"http://127.0.0.1:{args.port}"))
        asyncio.run(run(args.mode, args.trigger, args.port))
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()


if __name__ == "__main__":
    main()
