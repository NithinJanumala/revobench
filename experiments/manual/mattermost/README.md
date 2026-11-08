# CVE-2026-9162 manual reproduction (Mattermost)

A **throwaway** lab for reproducing CVE-2026-9162 by hand. Not part of the revobench
framework and not imported by `tester/`.

**The bug:** Mattermost `<= 10.11.17` does not invalidate cached authentication on *already
open* WebSocket connections when sessions are revoked globally. A user whose sessions were
revoked keeps receiving live messages on their existing socket, even though their token is
dead over HTTP. Fixed in `10.11.18`.

**What you'll see:** on `10.11.17`, after a global revoke, rahul's HTTP token returns 401 but
his old socket still receives every probe. On `10.11.18`, the old socket stops receiving new
posts. It may or may not also be closed — a socket that stays open but goes silent is still
correct behaviour. Record what actually happens rather than assuming.

Everything runs locally with official open-source images. No third-party systems.

## Prerequisites

- Docker Desktop running.
- Python with `httpx` and `websockets`. The revobench venv already has both, so use it:
  `C:\Users\nithi\OneDrive\Desktop\Major\revobench\.venv\Scripts\python repro.py ...`

## 1. Set throwaway test passwords (current PowerShell window only)

These live only in this shell session. Use lab-only values; do not reuse a real password.

```powershell
$env:REVOBENCH_PW_ADMIN1 = "<throwaway-password-with-a-digit>"
$env:REVOBENCH_PW_RAHUL  = "<throwaway-password-with-a-digit>"
$env:REVOBENCH_PW_ANITA  = "<throwaway-password-with-a-digit>"
```

## 2. Vulnerable version (10.11.17)

```powershell
$env:MM_VERSION = "10.11.17"
docker compose -p mm17 up -d
```

Wait ~30–60 s for Mattermost to finish starting (http://localhost:8065 should load), then:

```powershell
./setup.ps1 -Project mm17
```

```powershell
python repro.py --trigger global
```

Read the table: `rahul_got` should stay `True` across the 180 s — the vulnerability.

## 3. Fixed version (10.11.18)

Only one version can use port 8065 at a time, so stop the first:

```powershell
docker compose -p mm17 stop
```

```powershell
$env:MM_VERSION = "10.11.18"
docker compose -p mm18 up -d
```

```powershell
./setup.ps1 -Project mm18
```

```powershell
python repro.py --trigger global
```

Now `rahul_got` should turn `False` — the fix. The socket may close or may simply go silent;
either is correct. Record what actually happens.

## 4. Compare the user-only trigger (optional)

```powershell
python repro.py --trigger user
```

Revokes only rahul's sessions (`POST /api/v4/users/{id}/sessions/revoke/all`) instead of all
users (`POST /api/v4/users/sessions/revoke/all`). The CVE is about the *global* path; this is
for comparison.

## 5. Tear down (deletes all lab data)

`-v` removes the named volumes, so the databases and any created users are gone. Keep
`MM_VERSION` set so Compose doesn't warn.

```powershell
docker compose -p mm17 down -v
```

```powershell
docker compose -p mm18 down -v
```

## Taxonomy

In revobench's taxonomy this is **F2 — stale cached session state** (the `vuln_stale_cache`
mutant): the advisory says cached authentication is not flushed on the live connection, so a
revoked session keeps working until the cache is re-checked. It is **not** F3 (OpenClaw
CVE-2026-34503, where live connections are never re-checked at all).

## Notes

- `setup.ps1` also adds **admin1** to the private channel. A system admin must be a channel
  member to post into a private channel, and `repro.py` posts the probes as admin1.
- A **global** revoke also kills the admin's own session, which is why `repro.py` logs admin1
  back in after triggering it.
- Re-running `setup.ps1` against an already-seeded server will error on the existing users —
  that's expected. Tear down and start fresh if you need a clean slate.
- API paths were verified against the Mattermost v4 OpenAPI source; `repro.py` prints which
  revoke endpoint it used each run.
