# revobench notes

Working notes for the project. Verdict logic and the lab are in code; this file captures
decisions, reproduction effort, and the test environment.

## Design decisions

- **Adapter LoC — single counter.** The ONLY authoritative LoC number for an adapter
  is the one produced by `experiments/make_cost_table.py` and printed in
  `experiments/results/cost_table.md` (column `adapter_LOC`). Its rule, applied line
  by line to the whole file at that path:
    1. strip leading whitespace;
    2. discard blank lines;
    3. toggle a `in_doc` flag on any line whose stripped form starts with `"""` or
       `'''` AND contains exactly one such triple-quote (so single-line `"""x"""`
       docstrings don't toggle); discard lines while `in_doc`;
    4. discard lines whose stripped form starts with `#` (pure comments).
    5. count the rest.
  No other LoC number is cited anywhere else in the project.

- **Clock = `time.perf_counter_ns()` everywhere** (tester and lab). `time.monotonic_ns()` was
  rejected because on Windows it is backed by `GetTickCount64()` with ~15.6 ms resolution, too
  coarse to bracket enforcement intervals. `perf_counter_ns()` is also monotonic but uses
  `QueryPerformanceCounter()` (~0.1 µs). Readings are only comparable on the same machine.

- **Verdicts use tester-side timestamps only.** The oracle (`tester/oracle.py`) is a pure
  function of the `ScenarioRun` the tester recorded. `tester/` never imports `lab_app`, never
  reads the lab's SQLite file, and never uses the lab-only `delivered_to` field or the
  `/test-state` endpoint. This is enforced by `tests/test_tester_isolation.py` so the tester
  stays a true black box, usable against targets we do not control.

- **Rule 6 kept deliberately** (`probe.timeout_ms` must exceed `grace_ms`). It guarantees the
  tester keeps listening past the end of the grace window, so a leak just after the deadline is
  still observed. Rule 7 (the probe train must outlast the deadline) now also guards this, but
  rule 6 is retained on purpose; its cost is a longer final wait under large grace windows.

- **Add-member endpoint needed for repeated runs.** A scenario revokes the subject's
  membership, so a second run on the same server would fail setup (the subject can no longer
  subscribe). The lab exposes `POST /admin/projects/{id}/members` (an ordinary admin action,
  secure in every mode) so each run can restore its own precondition. A real target needs an
  equivalent admin action to be driven repeatedly.

## Reproduction effort log

Running record of what it took to reproduce each CVE (feeds RQ1). Times are rough.

| date | target | issue | fix | time spent |
|------|--------|-------|-----|-----------|
| 2026-11-06 | Docker (host) | Docker engine not running; programmatic launch of Docker Desktop did not persist (first-run prompt needs the interactive desktop session) | user started Docker Desktop manually | — |
| 2026-11-06 | Mattermost 10.11.17 (mm17) | laptop suspended ~22 min mid probe-train; `asyncio.sleep` overshot, corrupting the timing column on probes 16–17 (`t+1498 s`) — result still valid | enabled keep-awake for the session; re-ran the train cleanly | — |
| 2026-11-07 | Mattermost 10.11.18 (mm18) | stale host→container port forward after a Docker restart: healthy container, mapping present, but host got empty replies (HTTP 000) on 8065 | `docker compose -p mm18 down` + `up -d` to recreate containers (named volumes preserved, so seeding survived) | — |
| 2026-11-08 | WSHawk 4.0.2 (B4) | verify whether WSHawk's documented workflows can express the "revoke-while-open WS; verify delivery stops" scenario. | Read PyPI 4.0.2 listing + docs/session_tests.md on github.com/regaan/wshawk. WSHawk ships SIX session tests: Token Reuse, Subscription Spoofing, Impersonation, Channel Boundary Violation, Session Fixation, Privilege Escalation. **None express the scenario.** "Token Reuse" tests whether a captured token still works after session termination (equivalent to revobench's deny_ws_reconnect, i.e. a NEW connection with an old token), NOT whether an already-open socket keeps receiving. Other session tests also miss the "live delivery after revoke" check. CONCLUSION: **not expressible** - no score for WSHawk on these targets. Not installed/run (not needed given the documentation outcome). Time: ~15 min, well under the 1-day box. | ~15 min |
| 2026-11-07 | Rocket.Chat 7.13.7/7.13.8 main (10x2, tester adapter) | Rocket.Chat REST API rate limiter (HTTP 429) tripped after a few logins per scenario (admin + control + subject + re-logins), making 8/10 runs harness-error on both versions. | Disabled via OVERWRITE_SETTING_API_Enable_Rate_Limiter=false (lab-only, documented). Re-ran: 10/10 VIOLATION on 7.13.7, 10/10 PASS on 7.13.8, 0 restart-invalid. | ~20m |
| 2026-11-07 | Tomcat 9.0.120/9.0.121 main (10x2, tester adapter) | First run after a version toggle sometimes hits HTTP 500 on /app/publish or a lost pre-probe (webapp warmup race). | Accepted: 9/10 VIOLATION on 9.0.120, 9/10 PASS on 9.0.121, 2 total TEST_ERROR (1 per version, both on the first run after toggle). Clear vulnerable/fixed agreement regardless; longer SETTLE_S or a warmup publish would eliminate it. | within 10m run |
| 2026-11-07 | Rocket.Chat 7.13.7/7.13.8 (CVE-2026-45757) | **REPRODUCED** (manual, HTTP-only / F7). Lab setup snags fixed along the way: bitnami/mongodb:6.0 removed from Docker Hub -> switched to official mongo:6.0 with a healthcheck that self-initiates the replica set; custom roles not creatable via API (Community) -> used built-in "user" role (admin has "admin", so deactivateIdle(role=user) spares it); default email 2FA blocked scripted login -> OVERWRITE_SETTING_Accounts_TwoFactorAuthentication_Enabled=false. Result: after users.deactivateIdle(daysIdle=0) the subject is active=False in BOTH, but the old login token returns 200 on 7.13.7 (vuln) and 401 on 7.13.8 (fixed). | reproduced; manual repro committed | ~1.5h |
| 2026-11-07 | Rocket.Chat CVE-2026-49277 (OAuth) | attempt for pair #4. Advisory (GHSA-39hg-492f-3c4f) has CVSS UI:P = OAuth consent step required. Probe: the OAuth-app-creation Meteor method `addOAuthApp` returns "Method not found [404]" in 7.13.7, so creating an OAuth client isn't exposed under the expected API. Reproduction would need reverse-engineering the version-specific OAuth-app method AND scripting the authorization-code + consent flow. | NOT pursued further (disproportionate effort / fragile, Tomcat-OpenClaw-like); awaiting researcher decision (invest more vs consolidate at 3 pairs). | ~30m |
| 2026-11-07 | OpenClaw (CVE-2026-34503) | **Phase D gate check.** OpenClaw is a real TS/Node AI-agent gateway (GHSA-2pr2-hcv6-7gwv; fix commit 7a801cc451, released 2026.3.28). It needs a MODEL BACKEND to run: either a paid provider API key (Anthropic/OpenAI/Google) or a free local runtime (Ollama/LM Studio, GPU recommended); containers are "unhealthy" without one. | Researcher chose the Ollama path. Mechanism (fix commit 7a801cc451): vulnerable gateway responds success to remove-paired-device / revoke-device-token but never disconnects that device's open WS; fix adds context.disconnectClientsForDevice(deviceId). Gateway-level device-session bug, independent of the model. FEASIBILITY: heavy. Needs Node 24+, two 8-month-old versions (npm openclaw@2026.3.24 vuln / 2026.3.28 fixed), Ollama + small model for a healthy gateway, AND emulation of OpenClaw's undocumented device-client protocol (pairing -> device token -> gateway WS subscribe) reverse-engineered from device-pairing.js + companion/node client. Attempted the Ollama path. Blocker: OpenClaw's device-pairing is a large subsystem (~12 interdependent modules: access, identity, worker, lock, state.kernel, resolution, store, card-renderer, ...) with crypto identities, pairing generations and worker locks. Emulating a compatible device client (to pair, hold a token, and receive gateway broadcasts) is a major reverse-engineering project, not tractable in the 1.5-day box. STATUS: NOT REPRODUCED (repro path not tractable). Ground truth pre-registered (committed) but no experiment run; no Ollama download needed since the blocker is the device protocol, not the model. | ~1h research |
| 2026-11-07 | Tomcat 9.0.120/9.0.121 (C4) | minimal webapp used an app-level session attribute, not container-managed auth; Tomcat only closes WS on session-end for *authenticated* (getUserPrincipal != null) sockets, so BOTH versions leaked 10/10 (false "both vulnerable"). Caught by R1 (fixed version must differ). two webapp iterations tried. (1) app-level session attribute -> both versions leak 10/10 (not the CVE path). (2) container BASIC auth + security-constraint on /stream + env-generated realm + forced session (req.getSession(true) so a JSESSIONID binds the socket). STILL both 9.0.120 and 9.0.121 leak 10/10; subject socket never closed on logout in EITHER version; HTTP read after logout = 401 as expected. So no vulnerable/fixed difference is observable in this harness -> NOT a valid reproduction. Hypothesis: the security constraint is not being applied to the WS *upgrade* (a no-auth WS connect to /stream did not get a clean 401; it hung), so the socket is never an authenticated session Tomcat tracks for close. | NEXT: add server-side handshake logging (Configurator) to confirm getUserPrincipal()/HttpSession at upgrade; verify constraint vs WS upgrade; try FORM auth; inspect catalina logs. RESOLVED / **REPRODUCED** on resume. Diagnostic (handshake Configurator) showed BASIC auth bound the socket to a NEW session (not the one I controlled) and cookie-only was 401; switched to FORM (session) auth so the cookie-only WS handshake is authenticated FROM the session and bound to it, and the Configurator's getHttpSession() associates the socket. Result: 9.0.120 leaks 10/10 (socket open); 9.0.121 closes the socket at t+0.00s (0/10); control gets 10/10 both. Real pair #3. BASELINE CONTROL (no changeSessionId): BOTH versions close the socket (0/10), so the leak is isolated to (9.0.120 AND changeSessionId) = genuinely the CVE, not webapp wiring. | ~3.5h total |
| 2026-11-07 | Flagpost (GHSA-p679-w29c-326x) | advisory GHSA-p679-w29c-326x not verifiable (GitHub Advisories 404; OSV "no results"), and no released versions 1.7.0/1.7.1 found to run. | **DROPPED: advisory not verifiable, no released versions.** Not a real evaluated pair; not pursued. | — |

## Environment

- **Host OS:** Microsoft Windows 11 Home Single Language, build 26300.
- **CPU:** 13th Gen Intel Core i5-13420H (8 cores / 12 threads).
- **RAM:** 15.6 GB.
- **Docker:** Engine 29.7.2, Linux containers (WSL 2 backend). Docker Desktop's backend ran in the `docker-desktop` distro on WSL 2 (WSL version 3.0.5.0, kernel 6.18.58.1-1).
- **Python (tester):** 3.12.10 (`revobench/.venv`).
- **Key packages:** httpx 0.28.1, websockets 17.4, pydantic 2.14.3, fastapi 0.162.0,
  uvicorn 0.54.0, pytest 9.2.0 — full pinning in `requirements-lock.txt`.
- **Targets under test:** Mattermost Team Edition 10.11.17 vs 10.11.18; Apache Tomcat
  9.0.120-jdk17 vs 9.0.121-jdk17; Rocket.Chat 7.13.7 vs 7.13.8. Pinned image digests in
  `README.md` and `docs/ground_truth_real.json`. Lab app runs in-process (no container).
- **Dates of runs:**
  - 2026-11-07 — Mattermost main (`mm_main.jsonl`), Tomcat main (`tomcat_main.jsonl`),
    Rocket.Chat main (`rocketchat_main.jsonl`).
  - 2026-11-08 — Lab calibration main (`lab_main.jsonl`), WSHawk documentation review.
- **Network / proxy:** not recorded at the time of the runs. All targets ran locally (in-process lab server on localhost; Mattermost, Tomcat and Rocket.Chat in local Docker containers), so the network was used only to pull images and did not affect the measurements.
