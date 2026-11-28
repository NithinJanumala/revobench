# revobench

revobench is a security research project that checks whether web applications
really stop sending data to a user after that user's permission has been revoked.
It will test this over both plain HTTP requests and long-lived WebSocket
connections, where revocation bugs are easy to miss.

## Setup (Python 3.11 or 3.12)

### Windows (PowerShell)

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements-lock.txt
pip install -e . --no-deps
pytest
```

### Linux / macOS

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements-lock.txt
pip install -e . --no-deps
pytest
```

## Experiment data

Evidence files (`experiments/data/*.jsonl`) are git-ignored while experimenting.
Final datasets are force-added when a run is frozen (`git add -f experiments/data/<file>.jsonl`).

---

## Reproduce the results

Every number in the result tables and plots is produced by a script in `experiments/` from the
on-disk `experiments/data/*.jsonl` evidence. The evidence is committed, so you can **re-derive
every result offline** without any Docker container by re-running the analyzers (`analyze_*`,
`compare.py`, `make_cost_table.py`, `make_plots.py`). Re-running the live experiments against
the lab (in-process) and the three Dockerized targets requires the environment below.

### Hardware we used

- CPU: 13th Gen Intel Core i5-13420H (8 cores / 12 threads)
- RAM: 16 GB
- OS: Windows 11 Home (build 26300), Docker Desktop with the WSL 2 backend, Linux containers
- Python: 3.12.10 (local `.venv`)
- Docker engine: 29.7.2 (at run time; capture again with `docker info` before you start)

### Pinned image digests (official open-source images)

Verify with `docker buildx imagetools inspect <image>:<tag>` before you pull.

| image | tag | digest |
|---|---|---|
| `mattermost/mattermost-team-edition` | `10.11.17` (vulnerable) | `sha256:2ff84ba4e6022cb1e0c31e369e35e50c1d2cb8b23a82e9eb74c7e7b7dd6a41f3` |
| `mattermost/mattermost-team-edition` | `10.11.18` (fixed) | `sha256:92b9d05a5b08063f066413217ab6d5772c4d070d29efdc3932f0ec92121c4798` |
| `rocketchat/rocket.chat` | `7.13.7` (vulnerable) | `sha256:81c4082db525b432046325b23984e15bfe41574bd553c80e792262f8114704f3` |
| `rocketchat/rocket.chat` | `7.13.8` (fixed) | `sha256:fd1f70bb3b067ccb7d4bc170feaf5651f620f14feb34dce84e897ae4aa46159e` |
| `tomcat` | `9.0.120-jdk17` (vulnerable) | `sha256:9b52503f863da58146f489862f55b3cdb31297e33a104a61e1edf5bc0e82b148` |
| `tomcat` | `9.0.121-jdk17` (fixed) | `sha256:a6e0b8c66aed9e9b511edc1064bf7150c7ba582b04e3e110be7bb32e3c725864` |
| `mongo` | `6.0` (Rocket.Chat backing store) | — tag only (backing store, not under test) |
| `postgres` | `15` (Mattermost backing store) | — tag only (backing store, not under test) |

### A. Lab calibration (no Docker; in-process uvicorn)

```powershell
powercfg /change standby-timeout-ac 0
.venv\Scripts\python.exe experiments\run_lab.py --repeats 10 --out experiments\data\lab_main.jsonl
.venv\Scripts\python.exe experiments\analyze_lab.py --in experiments\data\lab_main.jsonl
powercfg /change standby-timeout-ac 30
```

- 240 runs (4 ws_modes × 3 policies × 2 triggers × 10). **Expected runtime: ~55 min.**
- Output: `experiments/data/lab_main.jsonl(+.meta.jsonl)`, `experiments/results/lab_table.md`.

### B. Mattermost (CVE-2026-9162)

```powershell
# Set three throwaway lab passwords (any strings with a letter and digit)
$env:REVOBENCH_PW_ADMIN1 = "<pick-one>"
$env:REVOBENCH_PW_RAHUL  = "<pick-one>"
$env:REVOBENCH_PW_ANITA  = "<pick-one>"

# One-time: seed both versions (wipes any leftover data)
cd experiments\manual\mattermost
docker compose -p mm17 down -v; docker compose -p mm18 down -v
function Wait-MM { while ($true) { try { if ((Invoke-WebRequest -UseBasicParsing http://localhost:8065/api/v4/system/ping -TimeoutSec 2).StatusCode -eq 200) { break } } catch {}; Start-Sleep 3 } }
$env:MM_VERSION="10.11.18"; docker compose -p mm18 up -d; Wait-MM; powershell -NoProfile -ExecutionPolicy Bypass -File .\setup.ps1 -Project mm18; docker compose -p mm18 stop
$env:MM_VERSION="10.11.17"; docker compose -p mm17 up -d; Wait-MM; powershell -NoProfile -ExecutionPolicy Bypass -File .\setup.ps1 -Project mm17; docker compose -p mm17 stop
cd ..\..\..

# Run the experiment (toggles versions internally; keeps-awake not needed)
.venv\Scripts\python.exe experiments\run_mattermost.py --repeats 10 --out experiments\data\mm_main.jsonl
.venv\Scripts\python.exe experiments\analyze_mattermost.py --in experiments\data\mm_main.jsonl
```

- 40 runs, 2 triggers × 2 versions × 10. **Expected runtime: ~30 min.**
- Output: `mm_main.jsonl(+.meta.jsonl)`, `experiments/results/mattermost_table.md`.

### C. Tomcat (CVE-2026-73180)

```powershell
# Three distinct realm users for subject/control/admin (redaction needs them distinct)
$env:REVOBENCH_PW_RAHUL = "<pick-one>"
$env:REVOBENCH_PW_ANITA = "<pick-one>"
$env:REVOBENCH_PW_PRIYA = "<pick-one>"

.venv\Scripts\python.exe experiments\run_tomcat.py --repeats 10 --out experiments\data\tomcat_main.jsonl
.venv\Scripts\python.exe experiments\analyze_tomcat.py --in experiments\data\tomcat_main.jsonl
```

- 20 runs, 2 versions × 10 (the runner builds + toggles both images). **Expected runtime: ~10 min.**
- Output: `tomcat_main.jsonl(+.meta.jsonl)`, `experiments/results/tomcat_table.md`.

### D. Rocket.Chat (CVE-2026-45757)

```powershell
$env:REVOBENCH_PW_RC_ADMIN   = "<pick-one>"
$env:REVOBENCH_PW_RC_CONTROL = "<pick-one>"
$env:REVOBENCH_PW_RC_SUBJECT = "<pick-one>"

.venv\Scripts\python.exe experiments\run_rocketchat.py --repeats 10 --out experiments\data\rocketchat_main.jsonl
.venv\Scripts\python.exe experiments\analyze_rocketchat.py --in experiments\data\rocketchat_main.jsonl
```

- 20 runs, 2 versions × 10 (runner toggles). **Expected runtime: ~10 min.**
- Output: `rocketchat_main.jsonl(+.meta.jsonl)`, `experiments/results/rocketchat_table.md`.

### E. Baselines, ablations, cost table, and plots (no Docker; evidence only)

```powershell
.venv\Scripts\python.exe experiments\compare.py              # -> experiments/results/comparison_table.md
.venv\Scripts\python.exe experiments\make_cost_table.py      # -> experiments/results/cost_table.md
.venv\Scripts\python.exe -m pip install matplotlib           # one-time (optional-dependencies [plots])
.venv\Scripts\python.exe experiments\make_plots.py           # -> experiments/results/plots/*.png + .csv
```

### Tearing down

```powershell
# Stop and remove containers + volumes (deletes seeded data)
cd experiments\manual\mattermost; docker compose -p mm17 down -v; docker compose -p mm18 down -v; cd ..\..\..
cd experiments\manual\tomcat;     docker compose -p tc120 down -v; docker compose -p tc121 down -v; cd ..\..\..
cd experiments\manual\rocketchat; docker compose -p rc7137 down -v; docker compose -p rc7138 down -v; cd ..\..\..
```

### Notes and caveats

- All passwords come from `REVOBENCH_PW_*` environment variables — never from argv, never
  committed. The lab app's own passwords are `pass-<username>` baked into the seed.
- All timing uses `time.perf_counter_ns()` because on Windows `time.monotonic_ns()` is backed
  by `GetTickCount64()` (~15.6 ms resolution). Readings are only comparable on the same machine.
- Every runner records `StartedAt` (Docker) or pid+alive (lab) before and after each run and
  marks a run `valid: false` on restart. Analyzers drop invalid runs before reporting counts.
- The reproduction effort log in `docs/notes.md` lists every environment / protocol obstacle
  we hit the first time (first-run warmup, Bitnami's MongoDB image removal, Rocket.Chat's REST
  rate limiter, Tomcat FORM-auth handshake binding, etc.) with the fix used.
