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
Final datasets will be committed with the paper (`git add -f experiments/data/<file>.jsonl`).
