"""Run the lab app as a real server, configured by environment variables.

    REVOBENCH_DB            SQLite file (default lab.db)
    REVOBENCH_WS_MODE       secure | vuln_subscribe_only | vuln_stale_cache | vuln_ignore_logout
    REVOBENCH_CACHE_TTL_MS  cache TTL for vuln_stale_cache (default 3000)

Usage:  uvicorn lab_app.serve:app --port 8000
"""

import os

from lab_app.faults import DEFAULT_CACHE_TTL_MS
from lab_app.main import create_app

app = create_app(
    os.environ.get("REVOBENCH_DB", "lab.db"),
    ws_mode=os.environ.get("REVOBENCH_WS_MODE", "secure"),
    cache_ttl_ms=int(os.environ.get("REVOBENCH_CACHE_TTL_MS", DEFAULT_CACHE_TTL_MS)),
)
