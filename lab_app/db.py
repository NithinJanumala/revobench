"""SQLite storage for the lab app (standard library only)."""

import hashlib
import hmac
import secrets
import sqlite3

ITERATIONS = 100_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    is_admin      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
    token      TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    revoked    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS projects (
    id       TEXT PRIMARY KEY,
    name     TEXT NOT NULL,
    document TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS memberships (
    user_id    INTEGER NOT NULL REFERENCES users(id),
    project_id TEXT NOT NULL REFERENCES projects(id),
    PRIMARY KEY (user_id, project_id)
);
CREATE TABLE IF NOT EXISTS revocation_events (
    op_id             TEXT PRIMARY KEY,
    kind              TEXT NOT NULL,
    user_id           INTEGER NOT NULL REFERENCES users(id),
    project_id        TEXT NULL REFERENCES projects(id),
    committed_mono_ns INTEGER NOT NULL
);
"""

# (username, is_admin). Lab-only password for each is "pass-<username>".
SEED_USERS = [("priya", 1), ("rahul", 0), ("anita", 0), ("outsider", 0)]
SEED_MEMBERS = ["rahul", "anita"]  # members of project X


def hash_password(password: str) -> str:
    """Return 'salt_hex$hash_hex' using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return f"{salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    salt_hex, digest_hex = stored.split("$")
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), ITERATIONS)
    # compare_digest takes the same time whether or not the values match (no timing leak).
    return hmac.compare_digest(digest.hex(), digest_hex)


def connect(path: str) -> sqlite3.Connection:
    # check_same_thread=False: FastAPI may hand one request's connection between worker
    # threads. Safe here because each connection is used by only one request at a time.
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row  # rows behave like dicts: row["username"]
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def session_user(conn: sqlite3.Connection, token: str) -> sqlite3.Row | None:
    """User row for a valid, non-revoked session token, else None."""
    return conn.execute(
        "SELECT u.id, u.username, u.is_admin FROM sessions s "
        "JOIN users u ON u.id = s.user_id "
        "WHERE s.token = ? AND s.revoked = 0",
        (token,),
    ).fetchone()


def is_member(conn: sqlite3.Connection, user_id: int, project_id: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM memberships WHERE user_id = ? AND project_id = ?",
        (user_id, project_id),
    ).fetchone()
    return row is not None


def init_db(path: str) -> None:
    """Create tables and seed lab data. Safe to call again: seeds only an empty DB."""
    with connect(path) as conn:
        conn.executescript(SCHEMA)
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0:
            return
        for username, is_admin in SEED_USERS:
            conn.execute(
                "INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, ?)",
                (username, hash_password(f"pass-{username}"), is_admin),
            )
        conn.execute(
            "INSERT INTO projects (id, name, document) VALUES (?, ?, ?)",
            ("X", "Project X", "Project X confidential plan v1"),
        )
        for username in SEED_MEMBERS:
            conn.execute(
                "INSERT INTO memberships (user_id, project_id) "
                "SELECT id, 'X' FROM users WHERE username = ?",
                (username,),
            )
    conn.close()
