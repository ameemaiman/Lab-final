"""SQLite connection helper for the demo bank."""

import os
import sqlite3

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _resolve_db_path(raw: str | None) -> str:
    """Resolve BANK_DB_PATH relative to the repository root when not absolute."""
    path = raw or "bank.db"
    if os.path.isabs(path):
        return os.path.abspath(path)
    return os.path.abspath(os.path.join(_REPO_ROOT, path))


DB_PATH = _resolve_db_path(os.environ.get("BANK_DB_PATH"))


def get_conn() -> sqlite3.Connection:
    """Open a SQLite connection with FK enforcement and busy timeout."""
    parent = os.path.dirname(os.path.abspath(DB_PATH))
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn