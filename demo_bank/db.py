"""SQLite connection helper for the demo bank."""

import os
import sqlite3

DB_PATH = os.environ.get("BANK_DB_PATH", "bank.db")


def get_conn() -> sqlite3.Connection:
    """Open a connection with row access by column name."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn