"""Create synthetic data for the demo bank. Never use real data here."""

import os
import sqlite3

from werkzeug.security import generate_password_hash

from .db import DB_PATH, get_conn

# OWASP-aligned memory-hard scrypt cost (unique random salt per user).
PASSWORD_HASH_METHOD = "scrypt:16384:8:1"

CUSTOMERS = [
    ("alice", "alice-pw", "Alice Anderson"),
    ("bob", "bob-pw", "Bob Brown"),
    ("carol", "carol-pw", "Carol Clark"),
    ("dave", "dave-pw", "Dave Davis"),
    ("erin", "erin-pw", "Erin Evans"),
    ("frank", "frank-pw", "Frank Foster"),
    ("grace", "grace-pw", "Grace Green"),
    ("heidi", "heidi-pw", "Heidi Hall"),
    ("ivan", "ivan-pw", "Ivan Iverson"),
    ("judy", "judy-pw", "Judy Jones"),
]

DESCRIPTIONS = [
    "Grocery shopping",
    "Electricity bill",
    "Restaurant dinner",
    "Train ticket",
    "Book purchase",
    "Coffee at Union Station",
    "Gym membership",
    "Charity donation",
    "Online course",
    "Mobile phone bill",
]


def seed() -> None:
    """Idempotently create the schema and insert synthetic rows without destroying existing data."""
    conn: sqlite3.Connection = get_conn()
    try:
        cur = conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                password_hash TEXT,
                full_name TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                number TEXT UNIQUE NOT NULL,
                balance REAL NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY,
                account_id INTEGER NOT NULL,
                amount REAL NOT NULL,
                description TEXT NOT NULL,
                FOREIGN KEY(account_id) REFERENCES accounts(id)
            );
            CREATE TABLE IF NOT EXISTS secrets (
                id INTEGER PRIMARY KEY,
                name TEXT UNIQUE NOT NULL,
                value TEXT NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS ux_accounts_number ON accounts(number);
            CREATE UNIQUE INDEX IF NOT EXISTS ux_secrets_name ON secrets(name);
            CREATE INDEX IF NOT EXISTS ix_accounts_user_id ON accounts(user_id);
            CREATE INDEX IF NOT EXISTS ix_transactions_account_id ON transactions(account_id);
            """
        )

        # Non-destructive additive migration for existing demo bank DBs lacking password_hash.
        user_cols = {row["name"] for row in cur.execute("PRAGMA table_info(users)").fetchall()}
        if "password_hash" not in user_cols:
            cur.execute("ALTER TABLE users ADD COLUMN password_hash TEXT")

        # Ensure synthetic customers and their two accounts exist without duplication.
        account_ids: list[int] = []
        for i, (u, p, name) in enumerate(CUSTOMERS, start=1):
            user_row = cur.execute(
                "SELECT id FROM users WHERE username = ?", (u,)
            ).fetchone()
            if user_row is None:
                cur.execute(
                    "INSERT OR IGNORE INTO users (id, username, password, password_hash, full_name) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (i, u, p, generate_password_hash(p, method=PASSWORD_HASH_METHOD), name),
                )
                user_row = cur.execute(
                    "SELECT id FROM users WHERE username = ?", (u,)
                ).fetchone()
            uid = user_row["id"]
            for suffix, balance in (("A", 1000.0 + i * 10), ("B", 500.0 + i * 5)):
                acc_num = f"ACC{i:03d}-{suffix}"
                cur.execute(
                    "INSERT OR IGNORE INTO accounts (user_id, number, balance) VALUES (?, ?, ?)",
                    (uid, acc_num, balance),
                )
                acc_row = cur.execute(
                    "SELECT id FROM accounts WHERE number = ?", (acc_num,)
                ).fetchone()
                account_ids.append(acc_row["id"])

        # Backfill salted password hashes for pre-existing users without modifying passwords.
        missing_hashes = cur.execute(
            "SELECT id, password FROM users WHERE password_hash IS NULL"
        ).fetchall()
        for row in missing_hashes:
            cur.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (generate_password_hash(row["password"], method=PASSWORD_HASH_METHOD), row["id"]),
            )

        # Seed the 100 synthetic transactions only when the table is empty (repeatable seed).
        tx_count = cur.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]
        if tx_count == 0 and account_ids:
            for i in range(100):
                account_id = account_ids[i % len(account_ids)]
                cur.execute(
                    "INSERT INTO transactions (account_id, amount, description) VALUES (?, ?, ?)",
                    (account_id, -(i + 1) * 1.25, DESCRIPTIONS[i % len(DESCRIPTIONS)]),
                )

        cur.execute(
            "INSERT OR IGNORE INTO secrets (name, value) VALUES (?, ?)",
            ("flag", "DV{demo_secret_value}"),
        )
        cur.execute(
            "INSERT OR IGNORE INTO secrets (name, value) VALUES (?, ?)",
            ("api_key", "demo-api-key-do-not-use"),
        )

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    print(f"Seeded demo bank at {DB_PATH}")


if __name__ == "__main__":
    seed()