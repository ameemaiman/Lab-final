"""Create synthetic data for the demo bank. Never use real data here."""

import os
import sqlite3

from .db import DB_PATH, get_conn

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
    """(Re)create the schema and fill it with synthetic rows."""
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn: sqlite3.Connection = get_conn()
    cur = conn.cursor()

    cur.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            full_name TEXT NOT NULL
        );
        CREATE TABLE accounts (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            number TEXT NOT NULL,
            balance REAL NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE transactions (
            id INTEGER PRIMARY KEY,
            account_id INTEGER NOT NULL,
            amount REAL NOT NULL,
            description TEXT NOT NULL,
            FOREIGN KEY(account_id) REFERENCES accounts(id)
        );
        CREATE TABLE secrets (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            value TEXT NOT NULL
        );
        """
    )

    for i, (u, p, name) in enumerate(CUSTOMERS, start=1):
        cur.execute(
            "INSERT INTO users (id, username, password, full_name) VALUES (?, ?, ?, ?)",
            (i, u, p, name),
        )
        # Two accounts per customer.
        cur.execute(
            "INSERT INTO accounts (user_id, number, balance) VALUES (?, ?, ?)",
            (i, f"ACC{i:03d}-A", 1000.0 + i * 10),
        )
        cur.execute(
            "INSERT INTO accounts (user_id, number, balance) VALUES (?, ?, ?)",
            (i, f"ACC{i:03d}-B", 500.0 + i * 5),
        )

    # 100 transactions spread across the accounts.
    for i in range(100):
        account_id = (i % 20) + 1  # account ids 1..20
        cur.execute(
            "INSERT INTO transactions (account_id, amount, description) VALUES (?, ?, ?)",
            (account_id, -(i + 1) * 1.25, DESCRIPTIONS[i % len(DESCRIPTIONS)]),
        )

    cur.execute(
        "INSERT INTO secrets (name, value) VALUES (?, ?)",
        ("flag", "DV{demo_secret_value}"),
    )
    cur.execute(
        "INSERT INTO secrets (name, value) VALUES (?, ?)",
        ("api_key", "demo-api-key-do-not-use"),
    )

    conn.commit()
    conn.close()
    print(f"Seeded demo bank at {DB_PATH}")


if __name__ == "__main__":
    seed()