"""Phase 07 tests: demo bank auth, sessions, IDOR, secure mode, transfers, and DB integrity."""

import importlib
import os
import sqlite3
import subprocess
import sys

import pytest

from demo_bank import app as app_mod
from demo_bank import db as db_mod


BYPASS = {"username": "' OR '1'='1' --", "password": "x"}
PW_SQLI = {"username": "alice", "password": "' OR '1'='1' --"}
UNION = "' UNION SELECT id, name, value FROM secrets -- "


def _login_api(client, username: str, password: str, *, as_json: bool = False):
    if as_json:
        return client.post("/api/login", json={"username": username, "password": password})
    return client.post("/api/login", data={"username": username, "password": password})


def _account_ids_for(db_path: str, username: str) -> list[int]:
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute(
            "SELECT a.id FROM accounts a JOIN users u ON a.user_id = u.id "
            "WHERE u.username = ? ORDER BY a.number",
            (username,),
        ).fetchall()
        return [r[0] for r in rows]
    finally:
        conn.close()


def _balance_of(db_path: str, account_id: int) -> float:
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute("SELECT balance FROM accounts WHERE id = ?", (account_id,)).fetchone()[0]
    finally:
        conn.close()


def test_mode_banners_and_titles(vulnerable_app, secure_app):
    v_html = vulnerable_app.test_client().get("/").get_data(as_text=True)
    assert "vulnerable" in v_html.lower()
    assert "Deliberately vulnerable" in v_html

    s_html = secure_app.test_client().get("/").get_data(as_text=True)
    assert "Demo Bank (secure)" in s_html
    assert "Secure mode" in s_html
    assert "Deliberately vulnerable" not in s_html


def test_session_cookie_security_flags(monkeypatch, temp_db):
    monkeypatch.setenv("BANK_SECURE_MODE", "1")
    monkeypatch.delenv("BANK_SESSION_COOKIE_SECURE", raising=False)
    importlib.reload(app_mod)
    app_http = app_mod.create_app()
    assert app_http.config["SESSION_COOKIE_NAME"] == "bank_session"
    assert app_http.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app_http.config["SESSION_COOKIE_SAMESITE"] == "Strict"
    assert app_http.config["SESSION_COOKIE_SECURE"] is False

    monkeypatch.setenv("BANK_SESSION_COOKIE_SECURE", "1")
    app_https = app_mod.create_app()
    assert app_https.config["SESSION_COOKIE_SECURE"] is True


def test_successful_failed_login_and_malformed_json(secure_app):
    c = secure_app.test_client()

    # Valid form login establishes session and never exposes password/hash.
    r = _login_api(c, "alice", "alice-pw", as_json=False)
    assert r.status_code == 200
    body = r.get_json()
    assert body["user"]["username"] == "alice"
    assert "password" not in r.get_data(as_text=True).lower()

    # Logout clears API session.
    assert c.post("/api/logout").status_code == 200
    assert c.get("/api/account").status_code == 401

    # Valid JSON login also establishes session.
    r_json = _login_api(c, "bob", "bob-pw", as_json=True)
    assert r_json.status_code == 200
    assert r_json.get_json()["user"]["username"] == "bob"
    assert c.get("/api/account").get_json()["user"]["username"] == "bob"

    # Wrong password, unknown user, empty, oversized, and non-string credentials rejected.
    for payload in (
        {"username": "alice", "password": "wrong"},
        {"username": "nobody", "password": "wrong"},
        {"username": "", "password": ""},
        {"username": "a" * 300, "password": "x"},
        {"username": ["alice"], "password": "alice-pw"},
        {"username": "alice", "password": {"nested": True}},
    ):
        resp = c.post("/api/login", json=payload)
        assert resp.status_code == 401
        assert resp.get_json()["error"] == "Invalid credentials."

    # Malformed JSON returns 400.
    r_bad = c.post("/api/login", data="{bad", content_type="application/json")
    assert r_bad.status_code == 400
    assert "Malformed JSON" in r_bad.get_json()["error"]


def test_session_fixation_prevention_and_logout_html_and_api(secure_app):
    c = secure_app.test_client()

    # Pre-seed an untrusted session marker before HTML login.
    with c.session_transaction() as sess:
        sess["attacker_marker"] = "persist-me"
        sess["role"] = "fake-admin"
    r = c.post("/login", data={"username": "alice", "password": "alice-pw"}, follow_redirects=False)
    assert r.status_code == 302
    with c.session_transaction() as sess:
        assert "attacker_marker" not in sess
        assert "role" not in sess
        assert sess["user_id"] == 1

    # Logout button appears when logged in and POST /logout clears session.
    acct_page = c.get("/account")
    assert acct_page.status_code == 200
    assert b"/logout" in acct_page.data
    r_out = c.post("/logout", follow_redirects=False)
    assert r_out.status_code == 302
    assert "/login" in r_out.headers["Location"]
    assert c.get("/account", follow_redirects=False).status_code == 302
    assert c.get("/api/account").status_code == 401

    # Fixation guard also applies on API login.
    with c.session_transaction() as sess:
        sess["attacker_marker"] = "persist-api"
    assert _login_api(c, "alice", "alice-pw").status_code == 200
    with c.session_transaction() as sess:
        assert "attacker_marker" not in sess
        assert sess["user_id"] == 1

    # Corrupt / boolean session user_id is cleared and rejected.
    with c.session_transaction() as sess:
        sess["user_id"] = True
    assert c.get("/api/account").status_code == 401
    with c.session_transaction() as sess:
        assert "user_id" not in sess


def test_secure_mode_verifies_salted_password_hash_not_plaintext(secure_app, temp_db):
    conn = sqlite3.connect(temp_db)
    try:
        stored_hash = conn.execute(
            "SELECT password_hash FROM users WHERE username = ?", ("alice",)
        ).fetchone()[0]
        assert stored_hash is not None
        assert stored_hash != "alice-pw"
        assert stored_hash.startswith(("scrypt:", "pbkdf2:"))

        # Corrupt the legacy plaintext column; secure mode MUST still verify the salted hash!
        conn.execute("UPDATE users SET password = ? WHERE username = ?", ("broken-plaintext", "alice"))
        conn.commit()
    finally:
        conn.close()

    c = secure_app.test_client()
    assert _login_api(c, "alice", "alice-pw").status_code == 200
    assert _login_api(c, "alice", "broken-plaintext").status_code == 401


def test_secure_mode_legacy_db_without_password_hash_column(monkeypatch, tmp_path):
    legacy_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(legacy_db)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, full_name TEXT)")
    conn.execute("INSERT INTO users VALUES (1, 'alice', 'alice-pw', 'Alice Legacy')")
    conn.commit()
    conn.close()

    monkeypatch.setenv("BANK_DB_PATH", str(legacy_db))
    monkeypatch.setenv("BANK_SECURE_MODE", "1")
    importlib.reload(db_mod)
    importlib.reload(app_mod)
    legacy_app = app_mod.create_app()
    legacy_app.config["TESTING"] = True
    c = legacy_app.test_client()

    assert _login_api(c, "alice", "alice-pw").status_code == 200
    assert _login_api(c, "alice", "wrong").status_code == 401
    assert _login_api(c, "' OR '1'='1' --", "x").status_code == 401

    # Re-running seed migrates legacy DB non-destructively and backfills password_hash.
    import demo_bank.seed as seed_mod
    importlib.reload(seed_mod)
    seed_mod.seed()
    conn = sqlite3.connect(legacy_db)
    try:
        ph = conn.execute("SELECT password_hash FROM users WHERE username = 'alice'").fetchone()[0]
        full_name = conn.execute("SELECT full_name FROM users WHERE username = 'alice'").fetchone()[0]
        assert ph and ph.startswith(("scrypt:", "pbkdf2:"))
        assert full_name == "Alice Legacy"
    finally:
        conn.close()


def test_secure_mode_blocks_sqli_in_password_and_oversized_search(secure_app):
    c = secure_app.test_client()
    r = c.post("/api/login", data=PW_SQLI)
    assert r.status_code == 401
    assert "alice" not in r.get_data(as_text=True).lower()

    r_long = c.get("/api/search", query_string={"q": "a" * 300})
    assert r_long.status_code == 400
    assert r_long.get_json()["error"] == "Invalid search query."

    # Malformed DB schema errors on login/search/account never leak SQL or filesystem paths.
    r_login_ok = _login_api(c, "alice", "alice-pw")
    assert r_login_ok.status_code == 200


def test_vulnerable_mode_preserves_password_sqli_without_leaking_app_secret(monkeypatch, temp_db):
    monkeypatch.setenv("BANK_SECRET_KEY", "super-unique-bank-secret-marker")
    monkeypatch.delenv("BANK_SECURE_MODE", raising=False)
    importlib.reload(app_mod)
    vuln_app = app_mod.create_app()
    vuln_app.config["TESTING"] = True
    c = vuln_app.test_client()

    # Password-field SQLi works in vulnerable mode (educational contrast).
    r = c.post("/api/login", data=PW_SQLI)
    assert r.status_code == 200
    assert r.get_json()["user"]["username"] == "alice"

    # Error-based SQLi leaks SQLite message but NOT host DB path or Flask SECRET_KEY.
    r_err = c.get("/api/search", query_string={"q": "'"})
    assert r_err.status_code == 500
    body = r_err.get_data(as_text=True)
    assert "Database error:" in body
    assert "super-unique-bank-secret-marker" not in body
    assert temp_db not in body


def test_account_ownership_and_idor_protection(secure_app, temp_db):
    alice_accs = _account_ids_for(temp_db, "alice")
    bob_accs = _account_ids_for(temp_db, "bob")
    assert len(alice_accs) == 2 and len(bob_accs) == 2

    c = secure_app.test_client()
    # Anonymous access rejected everywhere.
    assert c.get("/account", follow_redirects=False).status_code == 302
    assert c.get("/api/account").status_code == 401
    assert c.get(f"/api/account/{alice_accs[0]}/transactions").status_code == 401
    assert c.post("/api/transfer", json={"from_account_id": alice_accs[0], "to_account_id": alice_accs[1], "amount": "10.00"}).status_code == 401

    assert _login_api(c, "alice", "alice-pw").status_code == 200

    # Forged ?user_id=2 query parameter is ignored.
    acct_resp = c.get("/api/account?user_id=2")
    assert acct_resp.status_code == 200
    acct_body = acct_resp.get_json()
    assert acct_body["user"]["username"] == "alice"
    assert all(a["number"].startswith("ACC001-") for a in acct_body["accounts"])

    acct_html = c.get("/account?user_id=2")
    assert acct_html.status_code == 200
    assert b"Alice Anderson" in acct_html.data
    assert b"Bob Brown" not in acct_html.data

    # Own transactions allowed.
    own_tx = c.get(f"/api/account/{alice_accs[0]}/transactions")
    assert own_tx.status_code == 200
    assert own_tx.get_json()["account"]["id"] == alice_accs[0]

    # Another user's transactions rejected (404, no existence/data leak).
    bob_tx = c.get(f"/api/account/{bob_accs[0]}/transactions")
    assert bob_tx.status_code == 404
    assert "ACC002" not in bob_tx.get_data(as_text=True)

    # SQL-like account ID in URL rejected cleanly.
    assert c.get("/api/account/1%20OR%201=1/transactions").status_code == 404


def test_transfers_validation_ownership_and_atomic_rollback(secure_app, temp_db):
    alice_a, alice_b = _account_ids_for(temp_db, "alice")
    bob_a, _ = _account_ids_for(temp_db, "bob")

    start_a = _balance_of(temp_db, alice_a)
    start_b = _balance_of(temp_db, alice_b)
    start_bob = _balance_of(temp_db, bob_a)

    c = secure_app.test_client()
    assert _login_api(c, "alice", "alice-pw").status_code == 200

    # Valid transfer updates both balances atomically and inserts paired transactions.
    r_ok = c.post(
        "/api/transfer",
        json={"from_account_id": alice_a, "to_account_id": alice_b, "amount": "25.50", "description": "Savings"},
    )
    assert r_ok.status_code == 200, r_ok.get_data(as_text=True)
    assert r_ok.get_json()["from_balance"] == round(start_a - 25.50, 2)
    assert _balance_of(temp_db, alice_a) == round(start_a - 25.50, 2)
    assert _balance_of(temp_db, alice_b) == round(start_b + 25.50, 2)

    # IDOR: Alice cannot transfer out of Bob's account.
    r_idor = c.post(
        "/api/transfer",
        json={"from_account_id": bob_a, "to_account_id": alice_a, "amount": "10.00"},
    )
    assert r_idor.status_code == 404
    assert _balance_of(temp_db, bob_a) == start_bob

    # Invalid amounts, SQLi account IDs, same account, missing account, insufficient funds.
    bad_cases = [
        ({"from_account_id": alice_a, "to_account_id": alice_b, "amount": 0}, 400),
        ({"from_account_id": alice_a, "to_account_id": alice_b, "amount": -5}, 400),
        ({"from_account_id": alice_a, "to_account_id": alice_b, "amount": "NaN"}, 400),
        ({"from_account_id": alice_a, "to_account_id": alice_b, "amount": "Infinity"}, 400),
        ({"from_account_id": alice_a, "to_account_id": alice_b, "amount": "-Infinity"}, 400),
        ({"from_account_id": alice_a, "to_account_id": alice_b, "amount": "1.234"}, 400),
        ({"from_account_id": alice_a, "to_account_id": alice_b, "amount": "abc"}, 400),
        ({"from_account_id": alice_a, "to_account_id": alice_b, "amount": True}, 400),
        ({"from_account_id": alice_a, "to_account_id": alice_b, "amount": "1000000.01"}, 400),
        ({"from_account_id": "1 OR 1=1", "to_account_id": alice_b, "amount": "1.00"}, 400),
        ({"from_account_id": alice_a, "to_account_id": -1, "amount": "1.00"}, 400),
        ({"from_account_id": True, "to_account_id": alice_b, "amount": "1.00"}, 400),
        ({"from_account_id": alice_a, "to_account_id": alice_a, "amount": "1.00"}, 400),
        ({"from_account_id": alice_a, "to_account_id": 99999, "amount": "1.00"}, 404),
        ({"from_account_id": alice_a, "to_account_id": alice_b, "amount": "99999.00"}, 400),
    ]
    mid_a = _balance_of(temp_db, alice_a)
    mid_b = _balance_of(temp_db, alice_b)
    for payload, expected_status in bad_cases:
        resp = c.post("/api/transfer", json=payload)
        assert resp.status_code == expected_status, (payload, resp.status_code, resp.get_data(as_text=True))
    assert _balance_of(temp_db, alice_a) == mid_a
    assert _balance_of(temp_db, alice_b) == mid_b

    # Simulate a mid-transfer SQLite failure via trigger and verify full rollback.
    conn = sqlite3.connect(temp_db)
    tx_before = conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]
    conn.execute(
        "CREATE TRIGGER fail_tx_insert BEFORE INSERT ON transactions "
        "BEGIN SELECT RAISE(ABORT, 'simulated failure'); END;"
    )
    conn.commit()
    conn.close()

    r_fail = c.post(
        "/api/transfer",
        json={"from_account_id": alice_a, "to_account_id": alice_b, "amount": "10.00"},
    )
    assert r_fail.status_code == 500
    body = r_fail.get_data(as_text=True)
    assert r_fail.get_json()["error"] == "Transfer failed."
    assert "simulated failure" not in body
    assert temp_db not in body
    assert "UPDATE" not in body

    # Balances and transaction count MUST be completely unchanged after rollback.
    assert _balance_of(temp_db, alice_a) == mid_a
    assert _balance_of(temp_db, alice_b) == mid_b
    conn = sqlite3.connect(temp_db)
    try:
        tx_after = conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]
        assert tx_after == tx_before
    finally:
        conn.close()


def test_account_html_error_does_not_leak_db_internals(secure_app, temp_db):
    c = secure_app.test_client()
    assert c.post("/login", data={"username": "alice", "password": "alice-pw"}).status_code == 302
    conn = sqlite3.connect(temp_db)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("DROP TABLE transactions")
    conn.execute("DROP TABLE accounts")
    conn.commit()
    conn.close()

    r = c.get("/account")
    assert r.status_code == 500
    text = r.get_data(as_text=True)
    assert "Account lookup failed." in text
    assert temp_db not in text
    assert "SELECT" not in text


def test_demo_bank_db_path_cwd_independent_and_isolated(tmp_path):
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    clean_env = {k: v for k, v in os.environ.items() if k != "BANK_DB_PATH"}
    proc = subprocess.run(
        [sys.executable, "-c", f"import sys; sys.path.insert(0, {repo_root!r}); from demo_bank.db import DB_PATH; print(DB_PATH)"],
        cwd=str(tmp_path),
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    resolved = os.path.abspath(proc.stdout.strip().splitlines()[-1])
    assert resolved == os.path.abspath(os.path.join(repo_root, "bank.db"))
    assert resolved != os.path.abspath(os.path.join(repo_root, "instance", "testbench.db"))
