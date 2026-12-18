

"""Deliberately vulnerable demo bank web app. Local use only.

Two modes:
  * default (vulnerable): builds SQL by string formatting and shows DB errors
  * BANK_SECURE_MODE=1: parameterised queries, salted password hash checks, generic errors
"""

from decimal import Decimal, InvalidOperation
import hmac
import os
import sqlite3

from flask import Flask, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .db import DB_PATH, get_conn
from .seed import PASSWORD_HASH_METHOD, seed


HOST = "127.0.0.1"
PORT = 5001

VULNERABLE_BANNER = "Deliberately vulnerable demo app. Local use only. Synthetic data."
SECURE_BANNER = "Secure mode (parameterised queries, hashed password checks). Local use only. Synthetic data."
MAX_CREDENTIAL_LENGTH = 256
MAX_SEARCH_LENGTH = 256
MAX_TRANSFER_AMOUNT = Decimal("1000000.00")
MAX_DESCRIPTION_LENGTH = 120

# Precomputed dummy hash to equalize unknown-user verification timing in secure mode.
_DUMMY_PASSWORD_HASH = generate_password_hash(
    "demo-bank-dummy-timing-guard-value", method=PASSWORD_HASH_METHOD
)


def _read_request_data() -> tuple[dict | None, str | None]:
    """Read request parameters from JSON object or form body safely."""
    if request.is_json:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return None, "Malformed JSON payload."
        return payload, None
    return request.form.to_dict(flat=True), None


def _parse_positive_int(raw_value) -> int | None:
    """Parse a strict positive integer ID, rejecting booleans, floats, and SQL-like strings."""
    if isinstance(raw_value, bool) or raw_value is None:
        return None
    if isinstance(raw_value, int):
        return raw_value if raw_value > 0 else None
    if isinstance(raw_value, str):
        text = raw_value.strip()
        if not text or not text.isdigit():
            return None
        val = int(text)
        return val if val > 0 else None
    return None


def _parse_transfer_amount(raw_value) -> Decimal | None:
    """Parse a finite positive monetary amount with at most 2 decimal places."""
    if isinstance(raw_value, bool) or raw_value is None:
        return None
    text = str(raw_value).strip()
    if not text:
        return None
    try:
        amount = Decimal(text)
    except InvalidOperation:
        return None
    if not amount.is_finite() or amount <= 0 or amount > MAX_TRANSFER_AMOUNT:
        return None
    if amount != amount.quantize(Decimal("0.01")):
        return None
    return amount.quantize(Decimal("0.01"))


def create_app() -> Flask:
    """Build the demo bank app."""
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get("BANK_SECRET_KEY", "demo-bank-not-secret")
    # Distinct cookie name so demo_bank on 127.0.0.1:5001 does not overwrite testbench's session cookie on :5000.
    app.config["SESSION_COOKIE_NAME"] = "bank_session"
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Strict"
    app.config["SESSION_COOKIE_SECURE"] = os.environ.get("BANK_SESSION_COOKIE_SECURE") == "1"
    app.config["SECURE_MODE"] = os.environ.get("BANK_SECURE_MODE") == "1"

    def active_banner() -> str:
        return SECURE_BANNER if app.config["SECURE_MODE"] else VULNERABLE_BANNER

    @app.context_processor
    def _inject_mode():
        return {"secure_mode": app.config["SECURE_MODE"], "banner": active_banner()}

    @app.errorhandler(500)
    def _handle_500(_exc):
        if request.path.startswith("/api/"):
            return {"error": "Internal server error."}, 500
        return render_template("index.html", banner=active_banner()), 500

    @app.before_request
    def _guard_host():
        """Refuse to serve if bound to anything but localhost (checked in run.py)."""
        return None

    @app.teardown_appcontext
    def _close_conn(_exc):
        conn = g.pop("_conn", None)
        if conn is not None:
            conn.close()

    def conn() -> sqlite3.Connection:
        if "_conn" not in g:
            g._conn = get_conn()
        return g._conn

    def current_user():
        uid = session.get("user_id")
        if not isinstance(uid, int) or isinstance(uid, bool) or uid <= 0:
            if uid is not None:
                session.clear()
            return None
        try:
            return conn().execute(
                "SELECT id, username, full_name FROM users WHERE id = ?", (uid,)
            ).fetchone()
        except sqlite3.Error:
            return None

    @app.get("/")
    def index():
        return render_template("index.html", banner=active_banner())

    # ---------- login / logout ----------
    @app.post("/login")
    def login_html():
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        row, err = _lookup_user(conn(), u, p, app.config["SECURE_MODE"])
        if err:
            return render_template("login.html", error=err, banner=active_banner()), 500
        if row is None:
            return render_template("login.html", error="Invalid credentials.", banner=active_banner()), 401
        session.clear()
        session["user_id"] = int(row["id"])
        return redirect(url_for("account_html"))

    @app.post("/api/login")
    def login_api():
        data, data_err = _read_request_data()
        if data_err or data is None:
            return {"error": data_err or "Invalid request."}, 400
        u = data.get("username", "")
        p = data.get("password", "")
        row, err = _lookup_user(conn(), u, p, app.config["SECURE_MODE"])
        if err:
            return {"error": err}, 500
        if row is None:
            return {"error": "Invalid credentials."}, 401
        session.clear()
        session["user_id"] = int(row["id"])
        return {
            "user": {"id": row["id"], "username": row["username"], "full_name": row["full_name"]}
        }

    @app.get("/login")
    def login_form():
        return render_template("login.html", error=None, banner=active_banner())

    @app.post("/logout")
    def logout_html():
        session.clear()
        return redirect(url_for("login_form"))

    @app.post("/api/logout")
    def logout_api():
        session.clear()
        return {"ok": True}, 200

    # ---------- search ----------
    @app.get("/search")
    def search_html():
        q = request.args.get("q", "")
        rows, err = _search(conn(), q, app.config["SECURE_MODE"])
        return render_template("search.html", q=q, rows=rows, error=err, banner=active_banner())

    @app.get("/api/search")
    def search_api():
        q = request.args.get("q", "")
        rows, err = _search(conn(), q, app.config["SECURE_MODE"])
        if err:
            status = 400 if err == "Invalid search query." else 500
            return {"error": err}, status
        return {"rows": [dict(r) for r in rows]}

    # ---------- account / transactions / transfer ----------
    @app.get("/account")
    def account_html():
        user = current_user()
        if user is None:
            return redirect(url_for("login_form"))
        try:
            rows = conn().execute(
                "SELECT number, balance FROM accounts WHERE user_id = ?", (user["id"],)
            ).fetchall()
        except sqlite3.Error:
            return (
                render_template(
                    "account.html",
                    user=user,
                    rows=[],
                    error="Account lookup failed.",
                    banner=active_banner(),
                ),
                500,
            )
        return render_template("account.html", user=user, rows=rows, error=None, banner=active_banner())

    @app.get("/api/account")
    def account_api():
        user = current_user()
        if user is None:
            return {"error": "not logged in"}, 401
        try:
            rows = conn().execute(
                "SELECT number, balance FROM accounts WHERE user_id = ?", (user["id"],)
            ).fetchall()
        except sqlite3.Error:
            return {"error": "Account lookup failed."}, 500
        return {"user": dict(user), "accounts": [dict(r) for r in rows]}

    @app.get("/api/account/<int:account_id>/transactions")
    def account_transactions_api(account_id: int):
        user = current_user()
        if user is None:
            return {"error": "not logged in"}, 401
        try:
            account = conn().execute(
                "SELECT id, number, balance FROM accounts WHERE id = ? AND user_id = ?",
                (account_id, user["id"]),
            ).fetchone()
            if account is None:
                return {"error": "Account not found."}, 404
            rows = conn().execute(
                "SELECT id, amount, description FROM transactions WHERE account_id = ? ORDER BY id DESC",
                (account["id"],),
            ).fetchall()
        except sqlite3.Error:
            return {"error": "Transaction lookup failed."}, 500
        return {
            "account": dict(account),
            "transactions": [dict(r) for r in rows],
        }

    @app.post("/api/transfer")
    def transfer_api():
        user = current_user()
        if user is None:
            return {"error": "not logged in"}, 401
        data, data_err = _read_request_data()
        if data_err or data is None:
            return {"error": data_err or "Invalid request."}, 400
        body, status = execute_transfer(
            conn(),
            user["id"],
            data.get("from_account_id"),
            data.get("to_account_id"),
            data.get("amount"),
            data.get("description", "Account transfer"),
        )
        return body, status

    return app


def execute_transfer(
    conn: sqlite3.Connection,
    user_id: int,
    raw_from_id,
    raw_to_id,
    raw_amount,
    raw_description="Account transfer",
) -> tuple[dict, int]:
    """Atomically transfer funds between accounts, enforcing ownership and positive finite amounts."""
    from_id = _parse_positive_int(raw_from_id)
    to_id = _parse_positive_int(raw_to_id)
    if from_id is None or to_id is None:
        return {"error": "Valid positive account IDs are required."}, 400
    if from_id == to_id:
        return {"error": "Source and destination accounts must differ."}, 400
    amount = _parse_transfer_amount(raw_amount)
    if amount is None:
        return {"error": "Transfer amount must be a positive number with at most 2 decimal places."}, 400
    if raw_description is None:
        description = "Account transfer"
    elif not isinstance(raw_description, str):
        return {"error": "Description must be a string."}, 400
    else:
        description = raw_description.strip()[:MAX_DESCRIPTION_LENGTH] or "Account transfer"

    amount_float = float(amount)
    started_tx = False
    try:
        if not conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")
            started_tx = True
        src = conn.execute(
            "SELECT id, number, balance FROM accounts WHERE id = ? AND user_id = ?",
            (from_id, user_id),
        ).fetchone()
        if src is None:
            if started_tx:
                conn.rollback()
            return {"error": "Source account not found."}, 404
        dst = conn.execute(
            "SELECT id, number, balance FROM accounts WHERE id = ?",
            (to_id,),
        ).fetchone()
        if dst is None:
            if started_tx:
                conn.rollback()
            return {"error": "Destination account not found."}, 404

        src_balance = Decimal(str(src["balance"])).quantize(Decimal("0.01"))
        dst_balance = Decimal(str(dst["balance"])).quantize(Decimal("0.01"))
        if src_balance < amount:
            if started_tx:
                conn.rollback()
            return {"error": "Insufficient funds."}, 400

        new_src_balance = float((src_balance - amount).quantize(Decimal("0.01")))
        new_dst_balance = float((dst_balance + amount).quantize(Decimal("0.01")))

        debited = conn.execute(
            "UPDATE accounts SET balance = ? WHERE id = ? AND user_id = ? AND balance >= ?",
            (new_src_balance, from_id, user_id, amount_float),
        )
        if debited.rowcount != 1:
            if started_tx:
                conn.rollback()
            return {"error": "Insufficient funds."}, 400

        credited = conn.execute(
            "UPDATE accounts SET balance = ? WHERE id = ?",
            (new_dst_balance, to_id),
        )
        if credited.rowcount != 1:
            raise sqlite3.OperationalError("Destination account update failed.")

        conn.execute(
            "INSERT INTO transactions (account_id, amount, description) VALUES (?, ?, ?)",
            (from_id, -amount_float, f"Transfer to {dst['number']}: {description}"),
        )
        conn.execute(
            "INSERT INTO transactions (account_id, amount, description) VALUES (?, ?, ?)",
            (to_id, amount_float, f"Transfer from {src['number']}: {description}"),
        )
        conn.commit()
        return {
            "ok": True,
            "from_account_id": from_id,
            "to_account_id": to_id,
            "amount": amount_float,
            "from_balance": new_src_balance,
        }, 200
    except sqlite3.Error:
        conn.rollback()
        return {"error": "Transfer failed."}, 500
    except Exception:
        conn.rollback()
        return {"error": "Transfer failed."}, 500


def _lookup_user(conn, u: str, p: str, secure: bool):
    """Return (row, error). Vulnerable mode formats SQL with f-strings."""

    if secure:
        if (
            not isinstance(u, str)
            or not isinstance(p, str)
            or not u
            or not p
            or len(u) > MAX_CREDENTIAL_LENGTH
            or len(p) > MAX_CREDENTIAL_LENGTH
        ):
            check_password_hash(_DUMMY_PASSWORD_HASH, p if isinstance(p, str) else "")
            return None, None
        try:
            try:
                row = conn.execute(
                    "SELECT id, username, full_name, password, password_hash FROM users WHERE username = ?",
                    (u,),
                ).fetchone()
            except sqlite3.OperationalError as exc:
                if "password_hash" not in str(exc):
                    raise
                row = conn.execute(
                    "SELECT id, username, full_name, password FROM users WHERE username = ?",
                    (u,),
                ).fetchone()
            if row is None:
                check_password_hash(_DUMMY_PASSWORD_HASH, p)
                return None, None
            stored_hash = row["password_hash"] if "password_hash" in row.keys() else None
            if stored_hash:
                ok = check_password_hash(stored_hash, p)
            else:
                ok = hmac.compare_digest(row["password"], p)
            if not ok:
                return None, None
            return {
                "id": row["id"],
                "username": row["username"],
                "full_name": row["full_name"],
            }, None
        except sqlite3.Error:
            return None, "Authentication failed."

    # VULNERABLE BY DESIGN
    sql = f"SELECT id, username, full_name FROM users WHERE username='{u}' AND password='{p}'"
    try:
        row = conn.execute(sql).fetchone()
        return row, None
    except sqlite3.Error as exc:
        # VULNERABLE BY DESIGN: raw SQLite error text leaks schema information.
        return None, f"Database error: {exc}"


def _search(conn, q: str, secure: bool):
    """Return (rows, error) for the transaction search."""

    if secure:
        if not isinstance(q, str) or len(q) > MAX_SEARCH_LENGTH:
            return [], "Invalid search query."
        try:
            rows = conn.execute(
                "SELECT id, amount, description FROM transactions WHERE description LIKE ?",
                (f"%{q}%",),
            ).fetchall()
            return rows, None
        except sqlite3.Error:
            return [], "Search failed."

    # VULNERABLE BY DESIGN
    sql = f"SELECT id, amount, description FROM transactions WHERE description LIKE '%{q}%'"
    try:
        rows = conn.execute(sql).fetchall()
        return rows, None
    except sqlite3.Error as exc:
        # VULNERABLE BY DESIGN: raw SQLite error text leaks schema information.
        return [], f"Database error: {exc}"


if __name__ == "__main__":
    # Seed on first run (or if DB is empty), then start the server on 127.0.0.1 only.
    if not os.path.exists(DB_PATH) or os.path.getsize(DB_PATH) == 0:
        seed()
    create_app().run(host=HOST, port=PORT)