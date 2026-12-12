

"""Deliberately vulnerable demo bank web app. Local use only.

Two modes:
  * default (vulnerable): builds SQL by string formatting and shows DB errors
  * BANK_SECURE_MODE=1: parameterised queries, generic errors
"""

import os
import sqlite3

from flask import Flask, flash, g, redirect, render_template, request, session, url_for

from .db import get_conn
from .seed import seed


HOST = "127.0.0.1"
PORT = 5001

# A hard-coded allow-list of endpoints the gateway may call (Module 6).
# Here we only use it for the tests below, to confirm the query strings parse.
VULNERABLE_BANNER = "Deliberately vulnerable demo app. Local use only. Synthetic data."


def create_app() -> Flask:
    """Build the demo bank app."""
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get("BANK_SECRET_KEY", "demo-bank-not-secret")
    # Distinct cookie name so demo_bank on 127.0.0.1:5001 does not overwrite testbench's session cookie on :5000.
    app.config["SESSION_COOKIE_NAME"] = "bank_session"
    app.config["SECURE_MODE"] = os.environ.get("BANK_SECURE_MODE") == "1"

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
        if uid is None:
            return None
        return conn().execute(
            "SELECT id, username, full_name FROM users WHERE id = ?", (uid,)
        ).fetchone()

    @app.get("/")
    def index():
        return render_template("index.html", banner=VULNERABLE_BANNER)

    # ---------- login ----------
    @app.post("/login")
    def login_html():
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        row, err = _lookup_user(conn(), u, p, app.config["SECURE_MODE"])
        if err:
            return render_template("login.html", error=err, banner=VULNERABLE_BANNER), 500
        if row is None:
            return render_template("login.html", error="Invalid credentials.", banner=VULNERABLE_BANNER), 401
        session["user_id"] = row["id"]
        return redirect(url_for("account_html"))

    @app.post("/api/login")
    def login_api():
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        row, err = _lookup_user(conn(), u, p, app.config["SECURE_MODE"])
        if err:
            return {"error": err}, 500
        if row is None:
            return {"error": "Invalid credentials."}, 401
        return {
            "user": {"id": row["id"], "username": row["username"], "full_name": row["full_name"]}
        }

    @app.get("/login")
    def login_form():
        return render_template("login.html", error=None, banner=VULNERABLE_BANNER)

    # ---------- search ----------
    @app.get("/search")
    def search_html():
        q = request.args.get("q", "")
        rows, err = _search(conn(), q, app.config["SECURE_MODE"])
        return render_template("search.html", q=q, rows=rows, error=err, banner=VULNERABLE_BANNER)

    @app.get("/api/search")
    def search_api():
        q = request.args.get("q", "")
        rows, err = _search(conn(), q, app.config["SECURE_MODE"])
        if err:
            return {"error": err}, 500
        return {"rows": [dict(r) for r in rows]}

    # ---------- account ----------
    @app.get("/account")
    def account_html():
        user = current_user()
        if user is None:
            return redirect(url_for("login_form"))
        rows = conn().execute(
            "SELECT number, balance FROM accounts WHERE user_id = ?", (user["id"],)
        ).fetchall()
        return render_template("account.html", user=user, rows=rows, banner=VULNERABLE_BANNER)

    @app.get("/api/account")
    def account_api():
        user = current_user()
        if user is None:
            return {"error": "not logged in"}, 401
        rows = conn().execute(
            "SELECT number, balance FROM accounts WHERE user_id = ?", (user["id"],)
        ).fetchall()
        return {"user": dict(user), "accounts": [dict(r) for r in rows]}

    return app


def _lookup_user(conn, u: str, p: str, secure: bool):
    """Return (row, error). Vulnerable mode formats SQL with f-strings."""

    if secure:
        try:
            row = conn.execute(
                "SELECT id, username, full_name FROM users WHERE username = ? AND password = ?",
                (u, p),
            ).fetchone()
            return row, None
        except sqlite3.Error:
            return None, "Invalid credentials."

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
    db_path = os.environ.get("BANK_DB_PATH", "bank.db")
    if not os.path.exists(db_path) or os.path.getsize(db_path) == 0:
        seed()
    create_app().run(host=HOST, port=PORT)