"""Phase 4 tests: DB integrity, migrations, FK enforcement, rollbacks, paths, and demo bank."""

import csv
import importlib
import math
import os
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from flask_migrate import downgrade, stamp, upgrade
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import IntegrityError

from app import create_app
from app.audit.service import log_event, verify_chain
from app.auth.security import hash_password
from app.config import _DEFAULT_INSTANCE_DIR
from app.extensions import db as _db
from app.models import (
    AuditLog,
    LiveEvent,
    RegisteredModel,
    SuiteSample,
    TestResult,
    TestRun,
    TestSuite,
    User,
)
from app.registry.service import register
from app.suite.loader import load_suite_csv

PASSWORD = "Correct horse battery staple"
TestRun.__test__ = False
TestResult.__test__ = False
TestSuite.__test__ = False


def _sqlite_uri(path: Path) -> str:
    return "sqlite:///" + path.resolve().as_posix()


def _make_dev_app(monkeypatch, db_path: Path):
    monkeypatch.setenv("SECRET_KEY", "dev-secret-value-for-db-tests")
    monkeypatch.setenv("PEPPER", "dev-pepper-value-for-db-tests")
    monkeypatch.setenv("MFA_ENC_KEY", "kZ2m6n3v0Qb9wS1xT4yA7cE0gJ2lN5pR8uX1zB3dF6h=")
    monkeypatch.setenv("DATABASE_URL", _sqlite_uri(db_path))
    return create_app("dev")


def test_fresh_init_db_runs_migrations_and_creates_missing_dir(monkeypatch, tmp_path):
    db_file = tmp_path / "nested" / "dir" / "fresh.db"
    fresh_app = _make_dev_app(monkeypatch, db_file)
    try:
        res = fresh_app.test_cli_runner().invoke(args=["init-db"])
        assert res.exit_code == 0, res.output
        assert "migrations" in res.output
        assert db_file.exists()

        with fresh_app.app_context():
            insp = sa_inspect(_db.engine)
            assert set(_db.metadata.tables.keys()) <= set(insp.get_table_names())
            assert "alembic_version" in set(insp.get_table_names())
            version = _db.session.execute(
                _db.text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            assert version == "0002_constraints_and_indexes"
            suite_idxs = {idx["name"] for idx in insp.get_indexes("test_suite")}
            assert "uq_test_suite_name_version" in suite_idxs

        # Running init-db again is repeatable and non-destructive.
        res2 = fresh_app.test_cli_runner().invoke(args=["init-db"])
        assert res2.exit_code == 0, res2.output
    finally:
        with fresh_app.app_context():
            _db.engine.dispose()


def test_migration_upgrade_downgrade_preserves_existing_records(monkeypatch, tmp_path):
    db_file = tmp_path / "mig_existing.db"
    mig_app = _make_dev_app(monkeypatch, db_file)
    try:
        with mig_app.app_context():
            # Build the exact 0001 baseline schema and insert records.
            upgrade(revision="0001_baseline_schema")
            user = User(
                username="mig_user",
                password_hash=hash_password(PASSWORD, mig_app.config["PASSWORD_PEPPER"]),
                role="admin",
                mfa_enabled=True,
            )
            _db.session.add(user)
            _db.session.flush()
            log_event("mig_event", user_id=user.id, details={"k": "v"})
            suite = TestSuite(name="s1", version="1", sha256="a" * 64, n_samples=1)
            _db.session.add(suite)
            _db.session.flush()
            _db.session.add(
                SuiteSample(
                    suite_id=suite.id,
                    text="hello",
                    label=0,
                    category="benign",
                    obfuscation_level=0,
                )
            )
            _db.session.commit()

            # Upgrade 0001 -> 0002 -> downgrade 0001 -> upgrade 0002.
            upgrade(revision="head")
            assert verify_chain() == (True, None)
            downgrade(revision="0001_baseline_schema")
            upgrade(revision="head")
            assert verify_chain() == (True, None)

            assert _db.session.execute(_db.select(User)).scalars().all()[0].username == "mig_user"
            assert _db.session.execute(_db.select(TestSuite)).scalars().all()[0].n_samples == 1
            assert _db.session.execute(_db.select(SuiteSample)).scalars().all()[0].text == "hello"
            assert _db.session.execute(
                _db.text("PRAGMA integrity_check")
            ).fetchall() == [("ok",)]
            assert _db.session.execute(_db.text("PRAGMA foreign_key_check")).fetchall() == []
    finally:
        with mig_app.app_context():
            _db.engine.dispose()


def test_init_db_detects_schema_drift_and_backup_db_works(monkeypatch, tmp_path):
    drift_file = tmp_path / "drift.db"
    conn = sqlite3.connect(drift_file)
    conn.execute("CREATE TABLE user (id INTEGER PRIMARY KEY, username VARCHAR(32))")
    conn.commit()
    conn.close()

    drift_app = _make_dev_app(monkeypatch, drift_file)
    try:
        res = drift_app.test_cli_runner().invoke(args=["init-db"])
        assert res.exit_code == 1
        assert "WARNING:" in res.output and "mfa_enabled" in res.output

        backup_file = tmp_path / "backups" / "verified.db"
        bres = drift_app.test_cli_runner().invoke(
            args=["backup-db", "--dest", str(backup_file)]
        )
        assert bres.exit_code == 0, bres.output
        assert backup_file.exists() and backup_file.stat().st_size > 0
        bconn = sqlite3.connect(backup_file)
        try:
            assert bconn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        finally:
            bconn.close()
    finally:
        with drift_app.app_context():
            _db.engine.dispose()


def test_testbench_foreign_keys_and_unique_constraints(app):
    with app.app_context():
        assert _db.session.execute(_db.text("PRAGMA foreign_keys")).scalar_one() == 1
        assert _db.session.execute(_db.text("PRAGMA busy_timeout")).scalar_one() == 5000

        # Orphan foreign key must be rejected by SQLite.
        _db.session.add(
            LiveEvent(
                user_id=99999,
                endpoint="search",
                verdict="allowed",
                forwarded=True,
            )
        )
        with pytest.raises(IntegrityError):
            _db.session.commit()
        _db.session.rollback()

        # Unique constraint on TestSuite(name, version).
        _db.session.add(TestSuite(name="dup_suite", version="1", sha256="x" * 64, n_samples=0))
        _db.session.commit()
        _db.session.add(TestSuite(name="dup_suite", version="1", sha256="y" * 64, n_samples=0))
        with pytest.raises(IntegrityError):
            _db.session.commit()
        _db.session.rollback()

        # Unique constraint on AuditLog.entry_hash.
        _db.session.add(
            AuditLog(event_type="e1", prev_hash="0" * 64, entry_hash="a" * 64)
        )
        _db.session.commit()
        _db.session.add(
            AuditLog(event_type="e2", prev_hash="a" * 64, entry_hash="a" * 64)
        )
        with pytest.raises(IntegrityError):
            _db.session.commit()
        _db.session.rollback()


def test_transaction_rollback_and_fk_safe_deletes_and_reloads(app, client, make_user, login, totp_code, tmp_path):
    admin_id, admin_pw, admin_secret = make_user("db_admin", PASSWORD, role="admin", mfa=True)
    pkg = tmp_path / "m_pkg" / "1"
    pkg.mkdir(parents=True)
    (pkg / "manifest.yml").write_text(
        "name: db_mod\nversion: 1\ntype: builtin\nrule: allow_all\nthreshold: 0.5\n"
    )
    csv_v1 = tmp_path / "s1.csv"
    with open(csv_v1, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "text", "label", "category", "obfuscation_level"])
        w.writerow([1, "good", 0, "benign", 0])
    csv_v2 = tmp_path / "s2.csv"
    with open(csv_v2, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "text", "label", "category", "obfuscation_level"])
        w.writerow([1, "good2", 0, "benign", 0])

    with app.app_context():
        model = register(str(pkg), admin_id)
        # Duplicate model registration rolls back cleanly and raises ValueError.
        with pytest.raises(ValueError, match="already registered"):
            register(str(pkg), admin_id)

        suite = load_suite_csv(str(csv_v1), "reload_s", "1")
        # Reload without referencing runs succeeds atomically.
        suite = load_suite_csv(str(csv_v2), "reload_s", "1")
        assert suite.n_samples == 1
        assert suite.samples[0].text == "good2"

        # Add a TestRun referencing model + suite.
        run = TestRun(user_id=admin_id, model_id=model.id, suite_id=suite.id, threshold=0.5, status="done")
        _db.session.add(run)
        _db.session.commit()
        model_id = model.id

        # Reloading suite referenced by a TestRun must refuse cleanly without data loss.
        with pytest.raises(ValueError, match="test run"):
            load_suite_csv(str(csv_v1), "reload_s", "1")
        assert _db.session.get(TestSuite, suite.id).samples[0].text == "good2"

    # Deleting a model referenced by a TestRun is refused cleanly (no 500 error, record kept).
    login("db_admin", admin_pw)
    client.post("/login/mfa", data={"code": totp_code(admin_secret)})
    r = client.post(f"/admin/models/{model_id}/delete", follow_redirects=True)
    assert r.status_code == 200
    assert b"Cannot remove" in r.data
    with app.app_context():
        assert _db.session.get(RegisteredModel, model_id) is not None


def test_demo_bank_idempotent_seed_fks_constraints_and_consistency(monkeypatch, tmp_path):
    bank_file = tmp_path / "bank_nested" / "bank.db"
    monkeypatch.setenv("BANK_DB_PATH", str(bank_file))

    import demo_bank.db as db_mod
    import demo_bank.seed as seed_mod

    importlib.reload(db_mod)
    importlib.reload(seed_mod)

    seed_mod.seed()
    conn = db_mod.get_conn()
    try:
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
        # Insert a custom marker row that a repeat seed must NOT wipe.
        conn.execute(
            "INSERT INTO secrets (name, value) VALUES (?, ?)",
            ("custom_marker", "keep_me"),
        )
        conn.commit()
    finally:
        conn.close()

    # Re-run seed() — must be repeatable and non-destructive.
    seed_mod.seed()
    conn = db_mod.get_conn()
    try:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 10
        assert conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 20
        assert conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0] == 100
        assert conn.execute("SELECT COUNT(*) FROM secrets").fetchone()[0] == 3
        assert conn.execute(
            "SELECT value FROM secrets WHERE name = ?", ("custom_marker",)
        ).fetchone()[0] == "keep_me"
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert [tuple(r) for r in conn.execute("PRAGMA integrity_check").fetchall()] == [("ok",)]

        # Customer/account/transaction relationships and numeric sanity.
        orphan_acc = conn.execute(
            "SELECT COUNT(*) FROM accounts a LEFT JOIN users u ON a.user_id = u.id WHERE u.id IS NULL"
        ).fetchone()[0]
        orphan_tx = conn.execute(
            "SELECT COUNT(*) FROM transactions t LEFT JOIN accounts a ON t.account_id = a.id WHERE a.id IS NULL"
        ).fetchone()[0]
        assert orphan_acc == 0 and orphan_tx == 0
        for (bal,) in conn.execute("SELECT balance FROM accounts").fetchall():
            assert math.isfinite(bal) and bal > 0
        for (amt,) in conn.execute("SELECT amount FROM transactions").fetchall():
            assert math.isfinite(amt)

        # Unique & FK constraints enforced.
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO accounts (user_id, number, balance) VALUES (?, ?, ?)",
                (1, "ACC001-A", 100.0),
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO accounts (user_id, number, balance) VALUES (?, ?, ?)",
                (9999, "ACC999-X", 100.0),
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO transactions (account_id, amount, description) VALUES (?, ?, ?)",
                (9999, -10.0, "orphan"),
            )
    finally:
        conn.close()


def test_demo_bank_error_handling_and_parameterized_secure_mode(monkeypatch, tmp_path):
    bank_file = tmp_path / "bank_err.db"
    monkeypatch.setenv("BANK_DB_PATH", str(bank_file))
    monkeypatch.setenv("BANK_SECURE_MODE", "1")

    import demo_bank.app as app_mod
    import demo_bank.db as db_mod
    import demo_bank.seed as seed_mod

    importlib.reload(db_mod)
    importlib.reload(seed_mod)
    importlib.reload(app_mod)
    seed_mod.seed()

    bank_app = app_mod.create_app()
    bank_app.config["TESTING"] = True
    c = bank_app.test_client()

    # Parameterized queries resist SQLi in secure mode.
    r = c.post("/api/login", data={"username": "' OR '1'='1' --", "password": "x"})
    assert r.status_code == 401
    assert "sqlite" not in r.get_data(as_text=True).lower()
    assert str(bank_file) not in r.get_data(as_text=True)

    # DB errors on /api/account return generic message without leaking internal paths/SQL.
    # HTML /login sets session["user_id"] (/api/login is stateless JSON).
    assert c.post("/login", data={"username": "alice", "password": "alice-pw"}, follow_redirects=False).status_code == 302
    conn = db_mod.get_conn()
    conn.execute("DROP TABLE transactions")
    conn.execute("DROP TABLE accounts")
    conn.commit()
    conn.close()
    r_err = c.get("/api/account")
    assert r_err.status_code == 500
    body = r_err.get_data(as_text=True)
    assert "Account lookup failed." in body
    assert str(bank_file) not in body
    assert "SELECT" not in body


def test_testbench_and_bank_paths_separate_and_cwd_independent(tmp_path):
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("DATABASE_URL", "BANK_DB_PATH", "SECRET_KEY", "PEPPER", "MFA_ENC_KEY")
    }
    code = (
        f"import sys, os; sys.path.insert(0, {repo_root!r}); "
        "from app import create_app; from demo_bank.db import DB_PATH; "
        "a = create_app('dev'); "
        "print(a.config['SQLALCHEMY_DATABASE_URI']); "
        "print(DB_PATH)"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(tmp_path),
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    lines = [ln.strip() for ln in proc.stdout.strip().splitlines() if ln.strip()]
    tb_uri, bank_path = lines[-2], lines[-1]
    assert os.path.abspath(_DEFAULT_INSTANCE_DIR).replace("\\", "/") in tb_uri.replace("\\", "/")
    assert os.path.abspath(bank_path) == os.path.abspath(os.path.join(repo_root, "bank.db"))
    assert os.path.abspath(bank_path) != os.path.abspath(os.path.join(_DEFAULT_INSTANCE_DIR, "testbench.db"))


def test_concurrent_sqlite_writes_with_busy_timeout(monkeypatch, tmp_path):
    db_file = tmp_path / "concurrent.db"
    conc_app = _make_dev_app(monkeypatch, db_file)
    try:
        with conc_app.app_context():
            _db.create_all()

        errors: list[Exception] = []

        def _worker(idx: int) -> None:
            try:
                with conc_app.app_context():
                    _db.session.add(
                        AuditLog(
                            event_type="concurrent_test",
                            details=f'{{"i":{idx}}}',
                            prev_hash="0" * 64,
                            entry_hash=f"{idx:064x}",
                        )
                    )
                    _db.session.commit()
            except Exception as exc:  # pragma: no cover - surfaced by assert below
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(1, 9)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        assert errors == [], errors
        with conc_app.app_context():
            count = _db.session.execute(
                _db.select(_db.func.count()).select_from(AuditLog)
            ).scalar_one()
            assert count == 8
    finally:
        with conc_app.app_context():
            _db.engine.dispose()
