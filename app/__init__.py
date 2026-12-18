"""Application factory for the ML-WAF Test Bench."""

import os
import re

import click
from dotenv import load_dotenv
from flask import Flask, flash, redirect, request, url_for
from flask_login import current_user

from .config import CONFIGS, _REPO_ROOT

_DOTENV_PATH = os.path.join(_REPO_ROOT, ".env")
from .extensions import csrf, db, login_manager, limiter, migrate
from .error_handlers import register_error_handlers
from .live import bp as live_bp
from .runner import bp as runner_bp
from .results import bp as results_bp


def create_app(config_name: str | None = None) -> Flask:
    """Build and configure the Flask app for the given environment."""
    if config_name != "test":
        load_dotenv(_DOTENV_PATH)

    if config_name is None:
        config_name = os.environ.get("APP_CONFIG", "dev")

    if config_name not in CONFIGS:
        raise ValueError(f"Unknown config: {config_name!r}")

    app = Flask(__name__)
    app.config.from_object(CONFIGS[config_name]())

    # 1. Initialize Extensions
    db.init_app(app)
    migrate.init_app(app, db, render_as_batch=True, directory=os.path.join(_REPO_ROOT, "migrations"))
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    # 2. Register Error Handlers
    register_error_handlers(app)

    # 3. Add Security Headers
    @app.after_request
    def add_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data:; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if not app.debug and app.config.get("SESSION_COOKIE_SECURE"):
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if current_user.is_authenticated and response.mimetype == "text/html":
            response.headers["Cache-Control"] = "no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    login_manager.login_view = "auth.login_page"
    login_manager.login_message = "Please log in to continue."
    login_manager.login_message_category = "warning"

    from . import models  # noqa: F401  (registers user_loader)

    # 4. Register Blueprints
    from .admin import bp as admin_bp
    from .audit import bp as audit_bp
    from .auth import bp as auth_bp
    from .registry import bp as registry_bp
    from .routes import bp as main_bp
    from .suite import bp as suite_bp
    from .compare import bp as compare_bp
    from .compare.export import bp as export_bp

    app.register_blueprint(compare_bp)
    app.register_blueprint(export_bp)
    app.register_blueprint(results_bp)
    app.register_blueprint(suite_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(audit_bp)
    app.register_blueprint(registry_bp)
    app.register_blueprint(live_bp)
    app.register_blueprint(runner_bp)

    # 5. Admin MFA Enforcement
    @app.before_request
    def _force_admin_mfa():
        """Redirect admins without MFA to the setup page."""
        if not current_user.is_authenticated:
            return None
        if getattr(current_user, "role", None) != "admin":
            return None
        if getattr(current_user, "mfa_enabled", False):
            return None
        allowed = {
            "auth.mfa_setup_page",
            "auth.mfa_setup_submit",
            "auth.logout_submit",
            "static",
        }
        if request.endpoint in allowed or request.endpoint is None:
            return None
        flash("Admins must enable MFA before continuing.", "warning")
        return redirect(url_for("auth.mfa_setup_page"))

    # 6. CLI Commands
    @app.cli.command("init-db")
    def init_db() -> None:
        """Initialize a fresh database via migrations or verify an existing database schema."""
        from flask_migrate import upgrade as migrate_upgrade
        from sqlalchemy import inspect as sa_inspect

        migrations_dir = os.path.join(_REPO_ROOT, "migrations")
        with app.app_context():
            db_file = db.engine.url.database
            if db.engine.url.drivername.startswith("sqlite") and db_file and db_file != ":memory:":
                parent = os.path.dirname(os.path.abspath(db_file))
                os.makedirs(parent, exist_ok=True)

            inspector = sa_inspect(db.engine)
            existing_tables = set(inspector.get_table_names())
            app_tables = set(db.metadata.tables.keys())

            # Fresh database: apply Alembic migrations end-to-end.
            if not (existing_tables & app_tables) and os.path.isdir(migrations_dir):
                migrate_upgrade()
                print("Database initialised via migrations.")
                return

            if not existing_tables:
                db.create_all()

            inspector = sa_inspect(db.engine)
            existing_tables = set(inspector.get_table_names())
            drifts: list[str] = []
            for table_name, table in sorted(db.metadata.tables.items()):
                if table_name not in existing_tables:
                    drifts.append(f"missing table '{table_name}'")
                    continue
                existing_cols = {col["name"] for col in inspector.get_columns(table_name)}
                missing_cols = sorted(
                    col.name for col in table.columns if col.name not in existing_cols
                )
                if missing_cols:
                    drifts.append(
                        f"table '{table_name}' missing columns: {', '.join(missing_cols)}"
                    )
            if drifts:
                print(
                    "WARNING: Existing database schema differs from models (create_all does not alter existing tables): "
                    + "; ".join(drifts)
                )
                print("Back up the database with 'flask --app run.py backup-db' and run migrations.")
                raise SystemExit(1)
            if "alembic_version" not in existing_tables and os.path.isdir(migrations_dir):
                print(
                    "Database tables exist without migration metadata. "
                    "Back up first ('flask --app run.py backup-db'), then run "
                    "'flask --app run.py db stamp 0001_baseline_schema' and 'flask --app run.py db upgrade'."
                )
                return
        print("Database initialised.")

    @app.cli.command("backup-db")
    @click.option("--dest", default=None, help="Destination path for the SQLite backup file.")
    def backup_db(dest: str | None) -> None:
        """Create a consistent online backup of the SQLite testbench database."""
        import sqlite3
        from datetime import datetime, timezone

        with app.app_context():
            url = db.engine.url
            if not url.drivername.startswith("sqlite") or not url.database or url.database == ":memory:":
                print("backup-db only supports file-backed SQLite databases.")
                raise SystemExit(1)

            src_path = os.path.abspath(url.database)
            if not os.path.exists(src_path):
                print(f"Database file not found: {src_path}")
                raise SystemExit(1)

            if dest is None:
                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                backup_dir = os.path.join(os.path.dirname(src_path), "backups")
                os.makedirs(backup_dir, exist_ok=True)
                dest_path = os.path.join(backup_dir, f"testbench_{stamp}.db")
            else:
                dest_path = os.path.abspath(dest)
                os.makedirs(os.path.dirname(dest_path), exist_ok=True)

            src_conn = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True)
            dst_conn = sqlite3.connect(dest_path)
            try:
                src_conn.backup(dst_conn)
                check = dst_conn.execute("PRAGMA integrity_check").fetchone()
                if not check or check[0] != "ok":
                    raise RuntimeError(f"Backup integrity check failed: {check}")
            finally:
                dst_conn.close()
                src_conn.close()
            print(f"Backup verified at {dest_path}")

    @app.cli.command("create-admin")
    @click.argument("username", required=False)
    def create_admin(username: str | None) -> None:
        """Create or update an admin account (prompts for a password)."""
        import getpass

        from .auth.security import hash_password, validate_password
        from .models import User

        if username is None:
            username = input("Admin username: ")
        username = username.strip()
        if not re.fullmatch(r"[A-Za-z0-9_]{3,32}", username):
            print("Username must be 3-32 letters, digits, or underscore.")
            raise SystemExit(1)
        password = getpass.getpass("Admin password: ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Passwords do not match.")
            raise SystemExit(1)
        pwd_error = validate_password(password, username)
        if pwd_error:
            print(pwd_error)
            raise SystemExit(1)

        with app.app_context():
            from .audit.service import log_event

            user = db.session.execute(
                db.select(User).filter_by(username=username)
            ).scalar_one_or_none()
            pwd_hash = hash_password(password, app.config["PASSWORD_PEPPER"])
            if user is None:
                user = User(username=username, password_hash=pwd_hash, role="admin")
                db.session.add(user)
                db.session.flush()
                log_event("admin_created", user_id=user.id, details={"username": username})
                print(f"Admin {username} created. They will be forced to set up MFA on first login.")
            else:
                user.password_hash = pwd_hash
                user.role = "admin"
                user.active = True
                user.failed_login_count = 0
                user.locked_until = None
                log_event("admin_updated", user_id=user.id, details={"username": username})
                print(f"Admin {username} updated.")
            db.session.commit()

    @app.cli.command("check-model")
    @click.argument("name")
    @click.argument("version")
    def check_model(name: str, version: str) -> None:
        """Load a model package from model_store/ and run the conformance check."""
        from .plugins.conformance import ConformanceError, run_conformance_check
        from .plugins.loader import get_adapter
        from .plugins.manifest import ManifestError, load_manifest
        from .registry.service import resolve_store_package

        store_dir = app.config["MODEL_STORE_DIR"]
        try:
            pkg_dir = resolve_store_package(store_dir, f"{name}/{version}")
            manifest = load_manifest(pkg_dir)
            adapter = get_adapter(manifest, pkg_dir)
            report = run_conformance_check(adapter, manifest["threshold"])
        except (ManifestError, ConformanceError, NotImplementedError, ValueError, OSError) as exc:
            print(f"FAIL: {exc}")
            raise SystemExit(1)

        info = report["info"]
        print(
            f"PASS: {info['name']} v{info['version']} ({info['type']}) "
            f"passed conformance in {report['elapsed_ms']} ms."
        )

    @app.cli.command("load-suite")
    @click.argument("filepath")
    @click.option("--name", default="suite")
    @click.option("--version", default="1")
    @click.option("--deduplicate", is_flag=True, help="Drop exact duplicate (text, label) rows.")
    def load_suite(filepath: str, name: str, version: str, deduplicate: bool) -> None:
        """Load a CSV file into the database as a test suite."""
        from .suite.loader import load_suite_csv
        with app.app_context():
            try:
                load_suite_csv(filepath, name, version, deduplicate=deduplicate)
            except (ValueError, OSError) as exc:
                print(f"FAIL: {exc}")
                raise SystemExit(1)

    return app