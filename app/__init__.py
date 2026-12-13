"""Application factory for the ML-WAF Test Bench."""

import os
import re

import click
from dotenv import load_dotenv
from flask import Flask, flash, redirect, request, url_for
from flask_login import current_user

from .config import CONFIGS
from .extensions import csrf, db, login_manager, limiter
from .error_handlers import register_error_handlers
from .live import bp as live_bp
from .runner import bp as runner_bp
from .results import bp as results_bp


def create_app(config_name: str | None = None) -> Flask:
    """Build and configure the Flask app for the given environment."""
    if config_name != "test":
        load_dotenv()

    if config_name is None:
        config_name = os.environ.get("APP_CONFIG", "dev")

    if config_name not in CONFIGS:
        raise ValueError(f"Unknown config: {config_name!r}")

    app = Flask(__name__)
    app.config.from_object(CONFIGS[config_name]())

    # 1. Initialize Extensions
    db.init_app(app)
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
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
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
        """Create all database tables."""
        with app.app_context():
            db.create_all()
        print("Database initialised.")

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
            user = db.session.execute(
                db.select(User).filter_by(username=username)
            ).scalar_one_or_none()
            pwd_hash = hash_password(password, app.config["PASSWORD_PEPPER"])
            if user is None:
                user = User(username=username, password_hash=pwd_hash, role="admin")
                db.session.add(user)
                print(f"Admin {username} created. They will be forced to set up MFA on first login.")
            else:
                user.password_hash = pwd_hash
                user.role = "admin"
                user.active = True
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
    def load_suite(filepath: str, name: str, version: str) -> None:
        """Load a CSV file into the database as a test suite."""
        from .suite.loader import load_suite_csv
        with app.app_context():
            load_suite_csv(filepath, name, version)

    return app