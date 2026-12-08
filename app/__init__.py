"""Application factory for the ML-WAF Test Bench."""

import os

from dotenv import load_dotenv
from flask import Flask, redirect, request, url_for
from flask_login import current_user

from .config import CONFIGS
from .extensions import csrf, db, login_manager


def create_app(config_name: str | None = None) -> Flask:
    """Build and configure the Flask app for the given environment."""
    load_dotenv()

    if config_name is None:
        config_name = os.environ.get("APP_CONFIG", "dev")

    if config_name not in CONFIGS:
        raise ValueError(f"Unknown config: {config_name!r}")

    app = Flask(__name__)
    app.config.from_object(CONFIGS[config_name]())

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)

    login_manager.login_view = "auth.login_page"
    login_manager.login_message = "Please log in to continue."
    login_manager.login_message_category = "warning"

    from . import models  # noqa: F401  (registers user_loader)

    from .admin import bp as admin_bp
    from .audit import bp as audit_bp
    from .auth import bp as auth_bp
    from .routes import bp as main_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(audit_bp)

    # Admin must have MFA enabled before using the app.
    @app.before_request
    def _force_admin_mfa():
        """Redirect admins without MFA to the setup page."""
        if not current_user.is_authenticated:
            return None
        if getattr(current_user, "role", None) != "admin":
            return None
        if getattr(current_user, "mfa_enabled", False):
            return None
        allowed = {"auth.mfa_setup_page", "auth.mfa_setup_submit", "auth.logout_submit"}
        if request.endpoint in allowed or request.endpoint is None:
            return None
        flash("Admins must enable MFA before continuing.", "warning")
        return redirect(url_for("auth.mfa_setup_page"))

    from flask import flash  # local import to avoid shadowing top-of-file

    @app.cli.command("init-db")
    def init_db() -> None:
        """Create all database tables."""
        with app.app_context():
            db.create_all()
        print("Database initialised.")

    @app.cli.command("create-admin")
    def create_admin() -> None:
        """Create or update an admin account (prompts for a password)."""
        import getpass

        from .auth.security import hash_password
        from .models import User

        username = input("Admin username: ").strip()
        if not username:
            print("Username required.")
            return
        password = getpass.getpass("Admin password: ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Passwords do not match.")
            return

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
                print(f"Admin {username} updated.")
            db.session.commit()

    return app