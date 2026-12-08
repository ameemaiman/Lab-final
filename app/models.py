"""SQLAlchemy models for the test bench."""

from datetime import datetime, timezone

from flask_login import UserMixin

from .extensions import db, login_manager


def _utcnow() -> datetime:
    """Return the current UTC time as a timezone-aware datetime."""
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    """A registered user of the platform."""

    __tablename__ = "user"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(32), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(16), nullable=False, default="analyst")
    active = db.Column(db.Boolean, nullable=False, default=True)

    failed_login_count = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime(timezone=True), nullable=True)

    # MFA fields.
    mfa_enabled = db.Column(db.Boolean, nullable=False, default=False)
    mfa_secret_encrypted = db.Column(db.Text, nullable=True)
    mfa_last_step = db.Column(db.Integer, nullable=False, default=-1)

    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)

    @property
    def is_active(self) -> bool:  # type: ignore[override]
        """Flask-Login reads this; return whether the account is enabled."""
        return self.active is not False

    def is_locked(self) -> bool:
        """Return True if the lockout window has not yet expired."""
        if self.locked_until is None:
            return False
        locked = self.locked_until
        if locked.tzinfo is None:
            locked = locked.replace(tzinfo=timezone.utc)
        return locked > _utcnow()

    @property
    def is_admin(self) -> bool:
        """Convenience check used in templates and decorators."""
        return self.role == "admin"


class RecoveryCode(db.Model):
    """A one-time recovery code associated with a user."""

    __tablename__ = "recovery_code"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("user.id"), nullable=False, index=True
    )
    code_hash = db.Column(db.String(64), nullable=False)
    used_at = db.Column(db.DateTime(timezone=True), nullable=True)

    user = db.relationship("User", backref="recovery_codes")

class AuditLog(db.Model):
    """One row per security event; rows are chained by SHA-256 hashes."""

    __tablename__ = "audit_log"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    event_type = db.Column(db.String(64), nullable=False, index=True)
    ip_address = db.Column(db.String(64), nullable=True)
    details = db.Column(db.Text, nullable=True)      # canonical JSON, no secrets
    prev_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False, unique=True)


@login_manager.user_loader
def load_user(user_id: str):
    """Flask-Login hook: load a user by id."""
    try:
        return db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None