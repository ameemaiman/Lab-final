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
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True, index=True)
    event_type = db.Column(db.String(64), nullable=False, index=True)
    ip_address = db.Column(db.String(64), nullable=True)
    details = db.Column(db.Text, nullable=True)      # canonical JSON, no secrets
    prev_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False, unique=True)


class RegisteredModel(db.Model):
    """A model package registered from model_store/ with SHA-256 integrity hashes."""

    __tablename__ = "registered_model"
    __table_args__ = (
        db.UniqueConstraint("name", "version", name="uq_registered_model_name_version"),
    )

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), nullable=False)
    version = db.Column(db.String(32), nullable=False)
    type = db.Column(db.String(32), nullable=False)
    manifest_json = db.Column(db.Text, nullable=False)
    package_path = db.Column(db.Text, nullable=False)
    file_hashes_json = db.Column(db.Text, nullable=False)
    threshold = db.Column(db.Float, nullable=False, default=0.5)
    status = db.Column(db.String(16), nullable=False, default="active")
    registered_by = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    registrar = db.relationship("User", foreign_keys=[registered_by])

class Setting(db.Model):
    """Key-value store for global app settings."""
    __tablename__ = "setting"
    key = db.Column(db.String(64), primary_key=True)
    value = db.Column(db.Text, nullable=True)


class LiveEvent(db.Model):
    """Logs requests inspected by the live gateway."""
    __tablename__ = "live_event"
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    model_id = db.Column(db.Integer, db.ForeignKey("registered_model.id"), nullable=True, index=True)
    endpoint = db.Column(db.String(32), nullable=False)
    input_preview = db.Column(db.String(255), nullable=True)
    score = db.Column(db.Float, nullable=True)
    verdict = db.Column(db.String(16), nullable=False) # allowed, blocked, unprotected
    forwarded = db.Column(db.Boolean, nullable=False)
    bank_status = db.Column(db.Integer, nullable=True)
    latency_ms = db.Column(db.Integer, nullable=True)

    model = db.relationship("RegisteredModel")
class TestSuite(db.Model):
    """A loaded version of a test suite."""
    __tablename__ = "test_suite"
    __table_args__ = (
        db.Index("uq_test_suite_name_version", "name", "version", unique=True),
    )
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), nullable=False)
    version = db.Column(db.String(32), nullable=False)
    sha256 = db.Column(db.String(64), nullable=False)
    n_samples = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)


class SuiteSample(db.Model):
    """A single row in a test suite."""
    __tablename__ = "suite_sample"
    id = db.Column(db.Integer, primary_key=True)
    suite_id = db.Column(db.Integer, db.ForeignKey("test_suite.id"), nullable=False, index=True)
    text = db.Column(db.Text, nullable=False)
    label = db.Column(db.Integer, nullable=False) # 1 = malicious, 0 = benign
    category = db.Column(db.String(32), nullable=False)
    obfuscation_level = db.Column(db.Integer, nullable=False)
    
    suite = db.relationship("TestSuite", backref=db.backref("samples", cascade="all, delete-orphan"))
class TestRun(db.Model):
    """A job running a model over a test suite."""
    __tablename__ = "test_run"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    model_id = db.Column(db.Integer, db.ForeignKey("registered_model.id"), nullable=False, index=True)
    suite_id = db.Column(db.Integer, db.ForeignKey("test_suite.id"), nullable=False, index=True)
    
    threshold = db.Column(db.Float, nullable=False)
    status = db.Column(db.String(16), nullable=False, default="queued", index=True) # queued, running, done, failed
    n_total = db.Column(db.Integer, nullable=False, default=0)
    n_done = db.Column(db.Integer, nullable=False, default=0)
    sample_limit = db.Column(db.Integer, nullable=True)
    
    started_at = db.Column(db.DateTime(timezone=True), nullable=True)
    finished_at = db.Column(db.DateTime(timezone=True), nullable=True)
    error_message = db.Column(db.Text, nullable=True)

    user = db.relationship("User")
    model = db.relationship("RegisteredModel")
    suite = db.relationship("TestSuite")
    results = db.relationship("TestResult", backref="run", cascade="all, delete-orphan")


class TestResult(db.Model):
    """The model's prediction for a single sample in a run."""
    __tablename__ = "test_result"
    id = db.Column(db.Integer, primary_key=True)
    run_id = db.Column(db.Integer, db.ForeignKey("test_run.id"), nullable=False, index=True)
    sample_id = db.Column(db.Integer, db.ForeignKey("suite_sample.id"), nullable=False, index=True)
    
    score = db.Column(db.Float, nullable=False)
    predicted_label = db.Column(db.Integer, nullable=False)
    latency_ms = db.Column(db.Float, nullable=False)

    sample = db.relationship("SuiteSample")
@login_manager.user_loader
def load_user(user_id: str):
    """Flask-Login hook: load an active user by id."""
    try:
        user = db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None
    if user is None or not user.is_active:
        return None
    return user