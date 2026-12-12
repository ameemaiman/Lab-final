"""Configuration classes selected by name via APP_CONFIG."""

import os

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEFAULT_MODEL_STORE = os.path.join(_REPO_ROOT, "model_store")


def _resolve_model_store(raw: str | None) -> str:
    """Resolve MODEL_STORE_DIR relative to repo root when not absolute."""
    if not raw:
        return _DEFAULT_MODEL_STORE
    if os.path.isabs(raw):
        return os.path.abspath(raw)
    return os.path.abspath(os.path.join(_REPO_ROOT, raw))


class BaseConfig:
    """Settings shared by every environment."""

    SECRET_KEY = os.environ.get("SECRET_KEY")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Strict"
    SESSION_COOKIE_SECURE = False

    PERMANENT_SESSION_LIFETIME = 8 * 60 * 60
    REMEMBER_COOKIE_DURATION = 8 * 60 * 60
    IDLE_TIMEOUT_SECONDS = 30 * 60

    PASSWORD_PEPPER = os.environ.get("PEPPER", "")
    MFA_ENC_KEY = os.environ.get("MFA_ENC_KEY", "")

    # A pending password-only login expires after this many seconds.
    MFA_PENDING_LIFETIME = 5 * 60
    # Wrong MFA attempts before the account is locked.
    MFA_MAX_ATTEMPTS = 5
    # Number of recovery codes issued at enrolment.
    RECOVERY_CODE_COUNT = 8

    WTF_CSRF_ENABLED = True
    MODEL_STORE_DIR = _DEFAULT_MODEL_STORE
        # In BaseConfig:
    MODEL_STORE_DIR = os.environ.get("MODEL_STORE_DIR", os.path.join(os.getcwd(), "model_store"))

class DevConfig(BaseConfig):
    """Local development: debug on, SQLite file database."""

    DEBUG = True

    def __init__(self) -> None:
        self.SECRET_KEY = os.environ.get("SECRET_KEY")
        self.PASSWORD_PEPPER = os.environ.get("PEPPER", "")
        self.MFA_ENC_KEY = os.environ.get("MFA_ENC_KEY", "")
        self.SQLALCHEMY_DATABASE_URI = os.environ.get(
            "DATABASE_URL", "sqlite:///testbench.db"
        )
        self.MODEL_STORE_DIR = _resolve_model_store(os.environ.get("MODEL_STORE_DIR"))


class TestConfig(BaseConfig):
    """Tests: no debug, in-memory SQLite, stable secrets, CSRF off by default."""

    TESTING = True
    DEBUG = False
    SECRET_KEY = "test-secret-key"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    PASSWORD_PEPPER = "test-pepper"
    # Deterministic Fernet key for tests (not a real secret).
    MFA_ENC_KEY = "kZ2m6n3v0Qb9wS1xT4yA7cE0gJ2lN5pR8uX1zB3dF6h="
    WTF_CSRF_ENABLED = False
    MODEL_STORE_DIR = _DEFAULT_MODEL_STORE
        # In BaseConfig:
    MODEL_STORE_DIR = os.environ.get("MODEL_STORE_DIR", os.path.join(os.getcwd(), "model_store"))


class ProdConfig(BaseConfig):
    """Production: refuses to start without the mandatory secrets."""

    DEBUG = False
    SESSION_COOKIE_SECURE = True

    def __init__(self) -> None:
        self.SECRET_KEY = os.environ.get("SECRET_KEY")
        self.PASSWORD_PEPPER = os.environ.get("PEPPER", "")
        self.MFA_ENC_KEY = os.environ.get("MFA_ENC_KEY", "")
        self.SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL")
        self.MODEL_STORE_DIR = _resolve_model_store(os.environ.get("MODEL_STORE_DIR"))
        missing = [
            name
            for name, value in (
                ("SECRET_KEY", self.SECRET_KEY),
                ("PEPPER", self.PASSWORD_PEPPER),
                ("MFA_ENC_KEY", self.MFA_ENC_KEY),
            )
            if not value
        ]
        if missing:
            raise RuntimeError(
                "Production config requires these environment variables: "
                + ", ".join(missing)
            )


CONFIGS = {"dev": DevConfig, "test": TestConfig, "prod": ProdConfig}