"""Configuration classes selected by name via APP_CONFIG."""

import os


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


class DevConfig(BaseConfig):
    """Local development: debug on, SQLite file database."""

    DEBUG = True
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:///testbench.db"
    )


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


class ProdConfig(BaseConfig):
    """Production: refuses to start without the mandatory secrets."""

    DEBUG = False
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL")
    SESSION_COOKIE_SECURE = True

    def __init__(self) -> None:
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