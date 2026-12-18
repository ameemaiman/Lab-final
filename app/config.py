"""Configuration classes selected by name via APP_CONFIG."""

import os
from pathlib import Path

from cryptography.fernet import Fernet

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEFAULT_INSTANCE_DIR = os.path.join(_REPO_ROOT, "instance")
_DEFAULT_DB_URL = "sqlite:///testbench.db"
_DEFAULT_MODEL_STORE = os.path.join(_REPO_ROOT, "model_store")

_PLACEHOLDER_SECRETS = {
    "change-me-to-a-long-random-string",
    "change-me-to-another-long-random-string",
    "replace-with-a-fernet-key",
}


def _resolve_model_store(raw: str | None) -> str:
    """Resolve MODEL_STORE_DIR relative to repo root when not absolute."""
    if not raw:
        return _DEFAULT_MODEL_STORE
    if os.path.isabs(raw):
        return os.path.abspath(raw)
    return os.path.abspath(os.path.join(_REPO_ROOT, raw))


def _resolve_database_url(raw: str) -> str:
    """Resolve relative sqlite:/// paths against <repo>/instance consistently."""
    url = raw.strip()
    prefix = "sqlite:///"
    if not url.startswith(prefix):
        return url

    remainder = url[len(prefix):]
    path_part, sep, query_part = remainder.partition("?")
    if path_part == ":memory:" or not path_part:
        return url
    # Leave absolute POSIX (sqlite:////...) and absolute Windows (sqlite:///C:/...) URIs as-is.
    if path_part.startswith("/") or os.path.isabs(path_part):
        return url

    abs_path = Path(_DEFAULT_INSTANCE_DIR, path_part).resolve().as_posix()
    return f"{prefix}{abs_path}{sep}{query_part}"


def _validate_security_config(
    config_name: str,
    secret_key: str | None,
    pepper: str | None,
    mfa_enc_key: str | None,
    database_url: str | None = None,
    require_database_url: bool = False,
) -> None:
    """Fail fast on missing, placeholder, or invalid critical security settings."""
    issues: list[str] = []

    secret_val = (secret_key or "").strip()
    pepper_val = (pepper or "").strip()
    mfa_val = (mfa_enc_key or "").strip()

    if not secret_val or secret_val.lower() in _PLACEHOLDER_SECRETS:
        issues.append("SECRET_KEY (missing or placeholder)")
    if not pepper_val or pepper_val.lower() in _PLACEHOLDER_SECRETS:
        issues.append("PEPPER (missing or placeholder)")
    if not mfa_val or mfa_val.lower() in _PLACEHOLDER_SECRETS:
        issues.append("MFA_ENC_KEY (missing or placeholder)")
    else:
        try:
            Fernet(mfa_val.encode("utf-8"))
        except (ValueError, TypeError):
            issues.append("MFA_ENC_KEY (invalid Fernet key)")

    if require_database_url and not (database_url or "").strip():
        issues.append("DATABASE_URL (missing)")

    if issues:
        raise RuntimeError(
            f"{config_name} config requires valid environment variables: "
            + ", ".join(issues)
            + ". Generate SECRET_KEY/PEPPER with: "
            + 'python -c "import secrets; print(secrets.token_urlsafe(48))"'
            + " and MFA_ENC_KEY with: "
            + 'python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"'
        )


class BaseConfig:
    """Settings shared by every environment."""

    SECRET_KEY = None
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Strict"
    SESSION_COOKIE_SECURE = False

    PERMANENT_SESSION_LIFETIME = 8 * 60 * 60
    REMEMBER_COOKIE_DURATION = 8 * 60 * 60
    IDLE_TIMEOUT_SECONDS = 30 * 60

    PASSWORD_PEPPER = None
    MFA_ENC_KEY = None

    # A pending password-only login expires after this many seconds.
    MFA_PENDING_LIFETIME = 5 * 60
    # Wrong MFA attempts before the account is locked.
    MFA_MAX_ATTEMPTS = 5
    # Number of recovery codes issued at enrolment.
    RECOVERY_CODE_COUNT = 8

    WTF_CSRF_ENABLED = True
    MODEL_STORE_DIR = _DEFAULT_MODEL_STORE


class DevConfig(BaseConfig):
    """Local development: debug on, SQLite file database."""

    DEBUG = True

    def __init__(self) -> None:
        secret_key = os.environ.get("SECRET_KEY")
        pepper = os.environ.get("PEPPER")
        mfa_enc_key = os.environ.get("MFA_ENC_KEY")
        _validate_security_config("Development", secret_key, pepper, mfa_enc_key)

        self.SECRET_KEY = secret_key.strip()
        self.PASSWORD_PEPPER = pepper.strip()
        self.MFA_ENC_KEY = mfa_enc_key.strip()
        raw_db_url = os.environ.get("DATABASE_URL") or _DEFAULT_DB_URL
        self.SQLALCHEMY_DATABASE_URI = _resolve_database_url(raw_db_url)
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


class ProdConfig(BaseConfig):
    """Production: refuses to start without the mandatory secrets."""

    DEBUG = False
    SESSION_COOKIE_SECURE = True

    def __init__(self) -> None:
        secret_key = os.environ.get("SECRET_KEY")
        pepper = os.environ.get("PEPPER")
        mfa_enc_key = os.environ.get("MFA_ENC_KEY")
        raw_db_url = os.environ.get("DATABASE_URL")
        _validate_security_config(
            "Production",
            secret_key,
            pepper,
            mfa_enc_key,
            database_url=raw_db_url,
            require_database_url=True,
        )

        self.SECRET_KEY = secret_key.strip()
        self.PASSWORD_PEPPER = pepper.strip()
        self.MFA_ENC_KEY = mfa_enc_key.strip()
        self.SQLALCHEMY_DATABASE_URI = _resolve_database_url(raw_db_url)
        self.MODEL_STORE_DIR = _resolve_model_store(os.environ.get("MODEL_STORE_DIR"))


CONFIGS = {"dev": DevConfig, "test": TestConfig, "prod": ProdConfig}