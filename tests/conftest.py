"""Shared pytest fixtures."""

import pyotp
import pytest

from app import create_app
from app.auth.mfa import encrypt_secret, new_totp_secret
from app.auth.security import hash_password
from app.extensions import db as _db
from app.models import User


@pytest.fixture
def app():
    """Create a Test-config app with an in-memory database."""
    app = create_app("test")
    with app.app_context():
        _db.create_all()
        yield app
        _db.session.remove()
        _db.drop_all()


@pytest.fixture
def client(app):
    """Flask test client."""
    return app.test_client()


@pytest.fixture
def make_user(app):
    """Factory that creates a user; returns (user_id, password)."""

    def _make(username="alice", password="Correct horse battery staple", role="analyst", mfa=False):
        with app.app_context():
            secret = None
            if mfa:
                secret = new_totp_secret()
            user = User(
                username=username,
                password_hash=hash_password(password, app.config["PASSWORD_PEPPER"]),
                role=role,
                mfa_enabled=mfa,
                mfa_secret_encrypted=(
                    encrypt_secret(secret, app.config["MFA_ENC_KEY"]) if secret else None
                ),
                mfa_last_step=-1,
            )
            _db.session.add(user)
            _db.session.commit()
            return user.id, password, secret

    return _make


@pytest.fixture
def login(client):
    """Password-only login helper (first step)."""

    def _login(username, password):
        return client.post(
            "/login",
            data={"username": username, "password": password},
            follow_redirects=False,
        )

    return _login


@pytest.fixture
def totp_code():
    """Return a function that produces the current TOTP code for a secret."""

    def _code(secret: str) -> str:
        return pyotp.TOTP(secret).now()

    return _code