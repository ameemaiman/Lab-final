"""Module 1 tests: registration, login, lockout, CSRF, ownership."""

from datetime import datetime, timedelta, timezone

import pytest

from app import create_app
from app.auth.security import hash_password, validate_password, verify_password
from app.extensions import db as _db
from app.models import User


STRONG = "Correct horse battery staple"


def test_register_then_login(app, client):
    r = client.post(
        "/register",
        data={"username": "bob", "password": STRONG, "confirm": STRONG},
        follow_redirects=True,
    )
    assert r.status_code == 200
    r = client.post(
        "/login", data={"username": "bob", "password": STRONG}, follow_redirects=False
    )
    assert r.status_code == 302
    assert r.headers["Location"].endswith("/dashboard")


def test_hash_is_argon2id_and_contains_no_plaintext(app):
    with app.app_context():
        h = hash_password(STRONG, app.config["PASSWORD_PEPPER"])
        assert h.startswith("$argon2id$")
        assert STRONG not in h


def test_wrong_password_and_unknown_user_give_same_message(app, client, make_user):
    make_user("carol", STRONG)
    r1 = client.post(
        "/login", data={"username": "carol", "password": "wrong wrong wrong"}
    )
    r2 = client.post(
        "/login", data={"username": "nobody", "password": "wrong wrong wrong"}
    )
    assert b"Invalid username or password." in r1.data
    assert b"Invalid username or password." in r2.data


def test_lockout_after_five_failures(app, client, make_user):
    make_user("dave", STRONG)
    for _ in range(5):
        client.post("/login", data={"username": "dave", "password": "bad password"})
    # Even the correct password now returns the generic message.
    r = client.post("/login", data={"username": "dave", "password": STRONG})
    assert b"Invalid username or password." in r.data
    with app.app_context():
        user = _db.session.execute(_db.select(User).filter_by(username="dave")).scalar_one()
        assert user.locked_until is not None


def test_weak_and_common_passwords_rejected(app, client):
    for pwd in ("short", "password1234"):
        r = client.post(
            "/register",
            data={"username": "erin", "password": pwd, "confirm": pwd},
        )
        assert r.status_code == 400


def test_password_equal_to_username_rejected(app):
    with app.app_context():
        assert validate_password("erin_erin_erin", "erin_erin_erin") is not None


def test_dashboard_requires_login(client):
    r = client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]


def test_csrf_rejection_when_enabled():
    # Build a separate app with CSRF enabled.
    from app.config import TestConfig

    class CsrfTestConfig(TestConfig):
        WTF_CSRF_ENABLED = True

    app = create_app("test")
    app.config["WTF_CSRF_ENABLED"] = True
    with app.app_context():
        _db.create_all()
        client = app.test_client()
        r = client.post(
            "/login", data={"username": "x", "password": "y"}, follow_redirects=False
        )
        assert r.status_code == 400
        _db.session.remove()
        _db.drop_all()


def test_logout_is_post_only(app, client, make_user, login):
    make_user("frank", STRONG)
    login("frank", STRONG)
    # GET on logout should be 405 Method Not Allowed.
    assert client.get("/logout").status_code == 405
    # POST without CSRF in TestConfig is fine, and logs out.
    r = client.post("/logout", follow_redirects=False)
    assert r.status_code == 302
    # Dashboard is again protected.
    r = client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 302


def test_rehash_on_login(app, make_user, client):
    """A user whose hash uses weaker params gets rehashed at login."""
    from argon2 import PasswordHasher

    from app.auth.security import _peppered

    weak_hasher = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
    make_user("gina", STRONG)
    with app.app_context():
        user = _db.session.execute(_db.select(User).filter_by(username="gina")).scalar_one()
        old = weak_hasher.hash(_peppered(STRONG, app.config["PASSWORD_PEPPER"]))
        user.password_hash = old
        _db.session.commit()

    r = client.post("/login", data={"username": "gina", "password": STRONG}, follow_redirects=False)
    assert r.status_code == 302
    with app.app_context():
        user = _db.session.execute(_db.select(User).filter_by(username="gina")).scalar_one()
        assert user.password_hash != old
        assert user.password_hash.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
        assert verify_password(STRONG, user.password_hash, app.config["PASSWORD_PEPPER"])


def test_idle_timeout_and_absolute_lifetime(app, client, make_user, login):
    make_user("timed", STRONG)
    r = login("timed", STRONG)
    assert r.status_code == 302
    set_cookie = r.headers.get("Set-Cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Strict" in set_cookie

    # Idle timeout expires session.
    with client.session_transaction() as sess:
        sess["last_seen"] = (datetime.now(timezone.utc) - timedelta(minutes=31)).isoformat()
    r = client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]

    # Re-login and simulate exceeding the 8-hour absolute lifetime while staying active.
    login("timed", STRONG)
    with client.session_transaction() as sess:
        sess["login_at"] = (datetime.now(timezone.utc) - timedelta(hours=9)).isoformat()
        sess["last_seen"] = datetime.now(timezone.utc).isoformat()
    r = client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]