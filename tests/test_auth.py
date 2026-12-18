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
    with app.app_context():
        user = _db.session.execute(_db.select(User).filter_by(username="bob")).scalar_one()
        assert user.role == "analyst"
        assert user.password_hash.startswith("$argon2id$")
        assert STRONG not in user.password_hash
        assert user.last_login_at is None

    r = client.post(
        "/login", data={"username": "bob", "password": STRONG}, follow_redirects=False
    )
    assert r.status_code == 302
    assert r.headers["Location"].endswith("/dashboard")
    with app.app_context():
        user = _db.session.execute(_db.select(User).filter_by(username="bob")).scalar_one()
        assert user.last_login_at is not None
        assert user.failed_login_count == 0


def test_hash_is_argon2id_and_contains_no_plaintext(app):
    with app.app_context():
        h = hash_password(STRONG, app.config["PASSWORD_PEPPER"])
        assert h.startswith("$argon2id$")
        assert STRONG not in h


def test_wrong_password_and_unknown_user_give_same_message(app, client, make_user):
    make_user("carol", STRONG)
    inactive_id, _, _ = make_user("inactive_u", STRONG)
    with app.app_context():
        u = _db.session.get(User, inactive_id)
        u.active = False
        _db.session.commit()

    r1 = client.post(
        "/login", data={"username": "carol", "password": "wrong wrong wrong"}
    )
    r2 = client.post(
        "/login", data={"username": "nobody", "password": "wrong wrong wrong"}
    )
    r3 = client.post(
        "/login", data={"username": "inactive_u", "password": STRONG}
    )
    for r in (r1, r2, r3):
        assert r.status_code == 401
        assert b"Invalid username or password." in r.data
    with app.app_context():
        carol = _db.session.execute(_db.select(User).filter_by(username="carol")).scalar_one()
        assert carol.failed_login_count == 1


def test_lockout_after_five_failures(app, client, make_user):
    make_user("dave", STRONG)
    for _ in range(5):
        client.post("/login", data={"username": "dave", "password": "bad password"})
    # Verify account lockout independently of the 5/min per-IP login rate limit.
    r = client.post(
        "/login",
        data={"username": "dave", "password": STRONG},
        environ_base={"REMOTE_ADDR": "10.0.0.2"},
    )
    assert r.status_code == 401
    assert b"Invalid username or password." in r.data
    with app.app_context():
        user = _db.session.execute(_db.select(User).filter_by(username="dave")).scalar_one()
        assert user.locked_until is not None
        # Once the lockout window expires, the correct password works again.
        user.locked_until = datetime.now(timezone.utc) - timedelta(seconds=1)
        _db.session.commit()
    r = client.post(
        "/login",
        data={"username": "dave", "password": STRONG},
        environ_base={"REMOTE_ADDR": "10.0.0.3"},
    )
    assert r.status_code == 302
    assert r.headers["Location"].endswith("/dashboard")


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


def test_duplicate_username_rejected(app, client):
    r1 = client.post(
        "/register",
        data={"username": "unique_user", "password": STRONG, "confirm": STRONG},
    )
    assert r1.status_code == 302

    for dup in ("unique_user", "UNIQUE_USER"):
        r2 = client.post(
            "/register",
            data={"username": dup, "password": STRONG, "confirm": STRONG},
        )
        assert r2.status_code == 400
        assert b"already taken" in r2.data

    with app.app_context():
        users = _db.session.execute(
            _db.select(User).where(_db.func.lower(User.username) == "unique_user")
        ).scalars().all()
        assert len(users) == 1


def test_register_ignores_role_override(app, client):
    r = client.post(
        "/register",
        data={
            "username": "wannabe_admin",
            "password": STRONG,
            "confirm": STRONG,
            "role": "admin",
            "is_admin": "true",
        },
        follow_redirects=False,
    )
    assert r.status_code == 302
    with app.app_context():
        user = _db.session.execute(
            _db.select(User).filter_by(username="wannabe_admin")
        ).scalar_one()
        assert user.role == "analyst"


def test_register_mismatched_passwords_and_bad_username_rejected(app, client):
    r = client.post(
        "/register",
        data={"username": "bad user!", "password": STRONG, "confirm": STRONG},
    )
    assert r.status_code == 400

    r = client.post(
        "/register",
        data={"username": "mismatch_u", "password": STRONG, "confirm": STRONG + "x"},
    )
    assert r.status_code == 400
    assert b"Passwords do not match." in r.data
    with app.app_context():
        assert _db.session.execute(
            _db.select(User).filter_by(username="mismatch_u")
        ).scalar_one_or_none() is None


def test_password_pepper_required_for_verification(app):
    with app.app_context():
        pepper = app.config["PASSWORD_PEPPER"]
        h = hash_password(STRONG, pepper)
        assert verify_password(STRONG, h, pepper) is True
        assert verify_password(STRONG, h, "wrong-pepper") is False
        assert verify_password(STRONG, h, "") is False


def test_password_policy_edge_cases():
    assert validate_password("a" * 11, "alice") is not None
    assert validate_password("a" * 12, "alice") is None
    assert validate_password("a" * 128, "alice") is None
    assert validate_password("a" * 129, "alice") is not None
    assert validate_password("Password1234", "alice") is not None
    assert validate_password("Alice_Alice_1", "alice_alice_1") is not None


def test_dummy_verify_uses_precomputed_hash(monkeypatch):
    from app.auth import security

    real_hasher = security._HASHER
    called = {"verify": False}

    class _SpyHasher:
        def hash(self, _password):
            raise AssertionError("dummy_verify must not hash a new password per request")

        def verify(self, stored_hash, password):
            called["verify"] = True
            assert stored_hash == security._DUMMY_HASH
            return real_hasher.verify(stored_hash, password)

    monkeypatch.setattr(security, "_HASHER", _SpyHasher())
    security.dummy_verify("any-pepper")
    assert called["verify"] is True


def test_session_fixation_prevented(app, client, make_user, login, totp_code):
    make_user("fix_plain", STRONG, mfa=False)
    with client.session_transaction() as sess:
        sess["attacker_marker"] = "pre-login-value"
    r = login("fix_plain", STRONG)
    assert r.status_code == 302
    with client.session_transaction() as sess:
        assert "attacker_marker" not in sess
        assert "login_at" in sess and "last_seen" in sess and "pwd_fp" in sess

    client.post("/logout")
    _, _, secret = make_user("fix_mfa", STRONG, mfa=True)
    with client.session_transaction() as sess:
        sess["attacker_marker"] = "pre-mfa-value"
    r = login("fix_mfa", STRONG)
    assert r.status_code == 302
    with client.session_transaction() as sess:
        assert "attacker_marker" not in sess
        assert "pending_user_id" in sess and "pending_pwd_fp" in sess
        sess["pending_extra"] = "should-be-cleared"
    r = client.post("/login/mfa", data={"code": totp_code(secret)}, follow_redirects=False)
    assert r.status_code == 302
    with client.session_transaction() as sess:
        assert "pending_extra" not in sess
        assert "pending_user_id" not in sess
        assert "pending_pwd_fp" not in sess


def test_session_invalidated_on_password_change(app, client, make_user, login):
    uid, _, _ = make_user("pwchg", STRONG)
    assert login("pwchg", STRONG).status_code == 302
    assert client.get("/dashboard").status_code == 200

    with app.app_context():
        user = _db.session.get(User, uid)
        user.password_hash = hash_password("A brand new strong password!", app.config["PASSWORD_PEPPER"])
        _db.session.commit()

    r = client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]


def test_session_invalidated_when_timestamps_missing_or_corrupt(app, client, make_user, login):
    make_user("badts", STRONG)
    assert login("badts", STRONG).status_code == 302
    with client.session_transaction() as sess:
        sess["login_at"] = "not-a-timestamp"
    r = client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]

    assert login("badts", STRONG).status_code == 302
    with client.session_transaction() as sess:
        sess.pop("last_seen", None)
    r = client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]


@pytest.mark.parametrize(
    "method,path",
    [
        ("GET", "/dashboard"),
        ("GET", "/account/mfa/setup"),
        ("GET", "/admin/users"),
        ("GET", "/admin/audit"),
        ("GET", "/admin/models"),
        ("GET", "/live"),
        ("GET", "/suites"),
        ("GET", "/runs"),
        ("GET", "/models"),
        ("GET", "/compare"),
        ("POST", "/gateway/login"),
        ("POST", "/gateway/search"),
    ],
)
def test_protected_routes_require_login(client, method, path):
    r = client.open(path, method=method, follow_redirects=False)
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]


@pytest.mark.parametrize(
    "path",
    [
        "/register",
        "/login",
        "/login/mfa",
        "/logout",
        "/account/mfa/setup",
        "/gateway/login",
        "/gateway/search",
    ],
)
def test_csrf_protection_on_auth_and_gateway_posts(path):
    app = create_app("test")
    app.config["WTF_CSRF_ENABLED"] = True
    with app.app_context():
        _db.create_all()
        c = app.test_client()
        r = c.post(path, data={}, follow_redirects=False)
        assert r.status_code == 400
        _db.session.remove()
        _db.drop_all()


def test_csrf_valid_token_allows_register_and_login():
    import re

    app = create_app("test")
    app.config["WTF_CSRF_ENABLED"] = True
    with app.app_context():
        _db.create_all()
        c = app.test_client()
        reg_page = c.get("/register")
        m = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', reg_page.data)
        assert m is not None
        r = c.post(
            "/register",
            data={
                "csrf_token": m.group(1).decode("ascii"),
                "username": "csrf_ok",
                "password": STRONG,
                "confirm": STRONG,
            },
            follow_redirects=False,
        )
        assert r.status_code == 302

        login_page = c.get("/login")
        m = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', login_page.data)
        assert m is not None
        r = c.post(
            "/login",
            data={
                "csrf_token": m.group(1).decode("ascii"),
                "username": "csrf_ok",
                "password": STRONG,
            },
            follow_redirects=False,
        )
        assert r.status_code == 302
        assert r.headers["Location"].endswith("/dashboard")
        _db.session.remove()
        _db.drop_all()


def test_rate_limiting_on_register_and_mfa(app, client, make_user, login):
    for i in range(3):
        client.post(
            "/register",
            data={"username": f"rl_{i}", "password": STRONG, "confirm": STRONG},
            environ_base={"REMOTE_ADDR": "10.0.1.1"},
        )
    r_reg = client.post(
        "/register",
        data={"username": "rl_3", "password": STRONG, "confirm": STRONG},
        environ_base={"REMOTE_ADDR": "10.0.1.1"},
    )
    assert r_reg.status_code == 429

    make_user("mfa_rl", STRONG, mfa=True)
    login("mfa_rl", STRONG)
    for _ in range(5):
        client.post(
            "/login/mfa",
            data={"code": "000000"},
            environ_base={"REMOTE_ADDR": "10.0.2.1"},
        )
    r_mfa = client.post(
        "/login/mfa",
        data={"code": "000000"},
        environ_base={"REMOTE_ADDR": "10.0.2.1"},
    )
    assert r_mfa.status_code == 429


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
    from app.models import AuditLog

    uid, _, _ = make_user("frank", STRONG)
    login("frank", STRONG)
    # GET on logout should be 405 Method Not Allowed.
    assert client.get("/logout").status_code == 405
    # POST without CSRF in TestConfig is fine, and logs out.
    r = client.post("/logout", follow_redirects=False)
    assert r.status_code == 302
    with client.session_transaction() as sess:
        assert "_user_id" not in sess
        assert "pwd_fp" not in sess
    with app.app_context():
        events = _db.session.execute(
            _db.select(AuditLog.event_type).filter_by(user_id=uid)
        ).scalars().all()
        assert "logout" in events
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
