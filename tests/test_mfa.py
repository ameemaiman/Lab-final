"""Module 2 MFA tests."""

import pytest

from app.auth.mfa import (
    decrypt_secret,
    encrypt_secret,
    hash_recovery_code,
    new_totp_secret,
)
from app.extensions import db as _db
from app.models import RecoveryCode, User


def test_pending_session_cannot_reach_dashboard(app, client, make_user, login):
    make_user("p1", "Correct horse battery staple", mfa=True)
    login("p1", "Correct horse battery staple")
    # Not yet MFA-verified -> dashboard redirects to login (Flask-Login sees no user).
    r = client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]


def test_valid_totp_completes_login_and_reuse_is_rejected(
    app, client, make_user, login, totp_code
):
    _, pwd, secret = make_user("m1", "Correct horse battery staple", mfa=True)
    login("m1", pwd)
    code = totp_code(secret)
    r = client.post("/login/mfa", data={"code": code}, follow_redirects=False)
    assert r.status_code == 302
    assert "/dashboard" in r.headers["Location"]
    # Log out, try the same code again.
    client.post("/logout")
    login("m1", pwd)
    r = client.post("/login/mfa", data={"code": code})
    assert b"Invalid code." in r.data


def test_recovery_code_works_once(app, client, make_user, login):
    user_id, pwd, _ = make_user("r1", "Correct horse battery staple", mfa=True)
    with app.app_context():
        # Issue one known recovery code.
        raw = "abcdef0123456789"
        _db.session.add(
            RecoveryCode(user_id=user_id, code_hash=hash_recovery_code(raw))
        )
        _db.session.commit()

    login("r1", pwd)
    r = client.post("/login/mfa", data={"code": raw}, follow_redirects=False)
    assert r.status_code == 302
    client.post("/logout")

    login("r1", pwd)
    r = client.post("/login/mfa", data={"code": raw})
    assert b"Invalid code." in r.data


def test_secret_is_encrypted_at_rest(app, make_user):
    user_id, _, secret = make_user("s1", "Correct horse battery staple", mfa=True)
    with app.app_context():
        user = _db.session.get(User, user_id)
        assert secret not in (user.mfa_secret_encrypted or "")
        assert decrypt_secret(user.mfa_secret_encrypted, app.config["MFA_ENC_KEY"]) == secret


def test_pending_expiry(app, client, make_user, login):
    make_user("e1", "Correct horse battery staple", mfa=True)
    login("e1", "Correct horse battery staple")
    with client.session_transaction() as sess:
        sess["pending_started"] = "2000-01-01T00:00:00+00:00"
    r = client.post("/login/mfa", data={"code": "000000"}, follow_redirects=False)
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]


def test_mfa_enrolment_flow(app, client, make_user, login, totp_code):
    import re

    user_id, pwd, _ = make_user("enrol1", "Correct horse battery staple", mfa=False)
    login("enrol1", pwd)

    r = client.get("/account/mfa/setup")
    assert r.status_code == 200
    assert b"data:image/png;base64," in r.data
    m = re.search(rb'<pre class="mfa-secret">([A-Z2-7]+)</pre>', r.data)
    assert m is not None
    secret = m.group(1).decode("ascii")

    r = client.post("/account/mfa/setup", data={"code": totp_code(secret)})
    assert r.status_code == 200
    assert b"MFA enabled" in r.data
    codes = re.findall(rb"<li><code>([0-9a-f]{16})</code></li>", r.data)
    assert len(codes) == 8

    with app.app_context():
        user = _db.session.get(User, user_id)
        assert user.mfa_enabled is True
        assert secret not in (user.mfa_secret_encrypted or "")

    # Log out and verify one of the issued recovery codes works.
    client.post("/logout")
    login("enrol1", pwd)
    r = client.post(
        "/login/mfa", data={"code": codes[0].decode("ascii")}, follow_redirects=False
    )
    assert r.status_code == 302
    assert "/dashboard" in r.headers["Location"]


def test_mfa_lockout_not_reset_by_password_relogin(app, client, make_user, login):
    user_id, pwd, _ = make_user("mfalock", "Correct horse battery staple", mfa=True)
    login("mfalock", pwd)
    for _ in range(4):
        r = client.post("/login/mfa", data={"code": "000000"})
        assert r.status_code == 401

    # Re-entering the password must not reset the failed MFA attempt counter.
    r = login("mfalock", pwd)
    assert r.status_code == 302
    r = client.post("/login/mfa", data={"code": "000000"})
    assert r.status_code == 401

    with app.app_context():
        user = _db.session.get(User, user_id)
        assert user.is_locked() is True