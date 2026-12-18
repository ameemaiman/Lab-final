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


def test_mfa_setup_refresh_preserves_pending_secret_and_blocks_replay(
    app, client, make_user, login, totp_code
):
    import re

    _, pwd, _ = make_user("enrol_refresh", "Correct horse battery staple", mfa=False)
    login("enrol_refresh", pwd)

    r1 = client.get("/account/mfa/setup")
    r2 = client.get("/account/mfa/setup")
    assert r1.status_code == 200 and r2.status_code == 200
    s1 = re.search(rb'<pre class="mfa-secret">([A-Z2-7]+)</pre>', r1.data).group(1).decode("ascii")
    s2 = re.search(rb'<pre class="mfa-secret">([A-Z2-7]+)</pre>', r2.data).group(1).decode("ascii")
    assert s1 == s2

    # Invalid code fails with 400 and preserves the same pending secret.
    r_bad = client.post("/account/mfa/setup", data={"code": "000000"})
    assert r_bad.status_code == 400
    s_bad = re.search(rb'<pre class="mfa-secret">([A-Z2-7]+)</pre>', r_bad.data).group(1).decode("ascii")
    assert s_bad == s1

    code = totp_code(s1)
    r_ok = client.post("/account/mfa/setup", data={"code": code})
    assert r_ok.status_code == 200
    assert b"MFA enabled" in r_ok.data

    # Enrolment TOTP code cannot be replayed immediately on login.
    client.post("/logout")
    login("enrol_refresh", pwd)
    r_replay = client.post("/login/mfa", data={"code": code})
    assert r_replay.status_code == 401
    assert b"Invalid code." in r_replay.data


def test_invalid_totp_codes_and_replay_window(app, client, make_user, login):
    import time
    import pyotp
    from app.auth.mfa import verify_totp

    _, pwd, secret = make_user("totp_invalid", "Correct horse battery staple", mfa=True)
    login("totp_invalid", pwd)

    r_short = client.post("/login/mfa", data={"code": "abc"})
    assert r_short.status_code == 400

    r_wrong = client.post("/login/mfa", data={"code": "000000"})
    assert r_wrong.status_code == 401
    assert b"Invalid code." in r_wrong.data

    totp = pyotp.TOTP(secret)
    current_step = int(time.time()) // 30
    prev_code = totp.generate_otp(current_step - 1)
    ok, _ = verify_totp(secret, prev_code, last_step=current_step)
    assert ok is False
    ok_non_digit, _ = verify_totp(secret, "abcdef", last_step=-1)
    assert ok_non_digit is False


def test_recovery_codes_hashed_at_rest_and_invalid_rejected(app, client, make_user, login):
    user_id, pwd, _ = make_user("rc_hash", "Correct horse battery staple", mfa=True)
    raw = "0123456789abcdef"
    with app.app_context():
        _db.session.add(RecoveryCode(user_id=user_id, code_hash=hash_recovery_code(raw)))
        _db.session.commit()
        stored = _db.session.execute(
            _db.select(RecoveryCode).filter_by(user_id=user_id)
        ).scalar_one()
        assert stored.code_hash != raw
        assert len(stored.code_hash) == 64

    login("rc_hash", pwd)
    r = client.post("/login/mfa", data={"code": "fedcba9876543210"})
    assert r.status_code == 401
    assert b"Invalid code." in r.data


def test_mfa_key_validation_strict():
    from cryptography.fernet import Fernet

    valid_key = Fernet.generate_key().decode("ascii")
    other_key = Fernet.generate_key().decode("ascii")
    secret = new_totp_secret()
    token = encrypt_secret(secret, valid_key)
    assert decrypt_secret(token, valid_key) == secret

    for bad_key in ("", "   ", "not-a-valid-fernet-key"):
        with pytest.raises(ValueError):
            encrypt_secret(secret, bad_key)
        with pytest.raises(ValueError):
            decrypt_secret(token, bad_key)

    with pytest.raises(ValueError, match="could not be decrypted"):
        decrypt_secret(token, other_key)
    with pytest.raises(ValueError, match="could not be decrypted"):
        decrypt_secret("not-a-fernet-token", valid_key)


def test_qr_code_is_valid_png_and_otpauth_uri():
    import base64
    from app.auth.mfa import provisioning_uri, qr_data_uri

    secret = new_totp_secret()
    uri = provisioning_uri(secret, "alice")
    assert uri.startswith("otpauth://totp/")
    assert "alice" in uri
    assert secret in uri

    data_uri = qr_data_uri(uri)
    assert data_uri.startswith("data:image/png;base64,")
    png_bytes = base64.b64decode(data_uri.split(",", 1)[1])
    assert png_bytes.startswith(b"\x89PNG\r\n\x1a\n")