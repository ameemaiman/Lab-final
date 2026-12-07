"""Module 2 role tests."""

from app.extensions import db as _db
from app.models import User


def test_admin_without_mfa_redirected_to_setup(app, client, make_user, login):
    make_user("admin1", "Correct horse battery staple", role="admin", mfa=False)
    login("admin1", "Correct horse battery staple")
    # Hitting /admin/users should redirect to /account/mfa/setup.
    r = client.get("/admin/users", follow_redirects=False)
    assert r.status_code == 302
    assert "/account/mfa/setup" in r.headers["Location"]


def test_analyst_gets_403_on_admin_routes(app, client, make_user, login):
    make_user("analyst1", "Correct horse battery staple", role="analyst", mfa=False)
    login("analyst1", "Correct horse battery staple")
    r = client.get("/admin/users", follow_redirects=False)
    assert r.status_code == 403


def test_anonymous_redirected_to_login(app, client):
    r = client.get("/admin/users", follow_redirects=False)
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]


def test_admin_can_list_users_once_mfa_enabled(
    app, client, make_user, login, totp_code
):
    # Create the admin WITH MFA so we have its secret for the TOTP step.
    _, pwd, admin_secret = make_user(
        "admin2", "Correct horse battery staple", role="admin", mfa=True
    )
    # A second, unrelated user (an analyst) so the table has more than one row.
    make_user("analystX", "Correct horse battery staple", role="analyst", mfa=False)

    login("admin2", pwd)
    r = client.post(
        "/login/mfa",
        data={"code": totp_code(admin_secret)},
        follow_redirects=False,
    )
    assert r.status_code == 302
    r = client.get("/admin/users", follow_redirects=False)
    assert r.status_code == 200
    assert b"admin2" in r.data
    assert b"analystX" in r.data