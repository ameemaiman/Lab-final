"""Module 2 role tests."""

from app.extensions import db as _db
from app.models import User


def test_admin_without_mfa_redirected_to_setup(app, client, make_user, login):
    make_user("admin1", "Correct horse battery staple", role="admin", mfa=False)
    login("admin1", "Correct horse battery staple")
    # Hitting /admin/users or any other protected route redirects to /account/mfa/setup.
    for path in (
        "/dashboard",
        "/admin/users",
        "/admin/audit",
        "/admin/models",
        "/live",
        "/suites",
        "/runs",
        "/models",
        "/compare",
    ):
        r = client.get(path, follow_redirects=False)
        assert r.status_code == 302, f"Expected redirect for {path}, got {r.status_code}"
        assert "/account/mfa/setup" in r.headers["Location"]
    # Logout remains reachable before MFA enrolment.
    r_logout = client.post("/logout", follow_redirects=False)
    assert r_logout.status_code == 302
    assert "/login" in r_logout.headers["Location"]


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


def test_admin_without_mfa_can_load_static_css(app, client, make_user, login):
    make_user("admin_nomfa", "Correct horse battery staple", role="admin", mfa=False)
    login("admin_nomfa", "Correct horse battery staple")
    r = client.get("/static/style.css", follow_redirects=False)
    assert r.status_code == 200


def test_admin_actions_and_self_protection(app, client, make_user, login, totp_code):
    admin_id, admin_pwd, admin_secret = make_user(
        "admin3", "Correct horse battery staple", role="admin", mfa=True
    )
    target_id, target_pwd, _ = make_user(
        "target1", "Correct horse battery staple", role="analyst", mfa=False
    )

    login("admin3", admin_pwd)
    client.post("/login/mfa", data={"code": totp_code(admin_secret)})

    # Admin cannot demote or disable themselves.
    client.post(f"/admin/users/{admin_id}/role", data={"role": "analyst"})
    client.post(f"/admin/users/{admin_id}/disable")
    with app.app_context():
        me = _db.session.get(User, admin_id)
        assert me.role == "admin"
        assert me.active is True

    # Admin can promote, unlock, and disable another user.
    r = client.post(f"/admin/users/{target_id}/role", data={"role": "admin"}, follow_redirects=False)
    assert r.status_code == 302
    with app.app_context():
        assert _db.session.get(User, target_id).role == "admin"

    client.post(f"/admin/users/{target_id}/disable", follow_redirects=False)
    with app.app_context():
        assert _db.session.get(User, target_id).active is False

    # Disabled user cannot log in.
    client.post("/logout")
    r = login("target1", target_pwd)
    assert r.status_code == 401
    assert b"Invalid username or password." in r.data