import pytest
from app.models import User, TestRun
from app.extensions import db as _db

def test_security_headers(client):
    """Ensure critical security headers are present on all responses."""
    r = client.get("/")
    assert "Content-Security-Policy" in r.headers
    assert "X-Content-Type-Options" in r.headers
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "Referrer-Policy" in r.headers
    assert "Permissions-Policy" in r.headers
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]


def test_hsts_in_prod_and_no_store_on_authenticated_pages(monkeypatch, client, make_user, login):
    from app import create_app

    monkeypatch.setenv("SECRET_KEY", "prod-header-test-secret-value-123456")
    monkeypatch.setenv("PEPPER", "prod-header-test-pepper-value-123456")
    monkeypatch.setenv("MFA_ENC_KEY", "kZ2m6n3v0Qb9wS1xT4yA7cE0gJ2lN5pR8uX1zB3dF6h=")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    prod_app = create_app("prod")
    r_prod = prod_app.test_client().get("/")
    assert "Strict-Transport-Security" in r_prod.headers

    _, pw, _ = make_user("cache_user", "Password123456!", role="analyst")
    login("cache_user", pw)
    r_auth = client.get("/dashboard")
    assert r_auth.status_code == 200
    assert "no-store" in r_auth.headers.get("Cache-Control", "")

def test_rate_limiting_on_login(client):
    """Hit the login endpoint 6 times to trigger the 5/minute limit."""
    for _ in range(5):
        client.post("/login", data={"username": "fake", "password": "fake"})
    
    r = client.post("/login", data={"username": "fake", "password": "fake"})
    assert r.status_code == 429 # Too Many Requests

def test_csrf_protection_on_post(client):
    """Ensure POST requests without CSRF tokens are rejected."""
    # Our TestConfig disables CSRF by default, so we create a new app instance with it ON
    from app import create_app
    app = create_app("test")
    app.config["WTF_CSRF_ENABLED"] = True
    with app.app_context():
        _db.create_all()
        c = app.test_client()
        r = c.post("/login", data={"username": "x", "password": "y"})
        assert r.status_code == 400 # Bad Request (CSRF validation failed)
        _db.session.remove()
        _db.drop_all()

def test_generic_error_page(client):
    """Force a 404 to ensure the custom error page renders safely."""
    r = client.get("/this-page-does-not-exist")
    assert r.status_code == 404
    assert b"Page not found" in r.data
    assert b"Traceback" not in r.data # Ensure no debug info leaks

def test_admin_route_protection(app, client, make_user, login):
    """An analyst must get 403 on admin routes."""
    user_id, pwd, _ = make_user("analyst_sec", "Password123456!", role="analyst")
    login("analyst_sec", pwd)
    
    r = client.get("/admin/users")
    assert r.status_code == 403