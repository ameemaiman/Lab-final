"""Module 0 smoke tests: health route, home page, config."""

import pytest

from app import create_app


def test_health_returns_ok_json(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}


def test_home_page_returns_200(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"ML-WAF Test Bench" in resp.data


def test_test_config_uses_in_memory_database(app):
    assert app.config["SQLALCHEMY_DATABASE_URI"] == "sqlite:///:memory:"
    assert app.config["TESTING"] is True
    assert app.config["DEBUG"] is False


def test_prod_config_requires_secrets(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "")
    monkeypatch.setenv("PEPPER", "")
    monkeypatch.setenv("MFA_ENC_KEY", "")
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app("prod")


def test_dev_config_reads_env(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "dev-secret-from-env")
    monkeypatch.setenv("PEPPER", "dev-pepper-from-env")
    monkeypatch.setenv("MFA_ENC_KEY", "kZ2m6n3v0Qb9wS1xT4yA7cE0gJ2lN5pR8uX1zB3dF6h=")
    dev_app = create_app("dev")
    assert dev_app.config["DEBUG"] is True
    assert dev_app.config["SECRET_KEY"] == "dev-secret-from-env"
    assert dev_app.config["PASSWORD_PEPPER"] == "dev-pepper-from-env"
    assert dev_app.config["MFA_ENC_KEY"] == "kZ2m6n3v0Qb9wS1xT4yA7cE0gJ2lN5pR8uX1zB3dF6h="


def test_dev_config_requires_valid_secrets(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "")
    monkeypatch.setenv("PEPPER", "change-me-to-another-long-random-string")
    monkeypatch.setenv("MFA_ENC_KEY", "not-a-fernet-key")
    with pytest.raises(RuntimeError, match="SECRET_KEY") as exc_info:
        create_app("dev")
    msg = str(exc_info.value)
    assert "PEPPER" in msg
    assert "MFA_ENC_KEY" in msg


def test_paths_independent_of_cwd(monkeypatch, tmp_path):
    import os
    from app.config import _DEFAULT_INSTANCE_DIR, _DEFAULT_MODEL_STORE

    monkeypatch.setenv("SECRET_KEY", "dev-secret-from-env")
    monkeypatch.setenv("PEPPER", "dev-pepper-from-env")
    monkeypatch.setenv("MFA_ENC_KEY", "kZ2m6n3v0Qb9wS1xT4yA7cE0gJ2lN5pR8uX1zB3dF6h=")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///testbench.db")
    monkeypatch.delenv("MODEL_STORE_DIR", raising=False)
    monkeypatch.chdir(tmp_path)

    dev_app = create_app("dev")
    expected_db = os.path.abspath(os.path.join(_DEFAULT_INSTANCE_DIR, "testbench.db")).replace("\\", "/")
    assert dev_app.config["SQLALCHEMY_DATABASE_URI"].replace("\\", "/").endswith(expected_db)
    assert os.path.abspath(dev_app.config["MODEL_STORE_DIR"]) == os.path.abspath(_DEFAULT_MODEL_STORE)

    test_app = create_app("test")
    assert os.path.abspath(test_app.config["MODEL_STORE_DIR"]) == os.path.abspath(_DEFAULT_MODEL_STORE)


def test_no_duplicate_route_methods(app):
    from collections import defaultdict

    seen = defaultdict(list)
    for rule in app.url_map.iter_rules():
        for method in rule.methods:
            if method in ("HEAD", "OPTIONS"):
                continue
            seen[(rule.rule, method)].append(rule.endpoint)
    dups = {k: v for k, v in seen.items() if len(v) > 1}
    assert dups == {}


def test_session_cookie_settings_dev_and_prod(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "dev-secret-from-env")
    monkeypatch.setenv("PEPPER", "dev-pepper-from-env")
    monkeypatch.setenv("MFA_ENC_KEY", "kZ2m6n3v0Qb9wS1xT4yA7cE0gJ2lN5pR8uX1zB3dF6h=")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")

    dev_app = create_app("dev")
    assert dev_app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert dev_app.config["SESSION_COOKIE_SAMESITE"] == "Strict"
    assert dev_app.config["SESSION_COOKIE_SECURE"] is False

    prod_app = create_app("prod")
    assert prod_app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert prod_app.config["SESSION_COOKIE_SAMESITE"] == "Strict"
    assert prod_app.config["SESSION_COOKIE_SECURE"] is True


def test_prod_config_requires_database_url_and_valid_fernet_key(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "   ")
    monkeypatch.setenv("PEPPER", "valid-pepper-value")
    monkeypatch.setenv("MFA_ENC_KEY", "invalid-key")
    monkeypatch.setenv("DATABASE_URL", "")
    with pytest.raises(RuntimeError) as exc_info:
        create_app("prod")
    msg = str(exc_info.value)
    assert "SECRET_KEY" in msg
    assert "MFA_ENC_KEY" in msg
    assert "DATABASE_URL" in msg