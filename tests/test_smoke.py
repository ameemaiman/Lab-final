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