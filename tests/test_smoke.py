"""Module 0 smoke tests: health route, home page, config."""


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