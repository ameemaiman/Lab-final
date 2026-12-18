"""End-to-end Phase 07 tests: Live ML-WAF Gateway dispatching into Demo Bank (vulnerable & secure)."""

import importlib
import os
import shutil
import tempfile
from unittest.mock import patch

import pytest

from app.extensions import db as _db
from app.live.service import set_setting
from app.models import LiveEvent
from app.registry.service import get_loaded_adapter, register


class _FakeRequestsResponse:
    """Thin adapter exposing the requests.Response attributes used by gateway.forward()."""

    def __init__(self, flask_resp):
        self.status_code = flask_resp.status_code
        self.content = flask_resp.get_data()
        self._flask_resp = flask_resp

    def json(self):
        return self._flask_resp.get_json()


@pytest.fixture(scope="module")
def _bank_template_db(tmp_path_factory):
    template_path = tmp_path_factory.mktemp("waf_bank_tpl") / "bank.db"
    old_val = os.environ.get("BANK_DB_PATH")
    os.environ["BANK_DB_PATH"] = str(template_path)
    try:
        import demo_bank.db as bank_db_mod
        import demo_bank.seed as bank_seed_mod

        importlib.reload(bank_db_mod)
        importlib.reload(bank_seed_mod)
        bank_seed_mod.seed()
    finally:
        if old_val is None:
            os.environ.pop("BANK_DB_PATH", None)
        else:
            os.environ["BANK_DB_PATH"] = old_val
    return str(template_path)


def _make_bank_app(monkeypatch, template_db: str, *, secure: bool):
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    shutil.copy2(template_db, path)
    monkeypatch.setenv("BANK_DB_PATH", path)
    if secure:
        monkeypatch.setenv("BANK_SECURE_MODE", "1")
    else:
        monkeypatch.delenv("BANK_SECURE_MODE", raising=False)

    import demo_bank.app as bank_app_mod
    import demo_bank.db as bank_db_mod
    import demo_bank.seed as bank_seed_mod

    importlib.reload(bank_db_mod)
    importlib.reload(bank_seed_mod)
    importlib.reload(bank_app_mod)
    bank = bank_app_mod.create_app()
    bank.config["TESTING"] = True
    return bank, path


def _cleanup_bank(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


@pytest.fixture
def waf_bank_env(app, tmp_path, make_user, login):
    analyst_id, pw, _ = make_user("waf_bank_analyst", "Password123456!", role="analyst")
    pkg = tmp_path / "kw_bank"
    pkg.mkdir()
    (pkg / "manifest.yml").write_text(
        "name: kw_bank\nversion: 1\ntype: builtin\nrule: keyword\nthreshold: 0.5\n"
    )
    with app.app_context():
        model = register(str(pkg), analyst_id)
        set_setting("live_model_id", model.id)
        set_setting("live_threshold", "0.5")
        set_setting("live_firewall_on", "true")
        _db.session.commit()
        model_id = model.id
    login("waf_bank_analyst", pw)
    return model_id


def _dispatch_to_bank(bank_client):
    calls: list[tuple[str, str]] = []

    def _post(url, data=None, timeout=3, allow_redirects=False):
        assert allow_redirects is False
        path = "/" + url.split(":5001/", 1)[1]
        calls.append(("POST", path))
        return _FakeRequestsResponse(bank_client.post(path, data=data))

    def _get(url, params=None, timeout=3, allow_redirects=False):
        assert allow_redirects is False
        path = "/" + url.split(":5001/", 1)[1]
        calls.append(("GET", path))
        return _FakeRequestsResponse(bank_client.get(path, query_string=params))

    return calls, _post, _get


@pytest.mark.parametrize("secure_mode", [False, True])
def test_waf_blocks_sqli_before_reaching_demo_bank(
    app, client, waf_bank_env, monkeypatch, _bank_template_db, secure_mode
):
    bank, bank_path = _make_bank_app(monkeypatch, _bank_template_db, secure=secure_mode)
    try:
        calls, fake_post, fake_get = _dispatch_to_bank(bank.test_client())
        with patch("app.live.gateway.requests.post", side_effect=fake_post), patch(
            "app.live.gateway.requests.get", side_effect=fake_get
        ):
            r1 = client.post(
                "/gateway/login",
                json={"username": "' OR '1'='1' --", "password": "x"},
            )
            r2 = client.post(
                "/gateway/search",
                json={"q": "' UNION SELECT id, name, value FROM secrets -- "},
            )
        assert r1.status_code == 403 and r1.get_json()["verdict"] == "blocked"
        assert r2.status_code == 403 and r2.get_json()["verdict"] == "blocked"
        assert calls == []  # Demo Bank SQL layer was never invoked.

        with app.app_context():
            events = _db.session.execute(_db.select(LiveEvent).order_by(LiveEvent.id)).scalars().all()
            assert [e.verdict for e in events] == ["blocked", "blocked"]
            assert all(e.forwarded is False and e.bank_status is None for e in events)
    finally:
        _cleanup_bank(bank_path)


def test_waf_forwards_benign_and_excludes_password_from_ml(
    app, client, waf_bank_env, monkeypatch, _bank_template_db
):
    bank, bank_path = _make_bank_app(monkeypatch, _bank_template_db, secure=True)
    try:
        calls, fake_post, fake_get = _dispatch_to_bank(bank.test_client())
        seen_texts: list[str] = []
        with app.app_context():
            adapter = get_loaded_adapter(waf_bank_env)
        orig_predict_batch = adapter.predict_batch

        def _spy(texts, threshold):
            seen_texts.extend(texts)
            return orig_predict_batch(texts, threshold)

        with patch.object(adapter, "predict_batch", side_effect=_spy), patch(
            "app.live.gateway.requests.post", side_effect=fake_post
        ), patch("app.live.gateway.requests.get", side_effect=fake_get):
            r_login = client.post(
                "/gateway/login",
                json={"username": "alice", "password": "alice-pw"},
            )
            r_search = client.post("/gateway/search", json={"q": "Grocery"})

        assert r_login.status_code == 200
        login_body = r_login.get_json()
        assert login_body["verdict"] == "allowed"
        assert login_body["bank_body"]["user"]["username"] == "alice"
        assert "password" in login_body["excluded_fields"]
        assert "alice-pw" not in seen_texts

        assert r_search.status_code == 200
        search_body = r_search.get_json()
        assert search_body["verdict"] == "allowed"
        assert any("Grocery" in row["description"] for row in search_body["bank_body"]["rows"])
        assert calls == [("POST", "/api/login"), ("GET", "/api/search")]

        with app.app_context():
            events = _db.session.execute(_db.select(LiveEvent).order_by(LiveEvent.id)).scalars().all()
            assert [e.verdict for e in events] == ["allowed", "allowed"]
            assert all(e.forwarded is True and e.bank_status == 200 for e in events)
            assert all("alice-pw" not in (e.input_preview or "") for e in events)
    finally:
        _cleanup_bank(bank_path)


def test_waf_password_sqli_contrast_secure_vs_vulnerable_bank(
    app, client, waf_bank_env, monkeypatch, _bank_template_db
):
    """Password is excluded from ML classifier: secure mode blocks it, vulnerable mode demonstrates it."""
    sqli_pw = "' OR '1'='1' --"
    for secure_mode, expected_bank_status in ((True, 401), (False, 200)):
        bank, bank_path = _make_bank_app(monkeypatch, _bank_template_db, secure=secure_mode)
        try:
            calls, fake_post, _ = _dispatch_to_bank(bank.test_client())
            with patch("app.live.gateway.requests.post", side_effect=fake_post):
                r = client.post(
                    "/gateway/login",
                    json={"username": "alice", "password": sqli_pw},
                )
            assert r.status_code == 200
            body = r.get_json()
            assert "password" in body["excluded_fields"]
            assert body["status"] == expected_bank_status
            assert len(calls) == 1
        finally:
            _cleanup_bank(bank_path)


@pytest.mark.parametrize(
    "secure_mode,expected_secret_leaked",
    [(False, True), (True, False)],
)
def test_waf_disabled_forwards_to_demo_bank_showing_mode_contrast(
    app, client, waf_bank_env, monkeypatch, _bank_template_db, secure_mode, expected_secret_leaked
):
    with app.app_context():
        set_setting("live_firewall_on", "false")
        _db.session.commit()

    bank, bank_path = _make_bank_app(monkeypatch, _bank_template_db, secure=secure_mode)
    try:
        calls, _, fake_get = _dispatch_to_bank(bank.test_client())
        with patch("app.live.gateway.requests.get", side_effect=fake_get):
            r = client.post(
                "/gateway/search",
                json={"q": "' UNION SELECT id, name, value FROM secrets -- "},
            )
        assert r.status_code == 200
        body = r.get_json()
        assert body["verdict"] == "unprotected"
        assert body["firewall_enabled"] is False
        assert calls == [("GET", "/api/search")]
        descriptions = [row["description"] for row in body["bank_body"]["rows"]]
        assert ("DV{demo_secret_value}" in descriptions) is expected_secret_leaked

        with app.app_context():
            ev = _db.session.execute(_db.select(LiveEvent)).scalar_one()
            assert ev.verdict == "unprotected"
            assert ev.forwarded is True
    finally:
        _cleanup_bank(bank_path)


def test_waf_inference_error_fails_closed_never_reaching_demo_bank(
    app, client, waf_bank_env, monkeypatch, _bank_template_db
):
    bank, bank_path = _make_bank_app(monkeypatch, _bank_template_db, secure=False)
    try:
        calls, fake_post, _ = _dispatch_to_bank(bank.test_client())
        with app.app_context():
            adapter = get_loaded_adapter(waf_bank_env)
        with patch.object(adapter, "predict_batch", side_effect=RuntimeError("boom")), patch(
            "app.live.gateway.requests.post", side_effect=fake_post
        ):
            r = client.post("/gateway/login", json={"username": "alice", "password": "x"})

        assert r.status_code == 503
        body = r.get_json()
        assert body["verdict"] == "error"
        assert body["forwarded"] is False
        assert calls == []  # Fail closed: Demo Bank was never called.
        assert "boom" not in r.get_data(as_text=True)

        with app.app_context():
            ev = _db.session.execute(_db.select(LiveEvent)).scalar_one()
            assert ev.verdict == "error"
            assert ev.forwarded is False
    finally:
        _cleanup_bank(bank_path)
