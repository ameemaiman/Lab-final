import pytest
from unittest.mock import patch
from app.models import LiveEvent, RegisteredModel
from app.extensions import db as _db
from app.registry.service import register
from app.live.service import set_setting


@pytest.fixture
def setup_live(app, tmp_path, make_user):
    user_id, _, _ = make_user("admin_live", "Password123456!", role="analyst")
    
    # Create a temp model package
    pkg = tmp_path / "test_kw"
    pkg.mkdir()
    (pkg / "manifest.yml").write_text("name: test_kw\nversion: 1\ntype: builtin\nrule: keyword\nthreshold: 0.5\n")
    
    with app.app_context():
        model = register(str(pkg), user_id)
        set_setting("live_model_id", model.id)
        set_setting("live_threshold", "0.5")
        set_setting("live_firewall_on", "true")
        _db.session.commit()
        return model.id


def test_gateway_blocks_malicious(app, client, setup_live, make_user, login):
    make_user("live_tester", "Password123456!", role="analyst", mfa=False)
    login("live_tester", "Password123456!")
    
    with patch("app.live.gateway.requests.post") as mock_post:
        r = client.post("/gateway/login", data={"username": "' OR 1=1 --", "password": "x"})
        assert r.status_code == 200
        assert b"BLOCKED BY ML-WAF" in r.data
        mock_post.assert_not_called()
        
    with app.app_context():
        ev = _db.session.execute(_db.select(LiveEvent)).scalar_one()
        assert ev.verdict == "blocked"
        assert ev.forwarded is False
        assert ev.input_preview != "x"  # Password must not be in preview


@patch("app.live.gateway.requests.post")
def test_gateway_allows_benign(mock_post, app, client, setup_live, make_user, login):
    mock_post.return_value.status_code = 200
    mock_post.return_value.json.return_value = {"user": {"username": "alice"}}
    
    make_user("live_tester2", "Password123456!", role="analyst", mfa=False)
    login("live_tester2", "Password123456!")
    
    r = client.post("/gateway/login", data={"username": "alice", "password": "alice-pw"})
    assert r.status_code == 200
    assert b"alice" in r.data  # Bank response shown
    mock_post.assert_called_once()
    
    with app.app_context():
        ev = _db.session.execute(_db.select(LiveEvent)).scalar_one()
        assert ev.verdict == "allowed"
        assert ev.forwarded is True


@patch("app.live.gateway.requests.get")
def test_firewall_off_forwards_everything(mock_get, app, client, setup_live, make_user, login):
    mock_get.return_value.status_code = 200
    mock_get.return_value.json.return_value = {"rows": []}
    
    make_user("live_tester3", "Password123456!", role="analyst", mfa=False)
    login("live_tester3", "Password123456!")
    
    with app.app_context():
        set_setting("live_firewall_on", "false")
        _db.session.commit()
        
    r = client.post("/gateway/search", data={"q": "' OR 1=1 --"})
    assert b"UNPROTECTED" in r.data
    mock_get.assert_called_once()
    
    with app.app_context():
        ev = _db.session.execute(_db.select(LiveEvent)).scalar_one()
        assert ev.verdict == "unprotected"


def test_anonymous_gateway_html_and_json(client):
    r_html = client.post("/gateway/login", data={"username": "a", "password": "b"}, follow_redirects=False)
    assert r_html.status_code == 302
    assert "/login" in r_html.headers["Location"]

    r_json = client.post("/gateway/search", json={"q": "hello"})
    assert r_json.status_code == 401
    assert r_json.get_json()["verdict"] == "error"


def test_password_excluded_from_classifier_and_logs(app, client, setup_live, make_user, login, caplog):
    from app.registry.service import get_loaded_adapter

    make_user("pw_excl", "Password123456!", role="analyst")
    login("pw_excl", "Password123456!")
    secret_pw = "SuperSecret!' OR 1=1 --"

    seen_texts: list[str] = []
    with app.app_context():
        adapter = get_loaded_adapter(setup_live)
    orig_predict_batch = adapter.predict_batch

    def _spy(texts, threshold):
        seen_texts.extend(texts)
        return orig_predict_batch(texts, threshold)

    with caplog.at_level("INFO", logger="mlwaf.gateway"):
        with patch.object(adapter, "predict_batch", side_effect=_spy):
            with patch("app.live.gateway.requests.post") as mock_post:
                mock_post.return_value.status_code = 200
                mock_post.return_value.json.return_value = {"user": {"username": "alice"}}
                r = client.post(
                    "/gateway/login",
                    json={"username": "alice", "password": secret_pw},
                )
                assert r.status_code == 200
                body = r.get_json()
                assert body["verdict"] == "allowed"
                assert "password" in body["excluded_fields"]
                assert [f["field"] for f in body["fields"]] == ["username"]
                mock_post.assert_called_once()

    assert seen_texts == ["alice"]
    assert secret_pw not in caplog.text
    with app.app_context():
        ev = _db.session.execute(_db.select(LiveEvent)).scalar_one()
        assert secret_pw not in (ev.input_preview or "")
        assert "username=alice" in (ev.input_preview or "")


def test_json_query_string_and_multiple_fields_inspection(app, client, setup_live, make_user, login):
    make_user("multi_u", "Password123456!", role="analyst")
    login("multi_u", "Password123456!")

    # Query string + form parameter: benign q, malicious filter -> blocked (403 JSON)!
    with patch("app.live.gateway.requests.get") as mock_get:
        r = client.post(
            "/gateway/search?q=coffee",
            data={"filter": "' OR 1=1 --"},
            headers={"Accept": "application/json"},
        )
        assert r.status_code == 403
        body = r.get_json()
        assert body["verdict"] == "blocked"
        assert body["forwarded"] is False
        assert body["request_id"]
        assert body["model"]["id"] == setup_live
        assert body["model"]["version"] == "1"
        by_field = {f["field"]: f for f in body["fields"]}
        assert by_field["q"]["blocked"] is False
        assert by_field["filter"]["blocked"] is True
        mock_get.assert_not_called()

    # JSON benign search allowed (200 JSON).
    with patch("app.live.gateway.requests.get") as mock_get:
        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = {"rows": []}
        r_ok = client.post("/gateway/search", json={"q": "coffee", "sort": "asc"})
        assert r_ok.status_code == 200
        body = r_ok.get_json()
        assert body["verdict"] == "allowed"
        assert body["forwarded"] is True
        assert body["firewall_enabled"] is True
        assert {f["field"] for f in body["fields"]} == {"q", "sort"}


def test_empty_malformed_and_oversized_requests_rejected(app, client, setup_live, make_user, login):
    make_user("bad_req_u", "Password123456!", role="analyst")
    login("bad_req_u", "Password123456!")

    # Empty JSON & malformed JSON & empty HTML form.
    assert client.post("/gateway/search", json={}).status_code == 400
    assert client.post(
        "/gateway/search",
        data="{not-json",
        content_type="application/json",
    ).status_code == 400
    assert client.post("/gateway/login", data={"username": "", "password": ""}).status_code == 400

    # Nested JSON rejected.
    assert client.post("/gateway/search", json={"q": "ok", "extra": {"a": 1}}).status_code == 400

    # Oversized field (>4096 chars) rejected with 413 and NOT forwarded.
    with patch("app.live.gateway.requests.get") as mock_get:
        r_big = client.post("/gateway/search", json={"q": "a" * 5000})
        assert r_big.status_code == 413
        assert r_big.get_json()["forwarded"] is False
        mock_get.assert_not_called()

    # Too many fields (>20) rejected with 413.
    many = {f"f{i}": "x" for i in range(25)}
    many["q"] = "ok"
    assert client.post("/gateway/search", json=many).status_code == 413


def test_missing_model_and_inference_failure_fail_closed(app, client, setup_live, make_user, login):
    from app.registry.service import get_loaded_adapter

    make_user("fail_closed_u", "Password123456!", role="analyst")
    login("fail_closed_u", "Password123456!")

    # 1. Missing active model -> 503, never forwarded, logged as verdict="error".
    with app.app_context():
        set_setting("live_model_id", "0")
        _db.session.commit()
    with patch("app.live.gateway.requests.get") as mock_get:
        r = client.post("/gateway/search", json={"q": "hello"})
        assert r.status_code == 503
        body = r.get_json()
        assert body["verdict"] == "error"
        assert body["forwarded"] is False
        mock_get.assert_not_called()

    # 2. Inference failure -> 503, never forwarded, internal filesystem path NOT leaked.
    with app.app_context():
        set_setting("live_model_id", str(setup_live))
        _db.session.commit()
        adapter = get_loaded_adapter(setup_live)
    with patch.object(adapter, "predict_batch", side_effect=RuntimeError(r"C:\secret\internal\weights.bin")):
        with patch("app.live.gateway.requests.get") as mock_get:
            r = client.post("/gateway/search", json={"q": "hello"})
            assert r.status_code == 503
            body = r.get_json()
            assert body["verdict"] == "error"
            assert body["forwarded"] is False
            assert "C:\\secret" not in body["message"]
            assert "weights.bin" not in body["message"]
            mock_get.assert_not_called()

    with app.app_context():
        events = _db.session.execute(_db.select(LiveEvent).order_by(LiveEvent.id)).scalars().all()
        assert [e.verdict for e in events] == ["error", "error"]
        assert all(not e.forwarded for e in events)


def test_threshold_boundary_and_logging_failure_keeps_block(
    app, client, setup_live, make_user, login, caplog
):
    from sqlalchemy.exc import SQLAlchemyError

    make_user("bound_u", "Password123456!", role="analyst")
    login("bound_u", "Password123456!")

    # Keyword model scores benign "hello" at 0.05; threshold 0.05 => blocked (score >= threshold).
    with app.app_context():
        set_setting("live_threshold", "0.05")
        _db.session.commit()
    with patch("app.live.gateway.requests.get") as mock_get:
        r_eq = client.post("/gateway/search", json={"q": "hello"})
        assert r_eq.status_code == 403
        assert r_eq.get_json()["verdict"] == "blocked"
        mock_get.assert_not_called()

    # Threshold 0.06 => allowed (0.05 < 0.06).
    with app.app_context():
        set_setting("live_threshold", "0.06")
        _db.session.commit()
    with patch("app.live.gateway.requests.get") as mock_get:
        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = {"rows": []}
        r_lt = client.post("/gateway/search", json={"q": "hello"})
        assert r_lt.status_code == 200
        assert r_lt.get_json()["verdict"] == "allowed"
        mock_get.assert_called_once()

    # Control chars sanitized in preview + logging DB failure MUST NOT turn block into allow.
    with caplog.at_level("INFO", logger="mlwaf.gateway"):
        with patch("app.live.gateway.db.session.commit", side_effect=SQLAlchemyError("db down")):
            with patch("app.live.gateway.requests.get") as mock_get:
                r_blk = client.post("/gateway/search", json={"q": "' OR 1=1 --\r\nFAKE_LOG"})
                assert r_blk.status_code == 403
                assert r_blk.get_json()["verdict"] == "blocked"
                assert r_blk.get_json()["forwarded"] is False
                mock_get.assert_not_called()
    assert "\r\n" not in caplog.text


def test_concurrent_firewall_config_snapshot_consistency(app, setup_live):
    import threading
    from app.live.service import (
        commit_firewall_settings,
        get_firewall_snapshot,
        update_firewall_settings,
    )

    # Writer flips atomically between (model_id=setup_live, threshold=0.25, on=True)
    # and (model_id=0, threshold=0.85, on=False); readers must NEVER see a mixed pair!
    errors: list[str] = []
    stop = threading.Event()

    def _writer():
        for i in range(40):
            try:
                with app.app_context():
                    if i % 2 == 0:
                        update_firewall_settings(model_id=setup_live, threshold=0.25, firewall_on=True, lab_enabled=True)
                    else:
                        update_firewall_settings(model_id=0, threshold=0.85, firewall_on=False, lab_enabled=True)
                    commit_firewall_settings()
            except Exception as exc:
                errors.append(f"writer:{exc}")
        stop.set()

    def _reader():
        while not stop.is_set():
            try:
                with app.app_context():
                    snap = get_firewall_snapshot()
                    if snap.config_error:
                        errors.append(f"config_error:{snap.config_error}")
                    valid_a = snap.firewall_on is True and snap.model_id == setup_live and snap.threshold == 0.25
                    valid_b = snap.firewall_on is False and snap.model_id is None and snap.threshold == 0.85
                    valid_init = snap.firewall_on is True and snap.model_id == setup_live and snap.threshold == 0.5
                    if not (valid_a or valid_b or valid_init):
                        errors.append(f"partial_snapshot:{snap}")
            except Exception as exc:
                errors.append(f"reader:{exc}")

    t_w = threading.Thread(target=_writer)
    readers = [threading.Thread(target=_reader) for _ in range(3)]
    for t in readers:
        t.start()
    t_w.start()
    t_w.join(timeout=15)
    stop.set()
    for t in readers:
        t.join(timeout=15)
    assert errors == [], errors


def test_analyst_cannot_change_firewall_settings_from_live_gateway(app, client, setup_live, make_user, login):
    make_user("no_cfg_analyst", "Password123456!", role="analyst")
    login("no_cfg_analyst", "Password123456!")
    r = client.post(
        "/live/settings",
        data={"model_id": "0", "threshold": "0.9", "lab_enabled": "y"},
        follow_redirects=False,
    )
    assert r.status_code == 403