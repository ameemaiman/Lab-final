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