"""Regression tests for QA audit fixes (startup, caching, deletion, UI reporting)."""

import json
import subprocess
import sys

import requests

from app.extensions import db as _db
from app.live.gateway import handle_request
from app.live.service import get_setting, set_setting
from app.models import (
    AuditLog,
    LiveEvent,
    RegisteredModel,
    SuiteSample,
    TestResult,
    TestRun,
    TestSuite,
)
from app.registry import service as reg_service


def _make_keyword_pkg(tmp_path, name="qa_kw", version="1", rule="keyword"):
    store = tmp_path / "store"
    pkg = store / name / version
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "manifest.yml").write_text(
        f"name: {name}\nversion: {version}\ntype: builtin\nrule: {rule}\nthreshold: 0.5\n",
        encoding="utf-8",
    )
    return store, pkg


def _admin_login(client, login, totp_code, username, password, secret):
    login(username, password)
    client.post("/login/mfa", data={"code": totp_code(secret)})


def test_loader_does_not_eagerly_import_heavy_ml_libs():
    """Importing app.plugins.loader must not eagerly pull in torch/transformers/sklearn/onnxruntime."""
    code = (
        "import sys; import app.plugins.loader; "
        "loaded = [m for m in ('torch', 'transformers', 'sklearn', 'onnxruntime') if m in sys.modules]; "
        "assert not loaded, f'Eagerly imported: {loaded}'"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_register_populates_adapter_cache(app, tmp_path, monkeypatch, make_user):
    """First get_loaded_adapter() after register() reuses the validated adapter without reloading."""
    reg_service._cache.clear()
    store, pkg = _make_keyword_pkg(tmp_path, name="qa_cached")
    monkeypatch.setitem(app.config, "MODEL_STORE_DIR", str(store))
    admin_id, _, _ = make_user("qa_cache_admin", "StrongPass!123", role="admin", mfa=True)

    calls = []
    real_get_adapter = reg_service.get_adapter

    def counting_get_adapter(manifest, package_dir):
        calls.append(package_dir)
        return real_get_adapter(manifest, package_dir)

    monkeypatch.setattr(reg_service, "get_adapter", counting_get_adapter)

    with app.app_context():
        model = reg_service.register(str(pkg), admin_id)
        assert len(calls) == 1
        adapter = reg_service.get_loaded_adapter(model.id)
        assert adapter is not None
        assert len(calls) == 1  # Cache hit: did not reload from disk.


def test_delete_model_with_live_events_only_detaches_and_preserves_history(
    app, client, make_user, login, totp_code, tmp_path, monkeypatch
):
    """Models referenced only by LiveEvents can be removed while preserving event history."""
    store, pkg = _make_keyword_pkg(tmp_path, name="qa_detach")
    monkeypatch.setitem(app.config, "MODEL_STORE_DIR", str(store))
    admin_id, admin_pw, admin_secret = make_user(
        "qa_del_admin", "StrongPass!123", role="admin", mfa=True
    )

    with app.app_context():
        model = reg_service.register(str(pkg), admin_id)
        mid = model.id
        ev = LiveEvent(
            user_id=admin_id,
            model_id=mid,
            endpoint="search",
            input_preview="[abc] q=hello",
            score=0.05,
            verdict="allowed",
            forwarded=True,
            bank_status=200,
            latency_ms=4,
        )
        _db.session.add(ev)
        set_setting("live_model_id", mid)
        _db.session.commit()
        ev_id = ev.id

    _admin_login(client, login, totp_code, "qa_del_admin", admin_pw, admin_secret)
    resp = client.post(f"/admin/models/{mid}/delete", follow_redirects=True)
    assert resp.status_code == 200
    assert b"removed from registry" in resp.data
    assert b"1 historical live event(s) kept" in resp.data

    with app.app_context():
        assert _db.session.get(RegisteredModel, mid) is None
        kept = _db.session.get(LiveEvent, ev_id)
        assert kept is not None
        assert kept.model_id is None
        assert kept.input_preview == "[abc] q=hello"
        assert kept.verdict == "allowed"
        assert get_setting("live_model_id") == "0"
        audit = _db.session.execute(
            _db.select(AuditLog)
            .where(AuditLog.event_type == "model_removed")
            .order_by(AuditLog.id.desc())
        ).scalars().first()
        assert audit is not None
        details = json.loads(audit.details)
        assert details["detached_live_events"] == 1
        assert details["cleared_live_model_setting"] is True


def test_admin_try_disabled_model_redirects_analyst_gets_403(
    app, client, make_user, login, totp_code, tmp_path, monkeypatch
):
    """Admin visiting GET /models/<disabled>/try is redirected; Analyst still gets 403."""
    store, pkg = _make_keyword_pkg(tmp_path, name="qa_disabled")
    monkeypatch.setitem(app.config, "MODEL_STORE_DIR", str(store))
    admin_id, admin_pw, admin_secret = make_user(
        "qa_try_admin", "StrongPass!123", role="admin", mfa=True
    )
    _, analyst_pw, _ = make_user("qa_try_analyst", "StrongPass!123", role="analyst", mfa=False)

    with app.app_context():
        model = reg_service.register(str(pkg), admin_id)
        model.status = "disabled"
        _db.session.commit()
        mid = model.id

    _admin_login(client, login, totp_code, "qa_try_admin", admin_pw, admin_secret)
    r_admin = client.get(f"/models/{mid}/try", follow_redirects=False)
    assert r_admin.status_code == 302
    assert r_admin.headers["Location"].endswith("/models")
    r_follow = client.get(f"/models/{mid}/try", follow_redirects=True)
    assert b"is disabled" in r_follow.data
    client.post("/logout")

    login("qa_try_analyst", analyst_pw)
    r_analyst = client.get(f"/models/{mid}/try", follow_redirects=False)
    assert r_analyst.status_code == 403


def test_bank_unreachable_flag_and_live_recent_events_model_column(
    app, client, make_user, login, totp_code, tmp_path, monkeypatch
):
    """Offline Demo Bank reports bank_unreachable=True and UI shows model name or em-dash."""
    store, pkg = _make_keyword_pkg(tmp_path, name="qa_live_kw", version="2")
    monkeypatch.setitem(app.config, "MODEL_STORE_DIR", str(store))
    admin_id, admin_pw, admin_secret = make_user(
        "qa_live_admin", "StrongPass!123", role="admin", mfa=True
    )

    def raise_offline(*args, **kwargs):
        raise requests.ConnectionError("connection refused")

    monkeypatch.setattr("app.live.gateway.requests.get", raise_offline)

    with app.app_context():
        model = reg_service.register(str(pkg), admin_id)
        set_setting("live_model_id", model.id)
        set_setting("live_threshold", 0.5)
        set_setting("live_firewall_on", "true")
        _db.session.add(
            LiveEvent(
                user_id=admin_id,
                model_id=None,
                endpoint="login",
                input_preview="[old] username=alice",
                score=None,
                verdict="unprotected",
                forwarded=False,
                bank_status=None,
                latency_ms=1,
            )
        )
        _db.session.commit()

        allowed_res = handle_request("search", {"q": "Grocery"}, admin_id)
        assert allowed_res["verdict"] == "allowed"
        assert allowed_res["forwarded"] is False
        assert allowed_res["bank_unreachable"] is True

        set_setting("live_firewall_on", "false")
        _db.session.commit()
        unprot_res = handle_request("search", {"q": "Grocery"}, admin_id)
        assert unprot_res["verdict"] == "unprotected"
        assert unprot_res["forwarded"] is False
        assert unprot_res["bank_unreachable"] is True

    _admin_login(client, login, totp_code, "qa_live_admin", admin_pw, admin_secret)
    resp = client.post("/gateway/search", data={"q": "Grocery"}, follow_redirects=False)
    assert resp.status_code == 200
    assert b"Demo Bank (127.0.0.1:5001) is unreachable" in resp.data
    assert b"python -m demo_bank.run" in resp.data
    assert b"No response" not in resp.data
    assert b"<th>Model</th>" in resp.data
    assert b"qa_live_kw v2" in resp.data
    assert "—".encode("utf-8") in resp.data


def test_results_and_compare_show_extended_metrics(app, client, make_user, login):
    """/runs/<id>/results and /compare display Accuracy, FNR, ROC-AUC, and latency stats."""
    user_id, pwd, _ = make_user("qa_metrics_user", "StrongPass!123")
    login("qa_metrics_user", pwd)

    with app.app_context():
        suite = TestSuite(name="qa_s", version="1", sha256="qa_sha", n_samples=2)
        _db.session.add(suite)
        _db.session.flush()
        s1 = SuiteSample(suite_id=suite.id, text="bad", label=1, category="sqli", obfuscation_level=0)
        s2 = SuiteSample(suite_id=suite.id, text="good", label=0, category="benign", obfuscation_level=0)
        _db.session.add_all([s1, s2])
        _db.session.flush()

        mod_a = RegisteredModel(
            name="QA_A", version="1", type="builtin", manifest_json="{}",
            package_path="/qa_a", file_hashes_json="{}", threshold=0.5, registered_by=user_id,
        )
        mod_b = RegisteredModel(
            name="QA_B", version="1", type="builtin", manifest_json="{}",
            package_path="/qa_b", file_hashes_json="{}", threshold=0.5, registered_by=user_id,
        )
        _db.session.add_all([mod_a, mod_b])
        _db.session.flush()

        run_a = TestRun(user_id=user_id, model_id=mod_a.id, suite_id=suite.id, threshold=0.5, status="done")
        run_b = TestRun(user_id=user_id, model_id=mod_b.id, suite_id=suite.id, threshold=0.5, status="done")
        _db.session.add_all([run_a, run_b])
        _db.session.flush()

        _db.session.add_all([
            TestResult(run_id=run_a.id, sample_id=s1.id, score=0.9, predicted_label=1, latency_ms=10.0),
            TestResult(run_id=run_a.id, sample_id=s2.id, score=0.1, predicted_label=0, latency_ms=20.0),
            TestResult(run_id=run_b.id, sample_id=s1.id, score=0.4, predicted_label=0, latency_ms=30.0),
            TestResult(run_id=run_b.id, sample_id=s2.id, score=0.1, predicted_label=0, latency_ms=50.0),
        ])
        _db.session.commit()
        a_id, b_id = run_a.id, run_b.id

    r_res = client.get(f"/runs/{a_id}/results")
    assert r_res.status_code == 200
    for expected in (b"Accuracy", b"False Negative Rate (FNR)", b"ROC-AUC", b"Median:", b"p95:"):
        assert expected in r_res.data

    r_cmp = client.get(f"/compare?a={a_id}&b={b_id}")
    assert r_cmp.status_code == 200
    for expected in (b"Accuracy", b"Recall", b"FPR", b"FNR", b"Precision", b"F1", b"ROC-AUC", b"Mean Latency (ms)", b"40.0 ms", b"+25.0 ms"):
        assert expected in r_cmp.data
