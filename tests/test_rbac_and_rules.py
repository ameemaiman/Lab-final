"""Phase 3 tests: RBAC, rule-based access control, ownership/IDOR, and UI consistency."""

from unittest.mock import patch

import pytest

from app.auth.policy import evaluate_policy
from app.extensions import db as _db
from app.live.service import get_setting, set_setting
from app.models import (
    AuditLog,
    LiveEvent,
    RegisteredModel,
    Setting,
    SuiteSample,
    TestResult,
    TestRun,
    TestSuite,
    User,
)
from app.registry.service import _cache, register
from app.runner.service import start_run

PASSWORD = "Correct horse battery staple"
TestRun.__test__ = False
TestResult.__test__ = False
TestSuite.__test__ = False


@pytest.fixture(autouse=True)
def _clear_adapter_cache():
    _cache.clear()


def _login_full(client, login, totp_code, username, password, secret=None):
    r = login(username, password)
    assert r.status_code == 302
    if secret is not None:
        r2 = client.post("/login/mfa", data={"code": totp_code(secret)}, follow_redirects=False)
        assert r2.status_code == 302


@pytest.fixture
def seed_lab(app, tmp_path, make_user):
    """Create admin (with MFA), two analysts, active & disabled models, suite, and runs."""
    admin_id, admin_pw, admin_secret = make_user("rbac_admin", PASSWORD, role="admin", mfa=True)
    a1_id, a1_pw, _ = make_user("analyst_a", PASSWORD, role="analyst", mfa=False)
    a2_id, a2_pw, _ = make_user("analyst_b", PASSWORD, role="analyst", mfa=False)

    store = tmp_path / "model_store"
    active_pkg = store / "kw_active" / "1"
    active_pkg.mkdir(parents=True)
    (active_pkg / "manifest.yml").write_text(
        "name: kw_active\nversion: 1\ntype: builtin\nrule: keyword\nthreshold: 0.5\n"
    )
    disabled_pkg = store / "kw_disabled" / "1"
    disabled_pkg.mkdir(parents=True)
    (disabled_pkg / "manifest.yml").write_text(
        "name: kw_disabled\nversion: 1\ntype: builtin\nrule: keyword\nthreshold: 0.5\n"
    )
    unreg_pkg = store / "kw_unreg" / "1"
    unreg_pkg.mkdir(parents=True)
    (unreg_pkg / "manifest.yml").write_text(
        "name: kw_unreg\nversion: 1\ntype: builtin\nrule: allow_all\nthreshold: 0.5\n"
    )
    app.config["MODEL_STORE_DIR"] = str(store)

    with app.app_context():
        m_active = register(str(active_pkg), admin_id)
        m_disabled = register(str(disabled_pkg), admin_id)
        m_disabled.status = "disabled"

        suite = TestSuite(name="rbac_suite", version="1", sha256="abc123", n_samples=2)
        _db.session.add(suite)
        _db.session.flush()
        s1 = SuiteSample(suite_id=suite.id, text="' OR 1=1 --", label=1, category="sqli", obfuscation_level=0)
        s2 = SuiteSample(suite_id=suite.id, text="hello", label=0, category="benign", obfuscation_level=0)
        _db.session.add_all([s1, s2])
        _db.session.flush()

        run_a = TestRun(user_id=a1_id, model_id=m_active.id, suite_id=suite.id, threshold=0.5, status="done", n_total=2, n_done=2)
        run_b = TestRun(user_id=a2_id, model_id=m_active.id, suite_id=suite.id, threshold=0.5, status="done", n_total=2, n_done=2)
        _db.session.add_all([run_a, run_b])
        _db.session.flush()

        _db.session.add_all(
            [
                TestResult(run_id=run_a.id, sample_id=s1.id, score=0.95, predicted_label=1, latency_ms=1.0),
                TestResult(run_id=run_a.id, sample_id=s2.id, score=0.05, predicted_label=0, latency_ms=1.0),
                TestResult(run_id=run_b.id, sample_id=s1.id, score=0.95, predicted_label=1, latency_ms=1.0),
                TestResult(run_id=run_b.id, sample_id=s2.id, score=0.05, predicted_label=0, latency_ms=1.0),
            ]
        )

        # Seed distinct live firewall events for each analyst.
        _db.session.add_all(
            [
                LiveEvent(user_id=a1_id, model_id=m_active.id, endpoint="search", input_preview="analyst_a_secret_query", score=0.9, verdict="blocked", forwarded=False, latency_ms=2),
                LiveEvent(user_id=a2_id, model_id=m_active.id, endpoint="search", input_preview="analyst_b_private_query", score=0.1, verdict="allowed", forwarded=True, latency_ms=3),
            ]
        )

        set_setting("live_model_id", str(m_active.id))
        set_setting("live_threshold", "0.5")
        set_setting("live_firewall_on", "true")
        set_setting("lab_enabled", "true")
        _db.session.commit()

        return {
            "admin": (admin_id, admin_pw, admin_secret),
            "a1": (a1_id, a1_pw),
            "a2": (a2_id, a2_pw),
            "model_active_id": m_active.id,
            "model_disabled_id": m_disabled.id,
            "suite_id": suite.id,
            "run_a_id": run_a.id,
            "run_b_id": run_b.id,
            "unreg_pkg": str(unreg_pkg),
            "store": str(store),
        }


def test_admin_and_analyst_dashboard_and_nav_consistency(app, client, login, totp_code, seed_lab):
    _, admin_pw, admin_secret = seed_lab["admin"]
    _, a1_pw = seed_lab["a1"]

    # Analyst dashboard hides admin nav links.
    _login_full(client, login, totp_code, "analyst_a", a1_pw)
    r = client.get("/dashboard")
    assert r.status_code == 200
    assert b"/admin/users" not in r.data
    assert b"/admin/models" not in r.data
    assert b"/admin/audit" not in r.data
    # Analyst /live hides Settings form controls and shows only own firewall event.
    r_live = client.get("/live")
    assert r_live.status_code == 200
    assert b"/live/settings" not in r_live.data
    assert b"analyst_a_secret_query" in r_live.data
    assert b"analyst_b_private_query" not in r_live.data
    client.post("/logout")

    # Admin with MFA sees admin nav, Settings form, and ALL firewall events.
    _login_full(client, login, totp_code, "rbac_admin", admin_pw, admin_secret)
    r_admin = client.get("/dashboard")
    assert r_admin.status_code == 200
    assert b"/admin/users" in r_admin.data
    assert b"/admin/models" in r_admin.data
    assert b"/admin/audit" in r_admin.data
    r_admin_live = client.get("/live")
    assert r_admin_live.status_code == 200
    assert b"/live/settings" in r_admin_live.data
    assert b"analyst_a_secret_query" in r_admin_live.data
    assert b"analyst_b_private_query" in r_admin_live.data


@pytest.mark.parametrize(
    "method,path",
    [
        ("GET", "/dashboard"),
        ("GET", "/live"),
        ("POST", "/live/settings"),
        ("POST", "/gateway/login"),
        ("POST", "/gateway/search"),
        ("GET", "/admin/users"),
        ("POST", "/admin/users/1/role"),
        ("POST", "/admin/users/1/disable"),
        ("POST", "/admin/users/1/unlock"),
        ("GET", "/admin/audit"),
        ("POST", "/admin/audit/verify"),
        ("GET", "/admin/models"),
        ("POST", "/admin/models/register"),
        ("POST", "/admin/models/1/disable"),
        ("POST", "/admin/models/1/enable"),
        ("POST", "/admin/models/1/delete"),
        ("GET", "/runs"),
        ("GET", "/runs/new"),
        ("GET", "/compare"),
    ],
)
def test_anonymous_access_rejected(client, method, path):
    r = client.open(path, method=method, follow_redirects=False)
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]


def test_analyst_cannot_modify_or_disable_firewall_or_change_model_or_threshold(
    app, client, login, totp_code, seed_lab
):
    _, a1_pw = seed_lab["a1"]
    _login_full(client, login, totp_code, "analyst_a", a1_pw)

    # Attempt 1: disable firewall
    r1 = client.post(
        "/live/settings",
        data={"model_id": "0", "threshold": "0.9", "lab_enabled": "y"},
        follow_redirects=False,
    )
    assert r1.status_code == 403

    # Attempt 2: change active model and global threshold while keeping firewall on
    r2 = client.post(
        "/live/settings",
        data={
            "model_id": str(seed_lab["model_disabled_id"]),
            "threshold": "0.99",
            "firewall_on": "y",
            "lab_enabled": "y",
        },
        follow_redirects=False,
    )
    assert r2.status_code == 403

    # Attempt 3: disable the testing lab
    r3 = client.post(
        "/live/settings",
        data={
            "model_id": str(seed_lab["model_active_id"]),
            "threshold": "0.5",
            "firewall_on": "y",
        },
        follow_redirects=False,
    )
    assert r3.status_code == 403

    # Confirm settings remained untouched and denials were audit-logged.
    with app.app_context():
        assert get_setting("live_firewall_on") == "true"
        assert get_setting("live_model_id") == str(seed_lab["model_active_id"])
        assert get_setting("live_threshold") == "0.5"
        assert get_setting("lab_enabled") == "true"
        denials = _db.session.execute(
            _db.select(AuditLog).filter_by(event_type="access_denied")
        ).scalars().all()
        assert len(denials) >= 3


def test_analyst_cannot_manage_users_models_or_audit(app, client, login, totp_code, seed_lab):
    _, a1_pw = seed_lab["a1"]
    a2_id, _ = seed_lab["a2"]
    m_id = seed_lab["model_active_id"]
    _login_full(client, login, totp_code, "analyst_a", a1_pw)

    checks = [
        ("GET", "/admin/users", None),
        ("POST", f"/admin/users/{a2_id}/role", {"role": "admin"}),
        ("POST", f"/admin/users/{a2_id}/unlock", None),
        ("POST", f"/admin/users/{a2_id}/disable", None),
        ("GET", "/admin/audit", None),
        ("POST", "/admin/audit/verify", None),
        ("GET", "/admin/models", None),
        ("POST", "/admin/models/register", {"path": seed_lab["unreg_pkg"]}),
        ("POST", f"/admin/models/{m_id}/disable", None),
        ("POST", f"/admin/models/{m_id}/enable", None),
        ("POST", f"/admin/models/{m_id}/delete", None),
    ]
    for method, path, data in checks:
        r = client.open(path, method=method, data=data, follow_redirects=False)
        assert r.status_code == 403, f"{method} {path} returned {r.status_code}"

    # Verify DB state was unchanged.
    with app.app_context():
        assert _db.session.get(User, a2_id).role == "analyst"
        assert _db.session.get(User, a2_id).active is True
        assert _db.session.get(RegisteredModel, m_id).status == "active"


def test_analyst_lab_access_and_disabled_model_restriction(app, client, login, totp_code, seed_lab):
    _, a1_pw = seed_lab["a1"]
    _login_full(client, login, totp_code, "analyst_a", a1_pw)

    # /models shows active model only for analysts.
    r_models = client.get("/models")
    assert r_models.status_code == 200
    assert b"kw_active" in r_models.data
    assert b"kw_disabled" not in r_models.data

    # Analyst can try active model, cannot try disabled or nonexistent model.
    assert client.get(f"/models/{seed_lab['model_active_id']}/try").status_code == 200
    r_try = client.post(
        f"/models/{seed_lab['model_active_id']}/try",
        data={"text": "' OR 1=1 --"},
    )
    assert r_try.status_code == 200
    assert b"Malicious" in r_try.data

    assert client.get(f"/models/{seed_lab['model_disabled_id']}/try").status_code == 403
    assert client.post(f"/models/{seed_lab['model_disabled_id']}/try", data={"text": "x"}).status_code == 403
    assert client.post("/models/999999/try", data={"text": "x"}).status_code == 404

    # Analyst can submit gateway queries when lab is enabled and only sees own events afterward.
    with patch("app.live.gateway.requests.get") as mock_get:
        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = {"rows": []}
        r_gw = client.post("/gateway/search", data={"q": "coffee"})
        assert r_gw.status_code == 200
        assert b"analyst_a_secret_query" in r_gw.data
        assert b"analyst_b_private_query" not in r_gw.data


def test_idor_protection_runs_results_export_and_compare(app, client, login, totp_code, seed_lab):
    _, a1_pw = seed_lab["a1"]
    _, admin_pw, admin_secret = seed_lab["admin"]
    run_a = seed_lab["run_a_id"]
    run_b = seed_lab["run_b_id"]

    _login_full(client, login, totp_code, "analyst_a", a1_pw)
    # Analyst A can view own run, results, status, and export.
    assert client.get("/runs").status_code == 200
    assert client.get(f"/runs/{run_a}", follow_redirects=False).status_code == 302
    assert client.get(f"/runs/{run_a}/status").status_code == 200
    assert client.get(f"/runs/{run_a}/results").status_code == 200
    assert client.get(f"/runs/{run_a}/export?format=csv").status_code == 200

    # Analyst A cannot view Analyst B's run, status, results, export, or compare against it.
    assert client.get(f"/runs/{run_b}", follow_redirects=False).status_code == 404
    assert client.get(f"/runs/{run_b}/status").status_code == 404
    assert client.get(f"/runs/{run_b}/results").status_code == 404
    assert client.get(f"/runs/{run_b}/export?format=md").status_code == 404
    assert client.get(f"/runs/{run_b}/export?format=csv").status_code == 404
    assert client.get(f"/compare?a={run_a}&b={run_b}").status_code == 404
    client.post("/logout")

    # Admin with MFA can access BOTH analysts' runs, results, exports, and comparisons.
    _login_full(client, login, totp_code, "rbac_admin", admin_pw, admin_secret)
    assert client.get(f"/runs/{run_a}/results").status_code == 200
    assert client.get(f"/runs/{run_b}/results").status_code == 200
    assert client.get(f"/runs/{run_b}/export?format=md").status_code == 200
    assert client.get(f"/compare?a={run_a}&b={run_b}").status_code == 200


def test_admin_can_configure_firewall_and_disable_lab_enforces_rule(
    app, client, login, totp_code, seed_lab
):
    _, admin_pw, admin_secret = seed_lab["admin"]
    _, a1_pw = seed_lab["a1"]
    a1_id, _ = seed_lab["a1"]

    # Admin with MFA updates threshold, disables firewall, disables lab.
    _login_full(client, login, totp_code, "rbac_admin", admin_pw, admin_secret)
    r = client.post(
        "/live/settings",
        data={
            "model_id": str(seed_lab["model_active_id"]),
            "threshold": "0.75",
            # firewall_on omitted => False, lab_enabled omitted => False
        },
        follow_redirects=False,
    )
    assert r.status_code == 302
    with app.app_context():
        assert get_setting("live_threshold") == "0.75"
        assert get_setting("live_firewall_on") == "false"
        assert get_setting("lab_enabled") == "false"
        # Verify audit event was actually committed!
        ev = _db.session.execute(
            _db.select(AuditLog).filter_by(event_type="live_mode_changed")
        ).scalar_one_or_none()
        assert ev is not None

    # Admin can still execute lab tests when lab_enabled=False.
    assert client.get("/runs/new").status_code == 200
    client.post("/logout")

    # Rule-based condition: Analyst is now blocked from executing lab tests!
    _login_full(client, login, totp_code, "analyst_a", a1_pw)
    r_live = client.get("/live")
    assert r_live.status_code == 200
    assert b"disabled by an administrator" in r_live.data
    assert client.post("/gateway/login", data={"username": "a", "password": "b"}).status_code == 403
    assert client.post("/gateway/search", data={"q": "hello"}).status_code == 403
    assert client.get("/runs/new").status_code == 403
    assert client.post(f"/models/{seed_lab['model_active_id']}/try", data={"text": "x"}).status_code == 403

    # Direct service-level call also refuses to create a run for an Analyst when lab is disabled.
    with app.app_context():
        analyst = _db.session.get(User, a1_id)
        with pytest.raises(PermissionError, match="lab_disabled"):
            start_run(analyst, seed_lab["model_active_id"], seed_lab["suite_id"], start_thread=False)


def test_admin_can_register_valid_model_and_traversal_is_blocked(
    app, client, login, totp_code, tmp_path, seed_lab
):
    _, admin_pw, admin_secret = seed_lab["admin"]
    _login_full(client, login, totp_code, "rbac_admin", admin_pw, admin_secret)

    # Create a package OUTSIDE model_store.
    outside = tmp_path / "outside_pkg"
    outside.mkdir()
    (outside / "manifest.yml").write_text(
        "name: evil_pkg\nversion: 1\ntype: builtin\nrule: allow_all\nthreshold: 0.5\n"
    )

    r_bad = client.post(
        "/admin/models/register",
        data={"path": str(outside)},
        follow_redirects=True,
    )
    assert r_bad.status_code == 200
    assert b"must stay inside the model store" in r_bad.data
    with app.app_context():
        assert _db.session.execute(
            _db.select(RegisteredModel).filter_by(name="evil_pkg")
        ).scalar_one_or_none() is None

    # Legitimate package inside model_store registers cleanly, disables, enables, and deletes with audit logs.
    r_ok = client.post(
        "/admin/models/register",
        data={"path": seed_lab["unreg_pkg"]},
        follow_redirects=False,
    )
    assert r_ok.status_code == 302
    with app.app_context():
        m = _db.session.execute(
            _db.select(RegisteredModel).filter_by(name="kw_unreg")
        ).scalar_one()
        mid = m.id
    assert client.post(f"/admin/models/{mid}/disable", follow_redirects=False).status_code == 302
    assert client.post(f"/admin/models/{mid}/enable", follow_redirects=False).status_code == 302
    assert client.post(f"/admin/models/{mid}/delete", follow_redirects=False).status_code == 302
    with app.app_context():
        assert _db.session.get(RegisteredModel, mid) is None
        event_types = set(
            _db.session.execute(_db.select(AuditLog.event_type)).scalars().all()
        )
        assert {"model_registered", "model_disabled", "model_enabled", "model_removed"} <= event_types


def test_rule_based_policy_matrix(app, make_user, seed_lab):
    no_mfa_admin_id, _, _ = make_user("nomfa_admin", PASSWORD, role="admin", mfa=False)
    with app.app_context():
        admin_mfa = _db.session.get(User, seed_lab["admin"][0])
        admin_nomfa = _db.session.get(User, no_mfa_admin_id)
        analyst = _db.session.get(User, seed_lab["a1"][0])
        run_a = _db.session.get(TestRun, seed_lab["run_a_id"])
        run_b = _db.session.get(TestRun, seed_lab["run_b_id"])

        # Unauthenticated rejected with 401.
        assert evaluate_policy(None, "lab.view").status_code == 401

        # Admin without MFA is denied privileged actions by policy even without before_request redirect.
        for act in ("firewall.configure", "firewall.disable", "user.manage", "audit.view", "model.manage", "model.delete"):
            dec = evaluate_policy(admin_nomfa, act)
            assert dec.allowed is False and dec.reason == "mfa_required"
            assert evaluate_policy(admin_mfa, act).allowed is True

        # Self-protection rule.
        assert evaluate_policy(admin_mfa, "user.manage_target", admin_mfa).reason == "self_modification_forbidden"
        assert evaluate_policy(admin_mfa, "user.manage_target", analyst).allowed is True

        # Lab-enabled rule.
        assert evaluate_policy(analyst, "lab.execute", lab_enabled=True).allowed is True
        dec_lab = evaluate_policy(analyst, "lab.execute", lab_enabled=False)
        assert dec_lab.allowed is False and dec_lab.reason == "lab_disabled"
        assert evaluate_policy(admin_mfa, "lab.execute", lab_enabled=False).allowed is True

        # Ownership rule.
        assert evaluate_policy(analyst, "run.view", run_a).allowed is True
        dec_idor = evaluate_policy(analyst, "run.view", run_b)
        assert dec_idor.allowed is False and dec_idor.status_code == 404
        assert evaluate_policy(admin_mfa, "run.view", run_b).allowed is True


def test_admin_without_mfa_cannot_post_firewall_settings(app, client, login, make_user):
    make_user("nomfa_adm2", PASSWORD, role="admin", mfa=False)
    login("nomfa_adm2", PASSWORD)
    r = client.post(
        "/live/settings",
        data={"model_id": "0", "threshold": "0.5"},
        follow_redirects=False,
    )
    assert r.status_code == 302
    assert "/account/mfa/setup" in r.headers["Location"]
