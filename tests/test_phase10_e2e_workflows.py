"""Phase 10 end-to-end workflow, CSP, empty-state, and frontend-backend integration tests."""

import csv
import importlib
import os
import re
import shutil
import subprocess
import tempfile
from unittest.mock import patch

import pytest

from app.extensions import db as _db
from app.models import LiveEvent, RegisteredModel, TestRun, TestSuite
TestRun.__test__ = False
TestSuite.__test__ = False
from app.registry.service import register
from app.runner.service import _process_run

PASSWORD = "Correct horse battery staple"
_INLINE_SCRIPT_RE = re.compile(r"<script\b(?![^>]*\bsrc=)[^>]*>", re.IGNORECASE)
_INLINE_HANDLER_RE = re.compile(r"\bon(?:click|submit|error|load|change|mouseover)\s*=", re.IGNORECASE)


class _BankResp:
    def __init__(self, flask_resp):
        self.status_code = flask_resp.status_code
        self.content = flask_resp.get_data()
        self._resp = flask_resp

    def json(self):
        return self._resp.get_json()


def _make_bank(monkeypatch, *, secure: bool):
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    os.remove(path)
    monkeypatch.setenv("BANK_DB_PATH", path)
    if secure:
        monkeypatch.setenv("BANK_SECURE_MODE", "1")
    else:
        monkeypatch.delenv("BANK_SECURE_MODE", raising=False)
    import demo_bank.app as b_app
    import demo_bank.db as b_db
    import demo_bank.seed as b_seed

    importlib.reload(b_db)
    importlib.reload(b_seed)
    importlib.reload(b_app)
    b_seed.seed()
    bank = b_app.create_app()
    bank.config["TESTING"] = True
    return bank, path


def _write_suite_csv(path, n_benign=30, n_mal=30):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["text", "label", "category", "obfuscation_level"])
        for i in range(n_benign):
            w.writerow([f"hello user {i}", 0, "benign", 0])
        for i in range(n_mal):
            w.writerow([f"' OR {i}={i} --", 1, "auth_bypass", i % 5])
    return str(path)


def test_empty_states_and_static_assets_served(app, client, make_user, login):
    # Static assets served with 200
    for asset in ("style.css", "app.js", "poll.js", "results_chart.js", "chart.umd.min.js"):
        r = client.get(f"/static/{asset}")
        assert r.status_code == 200, asset

    # Optional Node syntax check if node is installed in environment
    if shutil.which("node"):
        for js in ("app.js", "poll.js", "results_chart.js"):
            proc = subprocess.run(
                ["node", "--check", os.path.join("app", "static", js)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert proc.returncode == 0, f"{js}: {proc.stderr}"

    # Analyst sees clear empty states when no suites/runs/models/events exist
    _, pw, _ = make_user("empty_analyst", PASSWORD, role="analyst", mfa=False)
    login("empty_analyst", pw)
    assert b"No test suites loaded yet" in client.get("/suites").data
    assert b"No test runs yet" in client.get("/runs").data
    assert b"No models available yet" in client.get("/models").data
    assert b"No firewall events recorded yet" in client.get("/live").data


def test_workflow_a_auth_lifecycle_and_navigation(app, client):
    # Register -> Login -> Dashboard navigation -> Protected pages -> Logout -> Blocked
    r_reg = client.post(
        "/register",
        data={"username": "wf_user", "password": PASSWORD, "confirm": PASSWORD},
        follow_redirects=True,
    )
    assert r_reg.status_code == 200

    r_login = client.post(
        "/login",
        data={"username": "wf_user", "password": PASSWORD},
        follow_redirects=True,
    )
    assert r_login.status_code == 200
    assert b"Live Firewall" in r_login.data
    assert b"Test Suites" in r_login.data
    assert b"Compare Runs" in r_login.data
    # Analyst must NOT see admin nav links
    assert b"Manage Models" not in r_login.data
    assert b"Audit Log" not in r_login.data

    for path in ("/dashboard", "/live", "/suites", "/runs", "/models", "/compare"):
        assert client.get(path).status_code == 200, path

    client.post("/logout", follow_redirects=False)
    for path in ("/dashboard", "/live", "/suites", "/runs", "/models", "/compare"):
        r = client.get(path, follow_redirects=False)
        assert r.status_code == 302 and "/login" in r.headers["Location"], path


def test_workflow_b_c_f_and_csp_compliance_across_all_pages(app, client, tmp_path, make_user, login, totp_code):
    admin_id, admin_pw, admin_secret = make_user("e2e_admin", PASSWORD, role="admin", mfa=True)
    store_dir = tmp_path / "store"
    pkg = store_dir / "e2e_kw" / "1"
    pkg.mkdir(parents=True)
    (pkg / "manifest.yml").write_text("name: e2e_kw\nversion: 1\ntype: builtin\nrule: keyword\nthreshold: 0.5\n")
    app.config["MODEL_STORE_DIR"] = str(store_dir)

    csv_path = _write_suite_csv(tmp_path / "e2e_suite.csv", n_benign=30, n_mal=30)
    res_cli = app.test_cli_runner().invoke(args=["load-suite", csv_path, "--name", "e2e_suite", "--version", "1"])
    assert res_cli.exit_code == 0, res_cli.output

    login("e2e_admin", admin_pw)
    client.post("/login/mfa", data={"code": totp_code(admin_secret)})

    # Workflow C: Model registry via UI endpoints + path leak protection
    adm_models = client.get("/admin/models")
    assert adm_models.status_code == 200
    assert b"e2e_kw" in adm_models.data
    assert b'value="e2e_kw/1"' in adm_models.data
    assert str(store_dir).encode() not in adm_models.data
    assert b"data-confirm=" not in adm_models.data  # not registered yet

    r_reg_bad = client.post("/admin/models/register", data={"path": "../escape"}, follow_redirects=True)
    assert r_reg_bad.status_code == 200
    assert str(store_dir).encode() not in r_reg_bad.data

    r_reg_ok = client.post("/admin/models/register", data={"path": str(pkg)}, follow_redirects=True)
    assert r_reg_ok.status_code == 200
    assert b"Model registered successfully." in r_reg_ok.data
    assert b"data-confirm=" in r_reg_ok.data

    with app.app_context():
        mid = _db.session.execute(_db.select(RegisteredModel)).scalar_one().id
        sid = _db.session.execute(_db.select(TestSuite)).scalar_one().id

    # Disable -> verify /models shows Disabled (not Try), then re-enable
    client.post(f"/admin/models/{mid}/disable")
    assert b"Disabled" in client.get("/models").data
    client.post(f"/admin/models/{mid}/enable")
    r_try = client.post(f"/models/{mid}/try", data={"text": "' OR 1=1 --"})
    assert r_try.status_code == 200 and b"Malicious" in r_try.data

    # Workflow B: Dataset browsing pagination -> Start run -> Cancel control -> Complete -> Results + Exports
    p1 = client.get(f"/suites/{sid}?page=1")
    p2 = client.get(f"/suites/{sid}?page=2")
    assert p1.status_code == 200 and b"Next &raquo;" in p1.data and b"Benign: 30" in p1.data
    assert p2.status_code == 200 and b"&laquo; Previous" in p2.data

    with patch("app.runner.service._worker"):
        r_new = client.post(
            "/runs/new",
            data={"model_id": str(mid), "suite_id": str(sid), "threshold": "0.5", "sample_limit": ""},
            follow_redirects=False,
        )
    assert r_new.status_code == 302
    run_id = int(r_new.headers["Location"].rstrip("/").split("/")[-1])

    detail_queued = client.get(f"/runs/{run_id}")
    assert detail_queued.status_code == 200
    assert b"Cancel Run" in detail_queued.data
    assert b"Queued..." in detail_queued.data

    with app.app_context():
        _process_run(run_id)

    st = client.get(f"/runs/{run_id}/status").get_json()
    assert st["status"] == "done" and st["n_done"] == 60

    results_page = client.get(f"/runs/{run_id}/results")
    assert results_page.status_code == 200
    assert b"results_chart.js" in results_page.data
    assert b"data-sweep=" in results_page.data
    assert b"-%" not in results_page.data
    assert client.get(f"/runs/{run_id}/export?format=csv").status_code == 200
    assert client.get(f"/runs/{run_id}/export?format=md").status_code == 200

    # Workflow F: Audit trail verification
    r_ver = client.post("/admin/audit/verify", follow_redirects=True)
    assert r_ver.status_code == 200 and b"Chain intact." in r_ver.data
    assert b"audit_verified" in r_ver.data

    # CSP check: zero inline <script> blocks and zero inline on*= handlers on every page!
    pages_to_check = [
        "/",
        "/dashboard",
        "/live",
        "/suites",
        f"/suites/{sid}",
        "/runs",
        "/runs/new",
        f"/runs/{run_id}/results",
        "/models",
        f"/models/{mid}/try",
        "/compare",
        "/admin/users",
        "/admin/models",
        "/admin/audit",
    ]
    for path in pages_to_check:
        resp = client.get(path)
        assert resp.status_code == 200, path
        html = resp.get_data(as_text=True)
        assert _INLINE_SCRIPT_RE.search(html) is None, f"Inline <script> violates CSP on {path}"
        assert _INLINE_HANDLER_RE.search(html) is None, f"Inline event handler violates CSP on {path}"


def test_workflow_d_and_e_live_waf_and_demo_bank_e2e(app, client, tmp_path, monkeypatch, make_user, login, totp_code):
    admin_id, admin_pw, admin_secret = make_user("wf_de_adm", PASSWORD, role="admin", mfa=True)
    store_dir = tmp_path / "store_de"
    pkg = store_dir / "de_kw" / "1"
    pkg.mkdir(parents=True)
    (pkg / "manifest.yml").write_text("name: de_kw\nversion: 1\ntype: builtin\nrule: keyword\nthreshold: 0.5\n")
    app.config["MODEL_STORE_DIR"] = str(store_dir)
    with app.app_context():
        model = register(str(pkg), admin_id)
        mid = model.id

    login("wf_de_adm", admin_pw)
    client.post("/login/mfa", data={"code": totp_code(admin_secret)})

    # Enable firewall with keyword model via /live/settings UI endpoint
    r_set = client.post(
        "/live/settings",
        data={"model_id": str(mid), "threshold": "0.5", "firewall_on": "y", "lab_enabled": "y"},
        follow_redirects=True,
    )
    assert r_set.status_code == 200 and b"Settings saved." in r_set.data

    bank_vuln, vuln_path = _make_bank(monkeypatch, secure=False)
    bank_sec, sec_path = _make_bank(monkeypatch, secure=True)
    try:
        vuln_client = bank_vuln.test_client()
        sec_client = bank_sec.test_client()
        calls: list[str] = []

        def _make_dispatch(bc):
            def _post(url, data=None, timeout=3, allow_redirects=False):
                path = "/" + url.split(":5001/", 1)[1]
                calls.append(f"POST {path}")
                return _BankResp(bc.post(path, data=data))

            def _get(url, params=None, timeout=3, allow_redirects=False):
                path = "/" + url.split(":5001/", 1)[1]
                calls.append(f"GET {path}")
                return _BankResp(bc.get(path, query_string=params))

            return _post, _get

        # Workflow D: WAF ON blocks SQLi before bank SQL runs, forwards benign search
        v_post, v_get = _make_dispatch(vuln_client)
        with patch("app.live.gateway.requests.post", side_effect=v_post), patch(
            "app.live.gateway.requests.get", side_effect=v_get
        ):
            r_benign = client.post("/gateway/search", data={"q": "Grocery"})
            assert r_benign.status_code == 200 and b"Grocery" in r_benign.data
            assert len(calls) == 1

            r_sqli = client.post("/gateway/search", data={"q": "' UNION SELECT id, name, value FROM secrets -- "})
            assert r_sqli.status_code == 200 and b"BLOCKED BY ML-WAF" in r_sqli.data
            assert len(calls) == 1  # blocked before reaching demo bank!

        # Workflow E: Turn firewall OFF -> contrast vulnerable vs secure banking modes
        client.post("/live/settings", data={"model_id": str(mid), "threshold": "0.5", "lab_enabled": "y"})
        with patch("app.live.gateway.requests.post", side_effect=v_post), patch(
            "app.live.gateway.requests.get", side_effect=v_get
        ):
            r_vuln = client.post("/gateway/search", json={"q": "' UNION SELECT id, name, value FROM secrets -- "})
            assert b"DV{demo_secret_value}" in r_vuln.data

        s_post, s_get = _make_dispatch(sec_client)
        with patch("app.live.gateway.requests.post", side_effect=s_post), patch(
            "app.live.gateway.requests.get", side_effect=s_get
        ):
            r_sec = client.post("/gateway/search", json={"q": "' UNION SELECT id, name, value FROM secrets -- "})
            assert b"DV{demo_secret_value}" not in r_sec.data

        # Verify secure bank login -> account -> transfer -> logout flow directly
        assert sec_client.post("/api/login", json={"username": "alice", "password": "alice-pw"}).status_code == 200
        assert sec_client.get("/api/account").status_code == 200
        assert sec_client.post("/api/logout").status_code == 200
        assert sec_client.get("/api/account").status_code == 401

        with app.app_context():
            verdicts = [e.verdict for e in _db.session.execute(_db.select(LiveEvent).order_by(LiveEvent.id)).scalars()]
            assert verdicts == ["allowed", "blocked", "unprotected", "unprotected"]
    finally:
        for p in (vuln_path, sec_path):
            try:
                os.remove(p)
            except OSError:
                pass


def test_poll_js_handles_cancelled_expiry_and_errors():
    js_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "app", "static", "poll.js")
    src = open(js_path, encoding="utf-8").read()
    for token in ('"cancelled"', "401", "redirected", "AbortController", "MAX_ERRORS", "application/json"):
        assert token in src, f"Missing {token} in poll.js"
