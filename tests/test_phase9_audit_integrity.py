"""Phase 09 tests: audit hash-chain integrity, concurrency, redaction, coverage, and RBAC."""

import csv
from datetime import datetime, timezone
import os
import sqlite3
import threading
from unittest.mock import patch

import pytest

from app import create_app
from app.audit.service import _GENESIS, log_event, verify_chain, verify_chain_detailed
from app.extensions import db as _db
from app.live.service import set_setting
from app.models import AuditLog, LiveEvent, User
from app.registry.service import register
from app.runner.service import start_run
from app.suite.loader import load_suite_csv

PASSWORD = "Correct horse battery staple"
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _sqlite_uri(path) -> str:
    return "sqlite:///" + str(path.resolve().as_posix())


def _make_file_app(monkeypatch, db_path):
    monkeypatch.setenv("SECRET_KEY", "phase9-dev-secret-key-for-testing")
    monkeypatch.setenv("PEPPER", "phase9-dev-pepper-value-for-testing")
    monkeypatch.setenv("MFA_ENC_KEY", "kZ2m6n3v0Qb9wS1xT4yA7cE0gJ2lN5pR8uX1zB3dF6h=")
    monkeypatch.setenv("DATABASE_URL", _sqlite_uri(db_path))
    return create_app("dev")


def test_empty_chain_and_sequential_genesis_linkage(app):
    with app.app_context():
        empty_report = verify_chain_detailed()
        assert empty_report["ok"] is True
        assert empty_report["checked_count"] == 0
        assert empty_report["failure_type"] is None
        assert verify_chain() == (True, None)

        e1 = log_event("first_event", user_id=None, details={"b": 2, "a": 1})
        e2 = log_event("second_event", user_id=None, details={"step": 2})
        e3 = log_event("third_event", user_id=None, details={"step": 3})
        _db.session.commit()

        assert e1.prev_hash == _GENESIS
        assert e2.prev_hash == e1.entry_hash
        assert e3.prev_hash == e2.entry_hash
        assert e1.details == '{"a":1,"b":2}'  # deterministic sorted canonical JSON

        report = verify_chain_detailed()
        assert report["ok"] is True
        assert report["checked_count"] == 3
        assert report["first_bad_id"] is None
        assert report["failure_type"] is None


def test_tamper_detection_modification_deletion_insertion_reorder_and_malformed(app):
    # 1. Modification of details (without leaking secret details in message)
    with app.app_context():
        for i in range(4):
            log_event("ev_ok", user_id=None, details={"i": i})
        _db.session.commit()
        rows = _db.session.execute(_db.select(AuditLog).order_by(AuditLog.id)).scalars().all()
        target = rows[1]
        target.details = '{"secret_marker":"do_not_leak"}'
        _db.session.commit()

        rep = verify_chain_detailed()
        assert rep["ok"] is False
        assert rep["first_bad_id"] == target.id
        assert rep["failure_type"] == "entry_hash_mismatch"
        assert "do_not_leak" not in rep["message"]

    # 2. Deletion of middle row
    with app.app_context():
        _db.session.execute(_db.delete(AuditLog))
        _db.session.commit()
        for i in range(4):
            log_event("ev_del", user_id=None, details={"i": i})
        _db.session.commit()
        rows = _db.session.execute(_db.select(AuditLog).order_by(AuditLog.id)).scalars().all()
        _db.session.delete(rows[1])
        _db.session.commit()

        rep = verify_chain_detailed()
        assert rep["ok"] is False
        assert rep["first_bad_id"] == rows[2].id
        assert rep["failure_type"] == "prev_hash_mismatch"

    # 3. Insertion of forged row at beginning (id=100, shifted existing IDs simulated)
    with app.app_context():
        _db.session.execute(_db.delete(AuditLog))
        _db.session.commit()
        e1 = log_event("ev_ins", user_id=None, details={"i": 1})
        _db.session.commit()
        _db.session.add(
            AuditLog(
                id=e1.id - 1 if e1.id > 1 else 0,
                timestamp=datetime.now(timezone.utc),
                user_id=None,
                event_type="inserted_ev",
                details="{}",
                prev_hash=_GENESIS,
                entry_hash="a" * 64,
            )
        )
        _db.session.commit()
        rep = verify_chain_detailed()
        assert rep["ok"] is False
        assert rep["failure_type"] == "entry_hash_mismatch"

    # 4. Reordering (swap entry contents/hashes across two IDs)
    with app.app_context():
        _db.session.execute(_db.delete(AuditLog))
        _db.session.commit()
        for i in range(3):
            log_event("ev_ord", user_id=None, details={"i": i})
        _db.session.commit()
        rows = _db.session.execute(_db.select(AuditLog).order_by(AuditLog.id)).scalars().all()
        r0_prev, r0_hash, r0_det, r0_ts = rows[0].prev_hash, rows[0].entry_hash, rows[0].details, rows[0].timestamp
        r1_prev, r1_hash, r1_det, r1_ts = rows[1].prev_hash, rows[1].entry_hash, rows[1].details, rows[1].timestamp
        # Temporary unique hash to avoid UNIQUE constraint violation while swapping.
        rows[0].entry_hash = "f" * 64
        _db.session.flush()
        rows[1].prev_hash, rows[1].entry_hash, rows[1].details, rows[1].timestamp = r0_prev, r0_hash, r0_det, r0_ts
        _db.session.flush()
        rows[0].prev_hash, rows[0].entry_hash, rows[0].details, rows[0].timestamp = r1_prev, r1_hash, r1_det, r1_ts
        _db.session.commit()

        rep = verify_chain_detailed()
        assert rep["ok"] is False
        assert rep["first_bad_id"] == rows[0].id
        assert rep["failure_type"] == "prev_hash_mismatch"

    # 5. Invalid hash format, malformed details JSON, non-object JSON, malformed event_type
    bad_mutations = [
        ({"entry_hash": "not-hex"}, "invalid_hash_format"),
        ({"prev_hash": "XYZ"}, "invalid_hash_format"),
        ({"details": "{not-json"}, "malformed_details"),
        ({"details": "[1,2,3]"}, "malformed_details"),
        ({"event_type": "bad|delimiter"}, "malformed_event"),
    ]
    for fields, expected_type in bad_mutations:
        with app.app_context():
            _db.session.execute(_db.delete(AuditLog))
            _db.session.commit()
            row = log_event("ev_fmt", user_id=None, details={"ok": True})
            _db.session.commit()
            for k, v in fields.items():
                setattr(row, k, v)
            _db.session.commit()
            rep = verify_chain_detailed()
            assert rep["ok"] is False
            assert rep["failure_type"] == expected_type, (fields, rep)


def test_event_type_validation_and_secret_redaction(app):
    with app.app_context():
        for bad_type in ("", "bad|pipe", "has space", "UpperCase", "a" * 65):
            with pytest.raises(ValueError):
                log_event(bad_type)

        with pytest.raises(ValueError):
            log_event("valid_ev", details=["not", "a", "dict"])  # type: ignore[arg-type]

        row = log_event(
            "secret_test",
            user_id=None,
            details={
                "username": "alice",
                "password": "plaintext-password",
                "nested": {
                    "mfa_secret": "JBSWY3DPEHPK3PXP",
                    "recovery_codes": ["ABCD-1234"],
                    "csrf_token": "tok-123",
                    "api_key": "key-xyz",
                    "cookie": "session=abc",
                    "mfa_enc_key": "enc-key-value",
                    "note": "line1\nline2\t" + ("x" * 600),
                },
            },
        )
        _db.session.commit()
        saved = row.details
        for forbidden in (
            "plaintext-password",
            "JBSWY3DPEHPK3PXP",
            "ABCD-1234",
            "tok-123",
            "key-xyz",
            "session=abc",
            "enc-key-value",
            "\n",
        ):
            assert forbidden not in saved
        assert "[REDACTED]" in saved
        assert "alice" in saved
        assert verify_chain_detailed()["ok"] is True


def test_existing_repo_audit_chain_backwards_compatible_read_only(monkeypatch, tmp_path):
    """Verify the real instance/testbench.db audit chain without modifying it."""
    live_db = os.path.join(REPO_ROOT, "instance", "testbench.db")
    if not os.path.exists(live_db):
        pytest.skip("instance/testbench.db not present")

    # Copy read-only snapshot into tmp_path so SQLAlchemy never opens the live DB read-write.
    snap_db = tmp_path / "ro_snap.db"
    src = sqlite3.connect(f"file:{live_db}?mode=ro", uri=True)
    dst = sqlite3.connect(snap_db)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()

    ro_app = _make_file_app(monkeypatch, snap_db)
    try:
        with ro_app.app_context():
            rep = verify_chain_detailed()
            assert rep["ok"] is True, rep
            assert rep["checked_count"] >= 1
    finally:
        with ro_app.app_context():
            _db.engine.dispose()


def test_concurrent_audit_writes_produce_unbroken_chain(monkeypatch, tmp_path):
    db_file = tmp_path / "conc_audit.db"
    file_app = _make_file_app(monkeypatch, db_file)
    try:
        with file_app.app_context():
            _db.create_all()

        errors: list[Exception] = []
        n_threads = 10
        per_thread = 3

        def _worker(tid: int):
            try:
                with file_app.app_context():
                    for j in range(per_thread):
                        log_event(
                            "concurrent_ev",
                            user_id=None,
                            details={"thread": tid, "seq": j},
                            commit=True,
                        )
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        assert errors == [], errors
        with file_app.app_context():
            rows = _db.session.execute(_db.select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
            assert len(rows) == n_threads * per_thread
            rep = verify_chain_detailed()
            assert rep["ok"] is True, rep
            assert rep["checked_count"] == n_threads * per_thread
            # Ensure no forked/duplicate prev_hash values exist.
            prev_hashes = [r.prev_hash for r in rows]
            assert len(prev_hashes) == len(set(prev_hashes))
    finally:
        with file_app.app_context():
            _db.engine.dispose()


def test_transaction_rollback_discards_uncommitted_audit_event(app):
    with app.app_context():
        log_event("before_rollback", user_id=None, details={"n": 1})
        _db.session.commit()

        log_event("rolled_back_event", user_id=None, details={"n": 2})
        _db.session.rollback()

        log_event("after_rollback", user_id=None, details={"n": 3})
        _db.session.commit()

        types = [
            r.event_type
            for r in _db.session.execute(_db.select(AuditLog).order_by(AuditLog.id)).scalars().all()
        ]
        assert types == ["before_rollback", "after_rollback"]
        assert verify_chain_detailed()["ok"] is True


def test_newly_covered_security_events_are_logged(app, client, tmp_path, make_user, login, totp_code):
    admin_id, admin_pw, admin_secret = make_user("ev_admin", PASSWORD, role="admin", mfa=True)
    analyst_id, analyst_pw, _ = make_user("ev_analyst", PASSWORD, role="analyst", mfa=False)

    # 1. MFA setup started + failed (analyst) without leaking code/secret
    login("ev_analyst", analyst_pw)
    r_setup = client.get("/account/mfa/setup")
    assert r_setup.status_code == 200
    r_bad_mfa = client.post("/account/mfa/setup", data={"code": "000000"})
    assert r_bad_mfa.status_code == 400
    client.post("/logout")

    # 2. Admin actions: self-role-change denial + audit verify + model disable/enable/delete
    login("ev_admin", admin_pw)
    client.post("/login/mfa", data={"code": totp_code(admin_secret)})
    client.post(f"/admin/users/{admin_id}/role", data={"role": "analyst"})
    client.post(f"/admin/users/{analyst_id}/role", data={"role": "admin"})
    client.post("/admin/audit/verify")

    store_dir = tmp_path / "store"
    pkg = store_dir / "aud_mod" / "1"
    pkg.mkdir(parents=True)
    (pkg / "manifest.yml").write_text("name: aud_mod\nversion: 1\ntype: builtin\nrule: allow_all\nthreshold: 0.5\n")
    app.config["MODEL_STORE_DIR"] = str(store_dir)
    csv_v1 = tmp_path / "aud_s1.csv"
    csv_v2 = tmp_path / "aud_s2.csv"
    for path, val in ((csv_v1, "hello"), (csv_v2, "world")):
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["text", "label", "category", "obfuscation_level"])
            w.writerow([val, 0, "benign", 0])

    with app.app_context():
        model = register(str(pkg), admin_id)
        mid = model.id
        load_suite_csv(str(csv_v1), "aud_suite", "1")
        suite = load_suite_csv(str(csv_v2), "aud_suite", "1")
        sid = suite.id

    client.post(f"/admin/models/{mid}/disable")
    client.post(f"/admin/models/{mid}/enable")
    with app.app_context():
        u = _db.session.get(User, admin_id)
        start_run(u, mid, sid, start_thread=False)

    client.post("/logout")

    with app.app_context():
        events = _db.session.execute(_db.select(AuditLog).order_by(AuditLog.id)).scalars().all()
        types = [e.event_type for e in events]
        for expected in (
            "mfa_setup_started",
            "mfa_setup_failed",
            "logout",
            "admin_action_denied",
            "role_changed",
            "audit_verified",
            "model_registered",
            "model_disabled",
            "model_enabled",
            "suite_loaded",
            "suite_reloaded",
            "test_run_created",
        ):
            assert expected in types, f"Missing event {expected} in {types}"

        role_ev = next(e for e in events if e.event_type == "role_changed")
        assert '"old_role":"analyst"' in role_ev.details and '"new_role":"admin"' in role_ev.details

        mod_dis = next(e for e in events if e.event_type == "model_disabled")
        assert '"version":"1"' in mod_dis.details

        # No TOTP code leaked in mfa_setup_failed.
        mfa_fail = next(e for e in events if e.event_type == "mfa_setup_failed")
        assert "000000" not in mfa_fail.details

        assert verify_chain_detailed()["ok"] is True


def test_audit_routes_rbac_filtering_pagination_and_immutability(app, client, make_user, login, totp_code):
    admin_id, admin_pw, admin_secret = make_user("aud_adm", PASSWORD, role="admin", mfa=True)
    user_id, user_pw, _ = make_user("aud_usr", PASSWORD, role="analyst", mfa=False)

    # Anonymous rejected
    assert client.get("/admin/audit").status_code == 302
    assert client.post("/admin/audit/verify").status_code == 302

    # Analyst rejected
    login("aud_usr", user_pw)
    assert client.get("/admin/audit").status_code == 403
    assert client.post("/admin/audit/verify").status_code == 403
    client.post("/logout")

    # Seed >50 entries across 2 users for pagination + filtering
    with app.app_context():
        for i in range(55):
            log_event("bulk_event", user_id=user_id if i < 3 else admin_id, details={"idx": i})
        _db.session.commit()

    login("aud_adm", admin_pw)
    client.post("/login/mfa", data={"code": totp_code(admin_secret)})

    p1 = client.get("/admin/audit?event_type=bulk_event&page=1")
    p2 = client.get("/admin/audit?event_type=bulk_event&page=2")
    assert p1.status_code == 200 and b"Older" in p1.data
    assert p2.status_code == 200 and b"Newer" in p2.data

    # Filter by user_id
    uf = client.get(f"/admin/audit?event_type=bulk_event&user_id={user_id}")
    assert uf.status_code == 200
    assert b"(3 entries total)" in uf.data
    assert client.get("/admin/audit?user_id=notanint").status_code == 400

    # No mutation/deletion endpoints exist
    assert client.delete("/admin/audit/1").status_code in (404, 405)
    assert client.put("/admin/audit/1").status_code in (404, 405)
    assert client.post("/admin/audit/1/delete").status_code in (404, 405)


def test_firewall_events_separate_from_chain_and_redacted(app, client, tmp_path, make_user, login, totp_code):
    admin_id, admin_pw, admin_secret = make_user("fw_adm", PASSWORD, role="admin", mfa=True)
    u1_id, u1_pw, _ = make_user("fw_u1", PASSWORD, role="analyst", mfa=False)
    u2_id, u2_pw, _ = make_user("fw_u2", PASSWORD, role="analyst", mfa=False)

    pkg = tmp_path / "fw_kw"
    pkg.mkdir()
    (pkg / "manifest.yml").write_text("name: fw_kw\nversion: 1\ntype: builtin\nrule: keyword\nthreshold: 0.5\n")
    with app.app_context():
        model = register(str(pkg), admin_id)
        set_setting("live_model_id", model.id)
        set_setting("live_threshold", "0.5")
        set_setting("live_firewall_on", "true")
        _db.session.commit()
        mid = model.id

    login("fw_u1", u1_pw)
    with patch("app.live.gateway.requests.post") as mock_post:
        mock_post.return_value.status_code = 200
        mock_post.return_value.content = b'{"user":{"username":"alice"}}'
        mock_post.return_value.json.return_value = {"user": {"username": "alice"}}
        client.post("/gateway/login", json={"username": "alice", "password": "unique-secret-pw-value"})
        client.post("/gateway/login", json={"username": "' OR 1=1 --", "password": "x"})
    client.post("/logout")

    # Separate table & secrets redacted; audit chain unaffected.
    with app.app_context():
        live_rows = _db.session.execute(_db.select(LiveEvent).order_by(LiveEvent.id)).scalars().all()
        assert [r.verdict for r in live_rows] == ["allowed", "blocked"]
        assert all(r.user_id == u1_id and r.model_id == mid for r in live_rows)
        assert all("unique-secret-pw-value" not in (r.input_preview or "") for r in live_rows)
        assert verify_chain_detailed()["ok"] is True

    # Analyst 2 must not see Analyst 1's firewall events on /live.
    login("fw_u2", u2_pw)
    r_u2 = client.get("/live")
    assert r_u2.status_code == 200
    assert b"alice" not in r_u2.data
    client.post("/logout")

    # Admin with MFA can see Analyst 1's firewall events.
    login("fw_adm", admin_pw)
    client.post("/login/mfa", data={"code": totp_code(admin_secret)})
    r_adm = client.get("/live")
    assert r_adm.status_code == 200
    assert b"alice" in r_adm.data
