"""Module 3 audit-log tests."""

from app.audit.service import log_event, verify_chain
from app.extensions import db as _db
from app.models import AuditLog, User


def _login_ok(app, client, make_user, login, username="u1"):
    make_user(username, "Correct horse battery staple", mfa=False)
    return login(username, "Correct horse battery staple")


def test_chain_verifies_after_events(app):
    with app.app_context():
        for i in range(5):
            log_event("test_event", user_id=None, details={"i": i})
        _db.session.commit()
        ok, first_bad = verify_chain()
        assert ok is True
        assert first_bad is None


def test_tamper_breaks_chain_and_reports_row(app):
    with app.app_context():
        for i in range(5):
            log_event("test_event", user_id=None, details={"i": i})
        _db.session.commit()
        rows = _db.session.execute(_db.select(AuditLog).order_by(AuditLog.id)).scalars().all()
        bad_id = rows[2].id
        # Direct DB edit — no audit call, simulating an attacker.
        row = _db.session.get(AuditLog, bad_id)
        row.event_type = "tampered"
        _db.session.commit()
        ok, first_bad = verify_chain()
        assert ok is False
        assert first_bad == bad_id


def test_deleting_a_row_breaks_chain(app):
    with app.app_context():
        for i in range(5):
            log_event("test_event", user_id=None, details={"i": i})
        _db.session.commit()
        rows = _db.session.execute(_db.select(AuditLog).order_by(AuditLog.id)).scalars().all()
        removed_id = rows[2].id
        _db.session.delete(rows[2])
        _db.session.commit()
        ok, first_bad = verify_chain()
        assert ok is False
        # The next surviving row still points at the deleted row's hash.
        assert first_bad is not None


def test_login_success_and_failure_are_logged(app, client, make_user, login):
    make_user("log1", "Correct horse battery staple")
    # Failure
    login("log1", "definitely wrong")
    # Success
    login("log1", "Correct horse battery staple")
    with app.app_context():
        types = [
            r.event_type
            for r in _db.session.execute(
                _db.select(AuditLog).order_by(AuditLog.id)
            ).scalars()
        ]
        assert "login_failed" in types
        assert "login_success" in types
        # No password string anywhere in details.
        for row in _db.session.execute(_db.select(AuditLog)).scalars():
            assert "Correct horse battery staple" not in (row.details or "")
            assert "definitely wrong" not in (row.details or "")