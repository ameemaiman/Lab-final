"""Admin-only audit log viewer and verifier."""

from flask import Blueprint, abort, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required

from ..auth.policy import policy_required
from ..extensions import db
from ..models import AuditLog, User
from .service import log_event, verify_chain_detailed

bp = Blueprint("audit", __name__, url_prefix="/admin/audit")

PAGE_SIZE = 50


@bp.get("")
@login_required
@policy_required("audit.view")
def list_events():
    """List audit events newest-first with optional event_type and user_id filters."""
    event_type = (request.args.get("event_type") or "").strip()
    raw_user_id = (request.args.get("user_id") or "").strip()
    selected_user_id: int | None = None
    if raw_user_id:
        try:
            selected_user_id = int(raw_user_id)
        except ValueError:
            abort(400)

    try:
        page = max(int(request.args.get("page", "1") or "1"), 1)
    except ValueError:
        page = 1

    stmt = db.select(AuditLog).order_by(AuditLog.id.desc())
    if event_type:
        stmt = stmt.where(AuditLog.event_type == event_type)
    if selected_user_id is not None:
        stmt = stmt.where(AuditLog.user_id == selected_user_id)

    total = db.session.execute(
        db.select(db.func.count()).select_from(stmt.subquery())
    ).scalar_one()
    rows = db.session.execute(
        stmt.limit(PAGE_SIZE).offset((page - 1) * PAGE_SIZE)
    ).scalars().all()

    users = {u.id: u.username for u in db.session.execute(db.select(User)).scalars()}
    all_types = [
        r[0]
        for r in db.session.execute(
            db.select(AuditLog.event_type).distinct().order_by(AuditLog.event_type)
        )
    ]

    return render_template(
        "admin/audit.html",
        rows=rows,
        users=users,
        page=page,
        page_size=PAGE_SIZE,
        total=total,
        event_type=event_type,
        selected_user_id=raw_user_id,
        all_types=all_types,
        last_verified=session_last_verified(),
    )


def session_last_verified():
    """Read the last verification result from the session (None if absent)."""
    return session.get("audit_last_verified")


@bp.post("/verify")
@login_required
@policy_required("audit.verify")
def verify():
    """Verify the chain, audit the verification attempt, and flash the result."""
    report = verify_chain_detailed()
    session["audit_last_verified"] = report
    log_event(
        "audit_verified",
        user_id=current_user.id,
        details={
            "ok": report["ok"],
            "checked_count": report["checked_count"],
            "first_bad_id": report["first_bad_id"],
            "failure_type": report["failure_type"],
        },
        commit=True,
    )
    if report["ok"]:
        flash("Chain intact.", "success")
    else:
        flash(report["message"], "error")
    return redirect(url_for("audit.list_events"))